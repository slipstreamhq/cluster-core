//! Single-port QUIC v1 encrypted priority mux (`TokioTransportKind::QuicMux`)
//! built directly on sans-IO [`quinn_proto`] and [`tokio::net::UdpSocket`].
//!
//! Uses **two independent unidirectional QUIC streams per peer** so high-priority
//! `SWIM` and `Raft` control frames never experience head-of-line blocking behind
//! bulk `Handoff` / `AppData` tablet transfers, while enforcing pre-handshake
//! IP/CIDR admission and strict TLS 1.3 (and optional mTLS) authentication.

use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use cluster_core::{
    ControlEnvelope, InboundControl, IpCidr, IpFamilyPolicy, MuxFrame, MuxFrameDecoder,
    MuxOutboundQueue, encode_mux_frame,
};
use quinn_proto::{
    ClientConfig as QuinnClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint,
    EndpointConfig, Event, ServerConfig as QuinnServerConfig, StreamEvent, StreamId,
    TransportConfig, VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls_pki_types::ServerName;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time,
};

use crate::transport::TokioTlsConfig;

const MAX_UDP_PACKET_BYTES: usize = 65_535;
const MAX_QUIC_STREAM_BUF_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_INBOUND_CONNS: usize = 256;
const MUX_OUTBOUND_QUEUE_CAP: usize = 256;

/// TLS 1.3 / mTLS QUIC v1 configuration for [`crate::TokioTransportKind::QuicMux`].
#[derive(Clone)]
pub struct TokioQuicConfig {
    /// Server-side [`quinn_proto::ServerConfig`] accepting inbound QUIC peers.
    pub server_config: Arc<QuinnServerConfig>,
    /// Client-side [`quinn_proto::ClientConfig`] dialing outbound QUIC peers.
    pub client_config: QuinnClientConfig,
    /// Verified server DNS or IP SNI string for outbound dials.
    pub server_name: String,
    /// `true` when `server_config` requires client certificate verification (mTLS).
    pub mutual_tls: bool,
    /// Hard cap on simultaneous active QUIC connections on this endpoint.
    pub max_inbound_connections: usize,
}

impl fmt::Debug for TokioQuicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioQuicConfig")
            .field("server_name", &self.server_name)
            .field("mutual_tls", &self.mutual_tls)
            .field("max_inbound_connections", &self.max_inbound_connections)
            .finish()
    }
}

impl TokioQuicConfig {
    /// Builds a strict TLS 1.3 mutual-TLS QUIC v1 configuration from [`TokioTlsConfig`].
    pub fn from_tls_config(tls: &TokioTlsConfig) -> io::Result<Self> {
        let server_crypto = QuicServerConfig::try_from(Arc::clone(&tls.server_config))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic server: {e}")))?;
        let client_crypto = QuicClientConfig::try_from(Arc::clone(&tls.client_config))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic client: {e}")))?;

        let transport = default_quic_transport_config();
        let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(server_crypto));
        server_cfg.transport_config(Arc::clone(&transport));

        let mut client_cfg = QuinnClientConfig::new(Arc::new(client_crypto));
        client_cfg.transport_config(transport);

        let server_name = match &tls.server_name {
            ServerName::DnsName(d) => d.as_ref().to_owned(),
            ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
            _ => String::from("localhost"),
        };

        Ok(Self {
            server_config: Arc::new(server_cfg),
            client_config: client_cfg,
            server_name,
            mutual_tls: true,
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNS,
        })
    }

    /// Builds a strict TLS 1.3 mutual-TLS QUIC v1 configuration directly from PEM material.
    pub fn from_pem_mtls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        let tls = TokioTlsConfig::from_pem_mtls(ca_pem, cert_pem, key_pem, server_name)?;
        Self::from_tls_config(&tls)
    }

    /// Sets the maximum simultaneous active QUIC connections accepted by this endpoint.
    #[must_use]
    pub const fn with_max_inbound_connections(mut self, max: usize) -> Self {
        self.max_inbound_connections = if max == 0 { 1 } else { max };
        self
    }
}

fn default_quic_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(64));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(64));
    cfg.stream_receive_window(VarInt::from_u32(4 * 1024 * 1024));
    cfg.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    cfg.keep_alive_interval(Some(Duration::from_secs(3)));
    if let Ok(idle) = Duration::from_secs(15).try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.initial_mtu(1232);
    cfg.enable_segmentation_offload(false);
    Arc::new(cfg)
}

#[derive(Clone, Debug)]
pub(crate) struct PeerAddrFilter {
    pub(crate) ip_family: IpFamilyPolicy,
    pub(crate) allowed_cidrs: Vec<IpCidr>,
}

impl PeerAddrFilter {
    pub(crate) fn allows(&self, addr: SocketAddr) -> bool {
        if !self.ip_family.allows(addr.ip()) {
            return false;
        }
        if !self.allowed_cidrs.is_empty()
            && !self.allowed_cidrs.iter().any(|c| c.contains(addr.ip()))
        {
            return false;
        }
        true
    }
}

struct TxStreamState {
    id: Option<StreamId>,
    pending: Vec<u8>,
    off: usize,
}

impl TxStreamState {
    fn new() -> Self {
        Self {
            id: None,
            pending: Vec::new(),
            off: 0,
        }
    }

    fn flush_into(&mut self, conn: &mut Connection) -> bool {
        let Some(sid) = self.id else {
            return false;
        };
        let mut progressed = false;
        while self.off < self.pending.len() {
            match conn.send_stream(sid).write(&self.pending[self.off..]) {
                Ok(0) => break,
                Ok(n) => {
                    self.off += n;
                    progressed = true;
                }
                Err(quinn_proto::WriteError::Blocked) => break,
                Err(_) => {
                    self.id = None;
                    self.pending.clear();
                    self.off = 0;
                    break;
                }
            }
        }
        if self.off >= self.pending.len() && !self.pending.is_empty() {
            self.pending.clear();
            self.off = 0;
        }
        progressed
    }
}

struct QuicConnSlot {
    conn: Connection,
    remote: SocketAddr,
    connected: bool,
    outbound: MuxOutboundQueue,
    prio_tx: TxStreamState,
    bulk_tx: TxStreamState,
    rx_streams: HashMap<StreamId, MuxFrameDecoder>,
}

impl QuicConnSlot {
    fn new(conn: Connection, remote: SocketAddr, priority_reserved_pct: u8) -> Self {
        Self {
            conn,
            remote,
            connected: false,
            outbound: MuxOutboundQueue::new(MUX_OUTBOUND_QUEUE_CAP, priority_reserved_pct),
            prio_tx: TxStreamState::new(),
            bulk_tx: TxStreamState::new(),
            rx_streams: HashMap::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_quic_mux_driver(
    socket: Arc<UdpSocket>,
    quic_cfg: TokioQuicConfig,
    mut outbound_rx: mpsc::UnboundedReceiver<ControlEnvelope>,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    priority_reserved_pct: u8,
    with_crc: bool,
) {
    let mut endpoint = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::clone(&quic_cfg.server_config)),
        false,
        None,
    );
    let mut conns: HashMap<ConnectionHandle, QuicConnSlot> = HashMap::new();
    let mut peer_handles: HashMap<SocketAddr, ConnectionHandle> = HashMap::new();
    let mut tx_datagrams: VecDeque<(SocketAddr, Vec<u8>)> = VecDeque::new();
    let mut rx_buf = vec![0u8; MAX_UDP_PACKET_BYTES];
    let mut resp_buf = Vec::with_capacity(2048);
    let mut tx_scratch = Vec::with_capacity(2048);

    loop {
        let now = Instant::now();
        drive_all_connections(
            now,
            &mut endpoint,
            &mut conns,
            &mut peer_handles,
            &inbound_tx,
            &mut tx_datagrams,
            &mut tx_scratch,
            max_frame_bytes,
            with_crc,
        );

        while let Some((dest, bytes)) = tx_datagrams.pop_front() {
            let _ = socket.send_to(&bytes, dest).await;
        }

        let next_deadline = conns
            .values_mut()
            .filter_map(|s| s.conn.poll_timeout())
            .min()
            .map(time::Instant::from_std);

        let sleep_fut = async {
            match next_deadline {
                Some(dl) => time::sleep_until(dl).await,
                None => time::sleep(Duration::from_secs(60)).await,
            }
        };

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let close_now = Instant::now();
                    for slot in conns.values_mut() {
                        slot.conn.close(close_now, VarInt::from_u32(0), Bytes::from_static(b"shutdown"));
                    }
                    drive_all_connections(
                        close_now,
                        &mut endpoint,
                        &mut conns,
                        &mut peer_handles,
                        &inbound_tx,
                        &mut tx_datagrams,
                        &mut tx_scratch,
                        max_frame_bytes,
                        with_crc,
                    );
                    while let Some((dest, bytes)) = tx_datagrams.pop_front() {
                        let _ = socket.send_to(&bytes, dest).await;
                    }
                    break;
                }
            }
            res = socket.recv_from(&mut rx_buf) => {
                let Ok((n, from)) = res else {
                    continue;
                };
                if n == 0 || !filter.allows(from) {
                    continue;
                }
                let rx_now = Instant::now();
                let data = BytesMut::from(&rx_buf[..n]);
                resp_buf.clear();
                match endpoint.handle(rx_now, from, None, None, data, &mut resp_buf) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        if conns.len() >= quic_cfg.max_inbound_connections {
                            let tx = endpoint.refuse(incoming, &mut resp_buf);
                            let len = tx.size.min(resp_buf.len());
                            if len > 0 {
                                tx_datagrams.push_back((tx.destination, resp_buf[..len].to_vec()));
                            }
                            continue;
                        }
                        resp_buf.clear();
                        if let Ok((ch, conn)) = endpoint.accept(incoming, rx_now, &mut resp_buf, None) {
                            conns.insert(ch, QuicConnSlot::new(conn, from, priority_reserved_pct));
                        }
                        if !resp_buf.is_empty() {
                            tx_datagrams.push_back((from, resp_buf.clone()));
                        }
                    }
                    Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                        if let Some(slot) = conns.get_mut(&ch) {
                            slot.conn.handle_event(ev);
                        }
                    }
                    Some(DatagramEvent::Response(tx)) => {
                        tx_datagrams.push_back((tx.destination, resp_buf.clone()));
                    }
                    None => {}
                }
            }
            maybe_env = outbound_rx.recv() => {
                let Some(env) = maybe_env else {
                    break;
                };
                if !filter.allows(env.to_addr) {
                    continue;
                }
                let tx_now = Instant::now();
                let ch = if let Some(&existing) = peer_handles.get(&env.to_addr)
                    && conns.contains_key(&existing)
                {
                    existing
                } else {
                    match endpoint.connect(
                        tx_now,
                        quic_cfg.client_config.clone(),
                        env.to_addr,
                        &quic_cfg.server_name,
                    ) {
                        Ok((ch, conn)) => {
                            conns.insert(
                                ch,
                                QuicConnSlot::new(conn, env.to_addr, priority_reserved_pct),
                            );
                            peer_handles.insert(env.to_addr, ch);
                            ch
                        }
                        Err(_) => continue,
                    }
                };
                if let Some(slot) = conns.get_mut(&ch) {
                    let _ = slot.outbound.push(MuxFrame {
                        channel: env.channel,
                        priority: env.channel.is_priority(),
                        payload: env.payload,
                    });
                }
            }
            _ = sleep_fut => {
                let tick_now = Instant::now();
                for slot in conns.values_mut() {
                    if slot.conn.poll_timeout().is_some_and(|dl| dl <= tick_now) {
                        slot.conn.handle_timeout(tick_now);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_all_connections(
    now: Instant,
    endpoint: &mut Endpoint,
    conns: &mut HashMap<ConnectionHandle, QuicConnSlot>,
    peer_handles: &mut HashMap<SocketAddr, ConnectionHandle>,
    inbound_tx: &mpsc::UnboundedSender<InboundControl>,
    tx_datagrams: &mut VecDeque<(SocketAddr, Vec<u8>)>,
    tx_scratch: &mut Vec<u8>,
    max_frame_bytes: usize,
    with_crc: bool,
) {
    let handles: Vec<ConnectionHandle> = conns.keys().copied().collect();
    let mut drained = Vec::new();

    for ch in handles {
        let Some(slot) = conns.get_mut(&ch) else {
            continue;
        };

        // 1. Exchange endpoint events.
        while let Some(ev) = slot.conn.poll_endpoint_events() {
            if let Some(cev) = endpoint.handle_event(ch, ev) {
                slot.conn.handle_event(cev);
            }
        }

        // 2. Process QUIC connection & stream events.
        while let Some(ev) = slot.conn.poll() {
            match ev {
                Event::Connected => {
                    slot.connected = true;
                }
                Event::ConnectionLost { .. } => {
                    slot.connected = false;
                }
                Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                    while let Some(sid) = slot.conn.streams().accept(Dir::Uni) {
                        slot.rx_streams
                            .insert(sid, MuxFrameDecoder::new(max_frame_bytes, with_crc));
                    }
                }
                Event::Stream(StreamEvent::Readable { id }) => {
                    slot.rx_streams
                        .entry(id)
                        .or_insert_with(|| MuxFrameDecoder::new(max_frame_bytes, with_crc));
                }
                Event::Stream(StreamEvent::Opened { dir: Dir::Bi })
                | Event::Stream(StreamEvent::Writable { .. })
                | Event::Stream(StreamEvent::Available { .. })
                | Event::Stream(StreamEvent::Finished { .. })
                | Event::Stream(StreamEvent::Stopped { .. })
                | Event::HandshakeDataReady
                | Event::DatagramReceived
                | Event::DatagramsUnblocked => {}
            }
        }

        // 3. Drain inbound QUIC uni streams into MuxFrameDecoder -> InboundControl.
        let mut finished_streams = Vec::new();
        let mut protocol_error = false;
        let remote = slot.remote;
        for (&sid, decoder) in &mut slot.rx_streams {
            let mut recv = slot.conn.recv_stream(sid);
            match recv.read(true) {
                Ok(mut chunks) => {
                    let mut stream_eof = false;
                    loop {
                        match chunks.next(64 * 1024) {
                            Ok(Some(chunk)) => {
                                decoder.push_bytes(&chunk.bytes);
                                loop {
                                    match decoder.try_decode() {
                                        Ok(Some(frame)) => {
                                            let _ = inbound_tx.send(InboundControl {
                                                from_addr: remote,
                                                channel: frame.channel,
                                                payload: frame.payload,
                                            });
                                        }
                                        Ok(None) => break,
                                        Err(_) => {
                                            protocol_error = true;
                                            break;
                                        }
                                    }
                                }
                                if protocol_error {
                                    break;
                                }
                            }
                            Ok(None) => {
                                stream_eof = true;
                                break;
                            }
                            Err(quinn_proto::ReadError::Blocked) => break,
                            Err(quinn_proto::ReadError::Reset(_)) => {
                                stream_eof = true;
                                break;
                            }
                        }
                    }
                    let _ = chunks.finalize();
                    if stream_eof {
                        finished_streams.push(sid);
                    }
                }
                Err(quinn_proto::ReadableError::ClosedStream)
                | Err(quinn_proto::ReadableError::IllegalOrderedRead) => {
                    finished_streams.push(sid);
                }
            }
            if protocol_error {
                break;
            }
        }
        for sid in finished_streams {
            slot.rx_streams.remove(&sid);
        }
        if protocol_error {
            slot.conn
                .close(now, VarInt::from_u32(1), Bytes::from_static(b"mux_framing_error"));
        }

        // 4. Pump priority (SWIM/Raft) and bulk (Handoff/AppData) outbound streams separately.
        if slot.connected {
            slot.prio_tx.flush_into(&mut slot.conn);
            slot.bulk_tx.flush_into(&mut slot.conn);

            while !slot.outbound.is_empty() {
                if slot.prio_tx.pending.len() >= MAX_QUIC_STREAM_BUF_BYTES
                    && slot.bulk_tx.pending.len() >= MAX_QUIC_STREAM_BUF_BYTES
                {
                    break;
                }
                let Some(frame) = slot.outbound.pop() else {
                    break;
                };
                let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
                let target = if frame.priority {
                    &mut slot.prio_tx
                } else {
                    &mut slot.bulk_tx
                };
                if target.id.is_none() {
                    target.id = slot.conn.streams().open(Dir::Uni);
                }
                if target.id.is_some() && target.pending.len() < MAX_QUIC_STREAM_BUF_BYTES {
                    target.pending.extend_from_slice(&wire);
                    target.flush_into(&mut slot.conn);
                }
            }
        }

        // 5. Poll outbound QUIC UDP datagrams.
        for _ in 0..64 {
            tx_scratch.clear();
            let Some(transmit) = slot.conn.poll_transmit(now, 1, tx_scratch) else {
                break;
            };
            let len = transmit.size.min(tx_scratch.len());
            tx_datagrams.push_back((transmit.destination, tx_scratch[..len].to_vec()));
        }

        // Exchange any endpoint events produced during transmit/close.
        while let Some(ev) = slot.conn.poll_endpoint_events() {
            if let Some(cev) = endpoint.handle_event(ch, ev) {
                slot.conn.handle_event(cev);
            }
        }

        if slot.conn.is_drained() {
            drained.push((ch, slot.remote));
        }
    }

    for (ch, remote) in drained {
        conns.remove(&ch);
        if peer_handles.get(&remote).copied() == Some(ch) {
            peer_handles.remove(&remote);
        }
    }
}
