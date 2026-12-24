//! Shared sans-IO QUIC v1 encrypted priority mux engine (`feature = "quic"`).
//!
//! Built directly on [`quinn_proto`] with zero async-runtime dependencies so
//! both `cluster-tokio` and `glommio-cluster-glommio` share the exact same
//! dual-stream (priority control vs bulk handoff) QUIC v1 state machine,
//! pre-handshake CIDR admission, connection caps, and framing decoder.

use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use quinn_proto::{
    ClientConfig as QuinnClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint,
    EndpointConfig, Event, ServerConfig as QuinnServerConfig, StreamEvent, StreamId,
    TransportConfig, VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls_pki_types::ServerName;

use crate::{
    policy::PeerAddrFilter,
    tls_config::ClusterTlsConfig,
    transport::{ControlEnvelope, InboundControl},
    wire::{MuxFrame, MuxFrameDecoder, MuxOutboundQueue, encode_mux_frame},
};

const MAX_QUIC_STREAM_BUF_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_INBOUND_CONNS: usize = 256;
const MUX_OUTBOUND_QUEUE_CAP: usize = 256;

/// TLS 1.3 / mTLS QUIC v1 configuration shared across cluster host drivers.
#[derive(Clone)]
pub struct ClusterQuicConfig {
    /// Server-side [`quinn_proto::ServerConfig`] accepting inbound QUIC peers.
    pub server_config: Arc<QuinnServerConfig>,
    /// Client-side [`quinn_proto::ClientConfig`] dialing outbound QUIC peers.
    pub client_config: QuinnClientConfig,
    /// Verified server DNS or IP SNI string for outbound dials.
    pub server_name: String,
    /// `true` when `server_config` enforces mutual TLS client certificate verification.
    pub mutual_tls: bool,
    /// Hard cap on simultaneous active QUIC connections on this endpoint.
    pub max_inbound_connections: usize,
}

impl fmt::Debug for ClusterQuicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterQuicConfig")
            .field("server_name", &self.server_name)
            .field("mutual_tls", &self.mutual_tls)
            .field("max_inbound_connections", &self.max_inbound_connections)
            .finish()
    }
}

impl ClusterQuicConfig {
    /// Builds a strict TLS 1.3 mutual-TLS QUIC v1 configuration from [`ClusterTlsConfig`].
    pub fn from_tls_config(tls: &ClusterTlsConfig) -> io::Result<Self> {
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
        let tls = ClusterTlsConfig::from_pem_mtls(ca_pem, cert_pem, key_pem, server_name)?;
        Self::from_tls_config(&tls)
    }

    /// Sets the maximum simultaneous active QUIC connections allowed on this endpoint.
    #[must_use]
    pub const fn with_max_inbound_connections(mut self, max: usize) -> Self {
        self.max_inbound_connections = if max == 0 { 1 } else { max };
        self
    }
}

/// Returns the default QUIC v1 [`TransportConfig`] tuned for cluster control/bulk streams.
#[must_use]
pub fn default_quic_transport_config() -> Arc<TransportConfig> {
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

/// Sans-IO QUIC v1 dual-stream (priority control vs bulk handoff) cluster mux engine.
///
/// Hosts (Tokio or Linux `io_uring` Glommio) supply UDP socket I/O and timer
/// wakeups while this engine owns all `quinn_proto` endpoint/connection/stream
/// state, pre-handshake CIDR admission, and mux framing.
pub struct QuicMuxEngine {
    endpoint: Box<Endpoint>,
    quic_cfg: ClusterQuicConfig,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    priority_reserved_pct: u8,
    with_crc: bool,
    conns: HashMap<ConnectionHandle, QuicConnSlot>,
    peer_handles: HashMap<SocketAddr, ConnectionHandle>,
    tx_datagrams: VecDeque<(SocketAddr, Vec<u8>)>,
    resp_buf: Vec<u8>,
    tx_scratch: Vec<u8>,
}

impl fmt::Debug for QuicMuxEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicMuxEngine")
            .field("active_conns", &self.conns.len())
            .field("pending_tx_datagrams", &self.tx_datagrams.len())
            .field("server_name", &self.quic_cfg.server_name)
            .finish()
    }
}

impl QuicMuxEngine {
    /// Creates a new sans-IO [`QuicMuxEngine`] with fail-closed `filter` admission.
    #[must_use]
    pub fn new(
        quic_cfg: ClusterQuicConfig,
        filter: PeerAddrFilter,
        max_frame_bytes: usize,
        priority_reserved_pct: u8,
        with_crc: bool,
    ) -> Self {
        let endpoint = Box::new(Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::clone(&quic_cfg.server_config)),
            false,
            None,
        ));
        Self {
            endpoint,
            quic_cfg,
            filter,
            max_frame_bytes,
            priority_reserved_pct,
            with_crc,
            conns: HashMap::new(),
            peer_handles: HashMap::new(),
            tx_datagrams: VecDeque::new(),
            resp_buf: Vec::with_capacity(2048),
            tx_scratch: Vec::with_capacity(2048),
        }
    }

    /// Feeds one inbound UDP datagram received from `from` at `now`.
    pub fn handle_inbound_datagram(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]) {
        if bytes.is_empty() || !self.filter.allows(from) {
            return;
        }
        let data = BytesMut::from(bytes);
        self.resp_buf.clear();
        match self
            .endpoint
            .handle(now, from, None, None, data, &mut self.resp_buf)
        {
            Some(DatagramEvent::NewConnection(incoming)) => {
                if self.conns.len() >= self.quic_cfg.max_inbound_connections {
                    let tx = self.endpoint.refuse(incoming, &mut self.resp_buf);
                    let len = tx.size.min(self.resp_buf.len());
                    if len > 0 {
                        self.tx_datagrams
                            .push_back((tx.destination, self.resp_buf[..len].to_vec()));
                    }
                    return;
                }
                self.resp_buf.clear();
                if let Ok((ch, conn)) =
                    self.endpoint
                        .accept(incoming, now, &mut self.resp_buf, None)
                {
                    self.conns.insert(
                        ch,
                        QuicConnSlot::new(conn, from, self.priority_reserved_pct),
                    );
                }
                if !self.resp_buf.is_empty() {
                    self.tx_datagrams.push_back((from, self.resp_buf.clone()));
                }
            }
            Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                if let Some(slot) = self.conns.get_mut(&ch) {
                    slot.conn.handle_event(cev);
                }
            }
            Some(DatagramEvent::Response(tx)) => {
                let len = tx.size.min(self.resp_buf.len());
                if len > 0 {
                    self.tx_datagrams
                        .push_back((tx.destination, self.resp_buf[..len].to_vec()));
                }
            }
            None => {}
        }
    }

    /// Enqueues an outbound [`ControlEnvelope`], dialing the peer QUIC connection lazily if needed.
    pub fn enqueue_outbound(&mut self, now: Instant, env: ControlEnvelope) {
        if !self.filter.allows(env.to_addr) {
            return;
        }
        let ch = if let Some(&existing) = self.peer_handles.get(&env.to_addr)
            && self.conns.contains_key(&existing)
        {
            existing
        } else {
            match self.endpoint.connect(
                now,
                self.quic_cfg.client_config.clone(),
                env.to_addr,
                &self.quic_cfg.server_name,
            ) {
                Ok((ch, conn)) => {
                    self.conns.insert(
                        ch,
                        QuicConnSlot::new(conn, env.to_addr, self.priority_reserved_pct),
                    );
                    self.peer_handles.insert(env.to_addr, ch);
                    ch
                }
                Err(_) => return,
            }
        };
        if let Some(slot) = self.conns.get_mut(&ch) {
            let _ = slot.outbound.push(MuxFrame {
                channel: env.channel,
                priority: env.channel.is_priority(),
                payload: env.payload,
            });
        }
    }

    /// Drives expired QUIC connection timers at `now`.
    pub fn handle_timeouts(&mut self, now: Instant) {
        for slot in self.conns.values_mut() {
            if slot.conn.poll_timeout().is_some_and(|dl| dl <= now) {
                slot.conn.handle_timeout(now);
            }
        }
    }

    /// Closes all active QUIC connections cleanly and polls final `CONNECTION_CLOSE` datagrams.
    pub fn close_all(&mut self, now: Instant) {
        for slot in self.conns.values_mut() {
            slot.conn
                .close(now, VarInt::from_u32(0), Bytes::from_static(b"shutdown"));
        }
        self.drive(now, |_| {});
    }

    /// Returns the earliest QUIC protocol timer deadline across all active connections.
    #[must_use]
    pub fn next_timeout(&mut self) -> Option<Instant> {
        self.conns
            .values_mut()
            .filter_map(|s| s.conn.poll_timeout())
            .min()
    }

    /// Pops the next encoded outbound UDP datagram queued by [`Self::drive`] or [`Self::handle_inbound_datagram`].
    pub fn pop_tx_datagram(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.tx_datagrams.pop_front()
    }

    /// Advances all QUIC connections at `now`, invoking `on_inbound` for each decoded
    /// [`InboundControl`] frame and queuing outbound UDP datagrams for transmission.
    pub fn drive<F: FnMut(InboundControl)>(&mut self, now: Instant, mut on_inbound: F) {
        let handles: Vec<ConnectionHandle> = self.conns.keys().copied().collect();
        let mut drained = Vec::new();

        for ch in handles {
            let Some(slot) = self.conns.get_mut(&ch) else {
                continue;
            };

            while let Some(ev) = slot.conn.poll_endpoint_events() {
                if let Some(cev) = self.endpoint.handle_event(ch, ev) {
                    slot.conn.handle_event(cev);
                }
            }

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
                            slot.rx_streams.insert(
                                sid,
                                MuxFrameDecoder::new(self.max_frame_bytes, self.with_crc),
                            );
                        }
                    }
                    Event::Stream(StreamEvent::Readable { id }) => {
                        slot.rx_streams.entry(id).or_insert_with(|| {
                            MuxFrameDecoder::new(self.max_frame_bytes, self.with_crc)
                        });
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
                                                on_inbound(InboundControl {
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
                    let wire = encode_mux_frame(frame.channel, &frame.payload, self.with_crc);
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

            for _ in 0..64 {
                self.tx_scratch.clear();
                let Some(transmit) = slot.conn.poll_transmit(now, 1, &mut self.tx_scratch) else {
                    break;
                };
                let len = transmit.size.min(self.tx_scratch.len());
                self.tx_datagrams
                    .push_back((transmit.destination, self.tx_scratch[..len].to_vec()));
            }

            while let Some(ev) = slot.conn.poll_endpoint_events() {
                if let Some(cev) = self.endpoint.handle_event(ch, ev) {
                    slot.conn.handle_event(cev);
                }
            }

            if slot.conn.is_drained() {
                drained.push((ch, slot.remote));
            }
        }

        for (ch, remote) in drained {
            self.conns.remove(&ch);
            if self.peer_handles.get(&remote).copied() == Some(ch) {
                self.peer_handles.remove(&remote);
            }
        }
    }
}
