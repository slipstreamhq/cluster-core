//! Multi-transport implementations of [`cluster_core::ControlTransport`] on Tokio:
//! - [`TokioTransportKind::Udp`]: split UDP sockets for SWIM/Handoff and Raft (IPv4 & IPv6).
//! - [`TokioTransportKind::TcpMux`]: single-port TCP priority multiplexed transport
//!   using [`MuxFrameDecoder`] + [`MuxOutboundQueue`] (zero UDP).
//! - [`TokioTransportKind::MtlsMux`] (`feature = "tls"`): single-port TLS 1.3 mutual-TLS
//!   priority multiplexed transport using `tokio-rustls` + `WebPkiClientVerifier` (zero UDP,
//!   passes [`cluster_core::ClusterProfile::ZeroTrustMtls`] fail-closed checks).
//! - [`TokioTransportKind::QuicMux`] (`feature = "quic"`): single-port QUIC v1 encrypted
//!   priority multiplexed transport using `quinn-proto` + dual control/bulk QUIC streams
//!   (passes [`cluster_core::ClusterProfile::QuicMesh`] fail-closed checks).

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

#[cfg(not(feature = "quic"))]
use cluster_core::IpCidr;
use cluster_core::{
    ClusterPolicy, ControlChannel, ControlEnvelope, ControlTransport, InboundControl,
    IpFamilyPolicy, MuxFrame, MuxFrameDecoder, MuxOutboundQueue, TransportCapabilities,
    TransportError, encode_mux_frame,
};
#[cfg(feature = "tls")]
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
#[cfg(feature = "tls")]
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Notify, mpsc, watch},
    task::JoinHandle,
    time,
};
#[cfg(feature = "tls")]
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(feature = "quic")]
use crate::quic::{PeerAddrFilter, TokioQuicConfig, run_quic_mux_driver};

#[cfg(not(feature = "quic"))]
#[derive(Clone, Debug)]
struct PeerAddrFilter {
    ip_family: IpFamilyPolicy,
    allowed_cidrs: Vec<IpCidr>,
}

#[cfg(not(feature = "quic"))]
impl PeerAddrFilter {
    fn allows(&self, addr: SocketAddr) -> bool {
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

fn filter_from_policy(policy: Option<&ClusterPolicy>) -> PeerAddrFilter {
    match policy {
        Some(p) => PeerAddrFilter {
            ip_family: p.transport.ip_family,
            allowed_cidrs: p.security.allowed_peer_cidrs.clone(),
        },
        None => PeerAddrFilter {
            ip_family: IpFamilyPolicy::DualStack,
            allowed_cidrs: Vec::new(),
        },
    }
}

const MAX_UDP_PACKET_BYTES: usize = 65_535;
const MUX_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const MUX_RECONNECT_BACKOFF: Duration = Duration::from_millis(80);
const MUX_OUTBOUND_QUEUE_CAP: usize = 256;

/// Default ALPN protocol identifier negotiated by `cluster-tokio` 1-port mTLS mux links.
#[cfg(feature = "tls")]
pub const DEFAULT_CLUSTER_MUX_ALPN: &[u8] = b"cluster-core-mux/1";

/// Strict TLS 1.3 mutual-TLS configuration for [`TokioTransportKind::MtlsMux`].
#[cfg(feature = "tls")]
#[derive(Clone)]
pub struct TokioTlsConfig {
    /// Server-side [`rustls::ServerConfig`] requiring client certificate verification.
    pub server_config: Arc<ServerConfig>,
    /// Client-side [`rustls::ClientConfig`] presenting this node's client certificate.
    pub client_config: Arc<ClientConfig>,
    /// Verified server DNS or IP [`ServerName`] for outbound dials.
    pub server_name: ServerName<'static>,
}

#[cfg(feature = "tls")]
impl fmt::Debug for TokioTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioTlsConfig")
            .field("server_name", &self.server_name)
            .finish()
    }
}

#[cfg(feature = "tls")]
impl TokioTlsConfig {
    /// Wraps pre-built [`ServerConfig`], [`ClientConfig`], and [`ServerName`].
    #[must_use]
    pub fn new(
        server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            server_config,
            client_config,
            server_name,
        }
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from PEM CA, node certificate
    /// chain, and private key material.
    pub fn from_pem_mtls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        let ca_certs = parse_pem_certs(ca_pem)?;
        let node_certs = parse_pem_certs(cert_pem)?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("key pem: {e}")))?;
        Self::from_der_mtls(ca_certs, node_certs, key, server_name)
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from DER CA, node certificate
    /// chain, and private key material.
    pub fn from_der_mtls(
        ca_certs: Vec<CertificateDer<'static>>,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        let sni = ServerName::try_from(server_name.as_ref().to_owned()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("server name: {e}"))
        })?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("add ca cert: {e}"))
            })?;
        }
        let root_arc = Arc::new(root_store);
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&root_arc),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("client verifier: {e}"),
            )
        })?;

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain.clone(), private_key.clone_key())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("server cert: {e}")))?;
        server_cfg.alpn_protocols = vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()];
        server_cfg.max_early_data_size = 0;

        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_root_certificates(root_arc)
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("client cert: {e}")))?;
        client_cfg.alpn_protocols = vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()];

        Ok(Self::new(Arc::new(server_cfg), Arc::new(client_cfg), sni))
    }
}

#[cfg(feature = "tls")]
fn parse_pem_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("cert pem: {e}")))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PEM contained zero certificates",
        ));
    }
    Ok(out)
}

/// Ops-selectable control-plane transport backend for [`crate::spawn_tokio_cluster_node`].
#[derive(Clone, Debug, Default)]
pub enum TokioTransportKind {
    /// Split UDP sockets for SWIM/Handoff and Raft (low-latency private VPC default).
    #[default]
    Udp,
    /// Single-port plaintext TCP priority mux (`MuxFrameDecoder` + `MuxOutboundQueue`, zero UDP).
    TcpMux,
    /// Single-port TLS 1.3 mutual-TLS priority mux (zero UDP, passes `ZeroTrustMtls`).
    #[cfg(feature = "tls")]
    MtlsMux(TokioTlsConfig),
    /// Single-port QUIC v1 encrypted priority mux with separate control/bulk streams
    /// (passes `QuicMesh`, zero cross-lane HOL blocking).
    #[cfg(feature = "quic")]
    QuicMux(TokioQuicConfig),
}

impl TokioTransportKind {
    /// Returns the declared [`TransportCapabilities`] checked fail-closed against `ClusterPolicy`.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        match self {
            Self::Udp => TransportCapabilities::udp("tokio-udp"),
            Self::TcpMux => TransportCapabilities::tcp_mux("tokio-tcp-mux"),
            #[cfg(feature = "tls")]
            Self::MtlsMux(_) => TransportCapabilities::mtls_mux("tokio-mtls-mux"),
            #[cfg(feature = "quic")]
            Self::QuicMux(cfg) => TransportCapabilities::quic_mux("tokio-quic-mux", cfg.mutual_tls),
        }
    }
}

#[derive(Debug)]
struct PeerMuxLane {
    queue: Mutex<MuxOutboundQueue>,
    notify: Notify,
}

impl PeerMuxLane {
    fn new(priority_reserved_pct: u8) -> Self {
        Self {
            queue: Mutex::new(MuxOutboundQueue::new(
                MUX_OUTBOUND_QUEUE_CAP,
                priority_reserved_pct,
            )),
            notify: Notify::new(),
        }
    }

    async fn enqueue(&self, frame: MuxFrame) {
        {
            let mut q = self.queue.lock().await;
            let _ = q.push(frame);
        }
        self.notify.notify_one();
    }

    async fn next_frame(&self, shutdown: &mut watch::Receiver<bool>) -> Option<MuxFrame> {
        loop {
            {
                let mut q = self.queue.lock().await;
                if let Some(frame) = q.pop() {
                    return Some(frame);
                }
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return None;
                    }
                }
                _ = self.notify.notified() => {}
            }
        }
    }
}

enum TransportBackend {
    Udp {
        swim_sock: Arc<UdpSocket>,
        raft_sock: Arc<UdpSocket>,
    },
    Mux {
        #[cfg(feature = "tls")]
        tls: Option<TokioTlsConfig>,
        peers: Arc<Mutex<HashMap<SocketAddr, Arc<PeerMuxLane>>>>,
        priority_reserved_pct: u8,
        with_crc: bool,
        shutdown_rx: watch::Receiver<bool>,
    },
    #[cfg(feature = "quic")]
    Quic {
        outbound_tx: mpsc::UnboundedSender<ControlEnvelope>,
    },
}

/// Live Tokio [`ControlTransport`] supporting UDP, 1-port TCP Mux, and 1-port TLS 1.3 mTLS Mux.
pub struct TokioControlTransport {
    caps: TransportCapabilities,
    swim_addr: SocketAddr,
    raft_addr: SocketAddr,
    backend: TransportBackend,
    inbound_rx: Mutex<mpsc::UnboundedReceiver<InboundControl>>,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for TokioControlTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioControlTransport")
            .field("name", &self.caps.name)
            .field("swim_addr", &self.swim_addr)
            .field("raft_addr", &self.raft_addr)
            .finish()
    }
}

impl TokioControlTransport {
    /// Binds and starts the configured Tokio transport backend (`Udp`, `TcpMux`,
    /// `MtlsMux`, or `QuicMux`) with default (unrestricted) peer admission.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind(
        kind: TokioTransportKind,
        bind_ip: IpAddr,
        swim_port: u16,
        raft_port: u16,
        mux_port: Option<u16>,
        max_frame_bytes: usize,
        priority_reserved_pct: u8,
        with_crc: bool,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Self> {
        Self::bind_with_policy(
            kind,
            bind_ip,
            swim_port,
            raft_port,
            mux_port,
            max_frame_bytes,
            priority_reserved_pct,
            with_crc,
            None,
            shutdown_rx,
        )
        .await
    }

    /// Binds and starts the configured Tokio transport backend (`Udp`, `TcpMux`,
    /// `MtlsMux`, or `QuicMux`), enforcing pre-handshake IP-family and CIDR
    /// allowlist rules from `policy` whenever supplied.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_with_policy(
        kind: TokioTransportKind,
        bind_ip: IpAddr,
        swim_port: u16,
        raft_port: u16,
        mux_port: Option<u16>,
        max_frame_bytes: usize,
        priority_reserved_pct: u8,
        with_crc: bool,
        policy: Option<&ClusterPolicy>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Self> {
        let caps = kind.capabilities();
        let filter = filter_from_policy(policy);
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut tasks = Vec::new();

        match kind {
            TokioTransportKind::Udp => {
                let swim_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, swim_port)).await?);
                let raft_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, raft_port)).await?);
                let swim_addr = swim_sock.local_addr()?;
                let raft_addr = raft_sock.local_addr()?;

                tasks.push(tokio::spawn(udp_rx_loop(
                    Arc::clone(&swim_sock),
                    inbound_tx.clone(),
                    shutdown_rx.clone(),
                    filter.clone(),
                    true,
                )));
                tasks.push(tokio::spawn(udp_rx_loop(
                    Arc::clone(&raft_sock),
                    inbound_tx,
                    shutdown_rx,
                    filter,
                    false,
                )));

                Ok(Self {
                    caps,
                    swim_addr,
                    raft_addr,
                    backend: TransportBackend::Udp {
                        swim_sock,
                        raft_sock,
                    },
                    inbound_rx: Mutex::new(inbound_rx),
                    tasks,
                })
            }
            TokioTransportKind::TcpMux => {
                let port = mux_port.unwrap_or(swim_port);
                let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
                let bound = listener.local_addr()?;
                tasks.push(tokio::spawn(mux_accept_loop_plain(
                    listener,
                    inbound_tx,
                    shutdown_rx.clone(),
                    filter,
                    max_frame_bytes,
                    with_crc,
                )));
                Ok(Self {
                    caps,
                    swim_addr: bound,
                    raft_addr: bound,
                    backend: TransportBackend::Mux {
                        #[cfg(feature = "tls")]
                        tls: None,
                        peers: Arc::new(Mutex::new(HashMap::new())),
                        priority_reserved_pct,
                        with_crc,
                        shutdown_rx,
                    },
                    inbound_rx: Mutex::new(inbound_rx),
                    tasks,
                })
            }
            #[cfg(feature = "tls")]
            TokioTransportKind::MtlsMux(tls_cfg) => {
                let port = mux_port.unwrap_or(swim_port);
                let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
                let bound = listener.local_addr()?;
                let acceptor = TlsAcceptor::from(Arc::clone(&tls_cfg.server_config));
                tasks.push(tokio::spawn(mux_accept_loop_tls(
                    listener,
                    acceptor,
                    inbound_tx,
                    shutdown_rx.clone(),
                    filter,
                    max_frame_bytes,
                    with_crc,
                )));
                Ok(Self {
                    caps,
                    swim_addr: bound,
                    raft_addr: bound,
                    backend: TransportBackend::Mux {
                        tls: Some(tls_cfg),
                        peers: Arc::new(Mutex::new(HashMap::new())),
                        priority_reserved_pct,
                        with_crc,
                        shutdown_rx,
                    },
                    inbound_rx: Mutex::new(inbound_rx),
                    tasks,
                })
            }
            #[cfg(feature = "quic")]
            TokioTransportKind::QuicMux(quic_cfg) => {
                let port = mux_port.unwrap_or(swim_port);
                let sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, port)).await?);
                let bound = sock.local_addr()?;
                let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
                tasks.push(tokio::spawn(run_quic_mux_driver(
                    sock,
                    quic_cfg,
                    outbound_rx,
                    inbound_tx,
                    shutdown_rx,
                    filter,
                    max_frame_bytes,
                    priority_reserved_pct,
                    with_crc,
                )));
                Ok(Self {
                    caps,
                    swim_addr: bound,
                    raft_addr: bound,
                    backend: TransportBackend::Quic { outbound_tx },
                    inbound_rx: Mutex::new(inbound_rx),
                    tasks,
                })
            }
        }
    }

    /// Bound SWIM (or 1-port mux) socket address.
    #[inline]
    #[must_use]
    pub const fn swim_addr(&self) -> SocketAddr {
        self.swim_addr
    }

    /// Bound Raft (or 1-port mux) socket address.
    #[inline]
    #[must_use]
    pub const fn raft_addr(&self) -> SocketAddr {
        self.raft_addr
    }

    /// Sends one control envelope asynchronously over the bound backend.
    pub async fn send_envelope(&self, env: ControlEnvelope) -> Result<(), TransportError> {
        match &self.backend {
            TransportBackend::Udp {
                swim_sock,
                raft_sock,
            } => {
                let sock = match env.channel {
                    ControlChannel::Raft => raft_sock,
                    _ => swim_sock,
                };
                sock.send_to(&env.payload, env.to_addr)
                    .await
                    .map(|_| ())
                    .map_err(|e| TransportError::Io(e.to_string()))
            }
            TransportBackend::Mux {
                #[cfg(feature = "tls")]
                tls,
                peers,
                priority_reserved_pct,
                with_crc,
                shutdown_rx,
            } => {
                let lane = {
                    let mut guard = peers.lock().await;
                    if let Some(existing) = guard.get(&env.to_addr) {
                        Arc::clone(existing)
                    } else {
                        let lane = Arc::new(PeerMuxLane::new(*priority_reserved_pct));
                        guard.insert(env.to_addr, Arc::clone(&lane));
                        let lane_bg = Arc::clone(&lane);
                        let addr = env.to_addr;
                        let crc = *with_crc;
                        let shutdown = shutdown_rx.clone();
                        #[cfg(feature = "tls")]
                        let tls_clone = tls.clone();
                        tokio::spawn(async move {
                            #[cfg(feature = "tls")]
                            if let Some(tls_cfg) = tls_clone {
                                mux_peer_tx_loop_tls(addr, tls_cfg, lane_bg, crc, shutdown).await;
                                return;
                            }
                            mux_peer_tx_loop_plain(addr, lane_bg, crc, shutdown).await;
                        });
                        lane
                    }
                };
                lane.enqueue(MuxFrame {
                    channel: env.channel,
                    priority: env.channel.is_priority(),
                    payload: env.payload,
                })
                .await;
                Ok(())
            }
            #[cfg(feature = "quic")]
            TransportBackend::Quic { outbound_tx } => outbound_tx
                .send(env)
                .map_err(|_| TransportError::Closed),
        }
    }

    /// Receives the next inbound control packet/frame.
    pub async fn recv_envelope(&self) -> Result<InboundControl, TransportError> {
        let mut rx = self.inbound_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Takes ownership of background accept/rx task handles for clean node shutdown.
    pub fn take_tasks(&mut self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut self.tasks)
    }
}

impl ControlTransport for TokioControlTransport {
    fn capabilities(&self) -> TransportCapabilities {
        self.caps
    }

    fn local_addr(&self) -> SocketAddr {
        self.swim_addr
    }

    fn send_control<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>> {
        Box::pin(self.send_envelope(envelope))
    }

    fn recv_control<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<InboundControl, TransportError>> + 'a>> {
        Box::pin(self.recv_envelope())
    }
}

async fn udp_rx_loop(
    sock: Arc<UdpSocket>,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    filter: PeerAddrFilter,
    is_swim_sock: bool,
) {
    let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = res else {
                    continue;
                };
                if n < 5 || !filter.allows(from) {
                    continue;
                }
                let payload = buf[..n].to_vec();
                let channel = if !is_swim_sock {
                    ControlChannel::Raft
                } else if payload.len() >= 5 && (payload[4] == 20 || payload[4] == 21) {
                    ControlChannel::Handoff
                } else {
                    ControlChannel::Swim
                };
                if inbound_tx
                    .send(InboundControl {
                        from_addr: from,
                        channel,
                        payload,
                    })
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn mux_accept_loop_plain(
    listener: TcpListener,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    require_crc: bool,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, peer)) = res else {
                    continue;
                };
                if !filter.allows(peer) {
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nodelay(true);
                let tx = inbound_tx.clone();
                let sh = shutdown.clone();
                tokio::spawn(async move {
                    mux_read_stream(stream, peer, tx, sh, max_frame_bytes, require_crc).await;
                });
            }
        }
    }
}

#[cfg(feature = "tls")]
async fn mux_accept_loop_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    require_crc: bool,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((tcp, peer)) = res else {
                    continue;
                };
                if !filter.allows(peer) {
                    drop(tcp);
                    continue;
                }
                let _ = tcp.set_nodelay(true);
                let acc = acceptor.clone();
                let tx = inbound_tx.clone();
                let sh = shutdown.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(tls_stream)) =
                        time::timeout(MUX_DIAL_TIMEOUT, acc.accept(tcp)).await
                    {
                        mux_read_stream(tls_stream, peer, tx, sh, max_frame_bytes, require_crc)
                            .await;
                    }
                });
            }
        }
    }
}

async fn mux_read_stream<S: AsyncRead + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    inbound_tx: mpsc::UnboundedSender<InboundControl>,
    mut shutdown: watch::Receiver<bool>,
    max_frame_bytes: usize,
    require_crc: bool,
) {
    let mut decoder = MuxFrameDecoder::new(max_frame_bytes, require_crc);
    let mut tmp = [0u8; 8192];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = stream.read(&mut tmp) => {
                let Ok(n) = res else {
                    break;
                };
                if n == 0 {
                    break;
                }
                decoder.push_bytes(&tmp[..n]);
                loop {
                    match decoder.try_decode() {
                        Ok(Some(frame)) => {
                            if inbound_tx
                                .send(InboundControl {
                                    from_addr: peer,
                                    channel: frame.channel,
                                    payload: frame.payload,
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
            }
        }
    }
}

async fn mux_peer_tx_loop_plain(
    addr: SocketAddr,
    lane: Arc<PeerMuxLane>,
    with_crc: bool,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conn: Option<TcpStream> = None;
    while let Some(frame) = lane.next_frame(&mut shutdown).await {
        let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
        if let Some(ref mut s) = conn {
            if write_mux_wire(s, &wire).await.is_ok() {
                continue;
            }
            conn = None;
        }
        if let Ok(Ok(mut tcp)) = time::timeout(MUX_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = tcp.set_nodelay(true);
            if write_mux_wire(&mut tcp, &wire).await.is_ok() {
                conn = Some(tcp);
                continue;
            }
        }
        time::sleep(MUX_RECONNECT_BACKOFF).await;
    }
}

#[cfg(feature = "tls")]
async fn mux_peer_tx_loop_tls(
    addr: SocketAddr,
    tls_cfg: TokioTlsConfig,
    lane: Arc<PeerMuxLane>,
    with_crc: bool,
    mut shutdown: watch::Receiver<bool>,
) {
    let connector = TlsConnector::from(Arc::clone(&tls_cfg.client_config));
    let mut conn: Option<tokio_rustls::client::TlsStream<TcpStream>> = None;
    while let Some(frame) = lane.next_frame(&mut shutdown).await {
        let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
        if let Some(ref mut s) = conn {
            if write_mux_wire(s, &wire).await.is_ok() {
                continue;
            }
            conn = None;
        }
        if let Ok(Ok(tcp)) = time::timeout(MUX_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = tcp.set_nodelay(true);
            if let Ok(Ok(mut tls_stream)) = time::timeout(
                MUX_DIAL_TIMEOUT,
                connector.connect(tls_cfg.server_name.clone(), tcp),
            )
            .await
                && write_mux_wire(&mut tls_stream, &wire).await.is_ok()
            {
                conn = Some(tls_stream);
                continue;
            }
        }
        time::sleep(MUX_RECONNECT_BACKOFF).await;
    }
}

async fn write_mux_wire<S: AsyncWrite + Unpin>(stream: &mut S, wire: &[u8]) -> io::Result<()> {
    stream.write_all(wire).await?;
    stream.flush().await
}
