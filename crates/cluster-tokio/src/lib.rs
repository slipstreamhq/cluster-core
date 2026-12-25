//! Multi-transport Tokio host driver for [`cluster_core`].
//!
//! Runs any pure `#![no_std]` [`PartitionedApp`] / [`cluster_core::MetalApp`] unchanged on Tokio
//! over Ops-selected transports:
//! - [`TokioTransportKind::Udp`]: split UDP sockets (IPv4 & IPv6)
//! - [`TokioTransportKind::TcpMux`]: single-port TCP priority mux (zero UDP)
//! - [`TokioTransportKind::MtlsMux`] (`feature = "tls"`): single-port TLS 1.3
//!   mutual-TLS priority mux (zero UDP, passes `ClusterProfile::ZeroTrustMtls`)
//! - [`TokioTransportKind::QuicMux`] (`feature = "quic"`): single-port QUIC v1
//!   encrypted priority mux with separate control/bulk streams (passes
//!   `ClusterProfile::QuicMesh`)
//!
//! Includes durable CRC32C local disk WAL (`journal-core`), direct peer-to-peer
//! chunked tablet handoff (`DirectPeerStream`), optional S3 snapshot checkpoints /
//! cold-node hydration (`s3-tokio`), transparent HTTP/1.1 or HTTPS/mTLS cross-node
//! forwarding (`http1-core`, IPv4 & IPv6), and fail-closed [`cluster_core::ClusterPolicy`]
//! validation at startup.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

#[cfg(feature = "quic")]
pub mod quic;
pub mod transport;

use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cluster_core::{
    AppOutcome, AppRequest, AppResponse, BootstrapStepOutcome, ClusterAction, ClusterBootConfig,
    ClusterEngine, ControlChannel, DeferredAppTask, DiscoveryObject, DiscoveryObjectStore,
    DiscoveryStoreError, InboundControl, LocalWalStore, NodeRuntimeInfo, PartitionedApp,
    PeerCapabilities, S3DiscoveryConfig, S3DiscoveryOrchestrator, SeedPeer, SharedPolicyHook,
    TransportCapabilities, encode_forwarded_request_head, gc_obsolete_snapshots, http_status_line,
    hydrate_latest_snapshot,
};
use glommio_cluster_inspect::{AdminConfig, AdminMode, NvmeInspect};
use http1_core::{
    Http1ResponseDecoder, encode_response, find_header_end, parse_content_length,
    parse_request_head,
};
use s3_core::{ObjectStore, ObjectStoreError, PutCondition, S3Client, S3CoreConfig};
use s3_tokio::{TokioS3Clock, TokioS3HttpClient, s3_client_tokio};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinHandle,
    time,
};
#[cfg(feature = "tls")]
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(feature = "quic")]
pub use crate::quic::TokioQuicConfig;
#[cfg(feature = "tls")]
pub use crate::transport::{DEFAULT_CLUSTER_MUX_ALPN, TokioTlsConfig};
pub use crate::transport::{TokioControlTransport, TokioTransportKind};

const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const DEFAULT_DISCOVERY_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_DISCOVERY_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_ASYNC_APP_TASKS: usize = 64;

/// Boxed `Send` future returned by [`TokioAsyncAppHandler`] for [`AppOutcome::DeferAsync`].
pub type TokioAsyncAppFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'static>>;

/// Async handler executing off-control-loop I/O (e.g., Postgres, S3, HTTP) for
/// [`AppOutcome::DeferAsync`] without stalling Raft/SWIM heartbeats.
pub type TokioAsyncAppHandler =
    Arc<dyn Fn(DeferredAppTask) -> TokioAsyncAppFuture + Send + Sync + 'static>;

/// Configuration for hosting a [`ClusterEngine`] + [`PartitionedApp`] node on Tokio.
#[derive(Clone)]
pub struct TokioHostConfig {
    /// Cluster topology, Ops policy, ports, seeds, admin, and S3 configuration.
    pub boot: ClusterBootConfig,
    /// Local bind IP address (IPv4 or IPv6, for example `127.0.0.1` or `::1`).
    pub bind_ip: IpAddr,
    /// Selected control-plane transport (`Udp`, `TcpMux`, or `MtlsMux`).
    pub transport: TokioTransportKind,
    /// Optional local directory for durable `journal-core` Raft and tablet WAL files.
    pub data_dir: Option<PathBuf>,
    /// Optional explicit boot epoch override (`None` uses `boot.node_epoch` or UTC Unix seconds).
    pub node_epoch: Option<u64>,
    /// Periodic engine and app tick interval (default `20ms`).
    pub tick_interval: Duration,
    /// Timeout for HTTP client reads/writes and transparent peer forwarding (default `3s`).
    pub http_timeout: Duration,
    /// Maximum accepted HTTP request/forwarded response body bytes (default `1 MiB`).
    pub max_http_body_bytes: usize,
    /// Periodic S3 dynamic membership heartbeat & seed poll interval (default `2s`).
    pub discovery_poll_interval: Duration,
    /// Maximum wait for S3 `bootstrap_expect` peer convergence at cold boot (default `30s`).
    pub discovery_bootstrap_timeout: Duration,
    /// Optional custom Ops [`SharedPolicyHook`] enforced on transport startup,
    /// inbound peer packets, peer admission, and rebalance migrations.
    pub policy_hook: Option<SharedPolicyHook>,
    /// Optional TLS 1.3 mTLS configuration for encrypting the app HTTP listener
    /// and transparent cross-node request forwarding (`https://`).
    #[cfg(feature = "tls")]
    pub app_tls: Option<TokioTlsConfig>,
    /// Optional asynchronous off-control-loop I/O handler invoked when
    /// [`PartitionedApp::handle_http`] returns [`AppOutcome::DeferAsync`].
    pub async_handler: Option<TokioAsyncAppHandler>,
}

impl fmt::Debug for TokioHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioHostConfig")
            .field("boot", &self.boot)
            .field("bind_ip", &self.bind_ip)
            .field("transport", &self.transport)
            .field("data_dir", &self.data_dir)
            .field("node_epoch", &self.node_epoch)
            .field("tick_interval", &self.tick_interval)
            .field("http_timeout", &self.http_timeout)
            .field("max_http_body_bytes", &self.max_http_body_bytes)
            .field("has_async_handler", &self.async_handler.is_some())
            .finish()
    }
}

impl TokioHostConfig {
    /// Creates a [`TokioHostConfig`] with default UDP transport, tick, and HTTP limits.
    #[must_use]
    pub fn new(boot: ClusterBootConfig, bind_ip: IpAddr) -> Self {
        Self {
            boot,
            bind_ip,
            transport: TokioTransportKind::Udp,
            data_dir: None,
            node_epoch: None,
            tick_interval: DEFAULT_TICK_INTERVAL,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            max_http_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            discovery_poll_interval: DEFAULT_DISCOVERY_POLL_INTERVAL,
            discovery_bootstrap_timeout: DEFAULT_DISCOVERY_BOOTSTRAP_TIMEOUT,
            policy_hook: None,
            #[cfg(feature = "tls")]
            app_tls: None,
            async_handler: None,
        }
    }

    /// Attaches an asynchronous off-control-loop I/O handler for [`AppOutcome::DeferAsync`].
    #[must_use]
    pub fn with_async_handler<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(DeferredAppTask) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, String>> + Send + 'static,
    {
        self.async_handler = Some(Arc::new(move |task| Box::pin(handler(task))));
        self
    }

    /// Attaches a custom fail-closed Ops [`SharedPolicyHook`] to this node.
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }

    /// Overrides the periodic S3 dynamic membership poll interval.
    #[must_use]
    pub const fn with_discovery_poll_interval(mut self, interval: Duration) -> Self {
        self.discovery_poll_interval = interval;
        self
    }

    /// Overrides the cold-boot S3 `bootstrap_expect` timeout.
    #[must_use]
    pub const fn with_discovery_bootstrap_timeout(mut self, timeout: Duration) -> Self {
        self.discovery_bootstrap_timeout = timeout;
        self
    }

    /// Selects the control-plane transport (`Udp`, `TcpMux`, `MtlsMux`, or `QuicMux`).
    #[must_use]
    pub fn with_transport(mut self, transport: TokioTransportKind) -> Self {
        self.transport = transport;
        self
    }

    /// Enables TLS 1.3 mTLS encryption for both the app listener and cross-node
    /// transparent HTTP forwarding.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_app_tls(mut self, tls: TokioTlsConfig) -> Self {
        self.app_tls = Some(tls);
        self
    }

    /// Configures a local directory for CRC32C `journal-core` WAL persistence.
    #[must_use]
    pub fn with_data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Configures an explicit monotonic boot epoch.
    #[must_use]
    pub const fn with_node_epoch(mut self, epoch: u64) -> Self {
        self.node_epoch = Some(epoch);
        self
    }
}

/// Handle to a running Tokio-hosted cluster node.
#[derive(Debug)]
pub struct TokioClusterNodeHandle {
    node_id: u32,
    swim_addr: SocketAddr,
    raft_addr: SocketAddr,
    app_addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
    transport_caps: TransportCapabilities,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl TokioClusterNodeHandle {
    /// Resolved cluster node ID.
    #[must_use]
    pub const fn node_id(&self) -> u32 {
        self.node_id
    }

    /// Bound SWIM gossip (or 1-port mux) socket address.
    #[must_use]
    pub const fn swim_addr(&self) -> SocketAddr {
        self.swim_addr
    }

    /// Bound Raft consensus (or 1-port mux) socket address.
    #[must_use]
    pub const fn raft_addr(&self) -> SocketAddr {
        self.raft_addr
    }

    /// Primary control socket address (equals `swim_addr` / 1-port mux address).
    #[must_use]
    pub const fn control_addr(&self) -> SocketAddr {
        self.swim_addr
    }

    /// Bound application HTTP TCP address.
    #[must_use]
    pub const fn app_addr(&self) -> SocketAddr {
        self.app_addr
    }

    /// Bound admin HTTP TCP address (`Some` for dedicated or shared mode, `None` when disabled).
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Capabilities of the active control transport.
    #[must_use]
    pub const fn transport_capabilities(&self) -> TransportCapabilities {
        self.transport_caps
    }

    /// Gracefully stops all node tasks and awaits socket release.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in std::mem::take(&mut self.tasks) {
            let _ = task.await;
        }
    }
}

impl Drop for TokioClusterNodeHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

enum CoordinatorEvent {
    Control(InboundControl),
    AppHttp {
        method: String,
        path: String,
        raw_path: String,
        body: Vec<u8>,
        forwarded: bool,
        no_forward: bool,
        reply: oneshot::Sender<AppOutcome>,
    },
    AsyncAppComplete {
        task: DeferredAppTask,
        result: Result<Vec<u8>, String>,
        reply: oneshot::Sender<AppOutcome>,
    },
    AdminHttp {
        path: String,
        reply: oneshot::Sender<Option<(&'static str, &'static str, Vec<u8>)>>,
    },
    S3PutDone {
        tablet_id: u32,
        key: String,
        etag: Option<String>,
        bytes: u64,
        latency_ms: u64,
        for_drain_epoch: Option<u64>,
        ok: bool,
        error: Option<String>,
    },
    S3HydrateDone {
        tablet_id: u32,
        key: Option<String>,
        etag: Option<String>,
        snapshot_bytes: Option<Vec<u8>>,
        latency_ms: u64,
        ok: bool,
        error: Option<String>,
    },
    DiscoveredSeeds(Vec<SeedPeer>),
}

type BootstrapDiscoveryResult = Result<(Vec<u32>, Vec<SeedPeer>), String>;

struct S3StoreAdapter<'a, S>(&'a S);

impl<S: ObjectStore> DiscoveryObjectStore for S3StoreAdapter<'_, S> {
    async fn put_overwrite(&self, key: &str, bytes: Vec<u8>) -> Result<(), DiscoveryStoreError> {
        self.0
            .put(key, bytes, PutCondition::Overwrite)
            .await
            .map(|_| ())
            .map_err(map_store_err)
    }

    async fn put_if_not_exists(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DiscoveryStoreError> {
        self.0
            .put(key, bytes, PutCondition::IfNotExists)
            .await
            .map(|_| ())
            .map_err(map_store_err)
    }

    async fn get_object(&self, key: &str) -> Result<DiscoveryObject, DiscoveryStoreError> {
        let got = self.0.get(key).await.map_err(map_store_err)?;
        Ok(DiscoveryObject {
            etag: got.etag,
            bytes: got.bytes,
        })
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, DiscoveryStoreError> {
        let objs = self.0.list_prefix(prefix).await.map_err(map_store_err)?;
        Ok(objs.into_iter().map(|o| o.key).collect())
    }

    async fn delete_object(&self, key: &str) -> Result<(), DiscoveryStoreError> {
        self.0.delete(key).await.map_err(map_store_err)
    }
}

fn map_store_err(err: ObjectStoreError) -> DiscoveryStoreError {
    match &err {
        ObjectStoreError::NotFound(m) => DiscoveryStoreError::NotFound(m.clone()),
        ObjectStoreError::PreconditionFailed { .. } => {
            DiscoveryStoreError::PreconditionFailed(err.to_string())
        }
        _ => DiscoveryStoreError::Other(err.to_string()),
    }
}

enum S3Job {
    Put {
        tablet_id: u32,
        key: String,
        bytes: Vec<u8>,
        for_drain_epoch: Option<u64>,
    },
    Hydrate {
        tablet_id: u32,
        prefix: String,
    },
    GcSnapshots {
        prefix: String,
        confirmed_key: String,
        retain_count: usize,
    },
    BootstrapDiscovery {
        timeout: Duration,
        reply: oneshot::Sender<BootstrapDiscoveryResult>,
    },
}

#[derive(Default)]
struct AtomicWalStats {
    wal_frames: AtomicU64,
    wal_bytes: AtomicU64,
    last_fua_us: AtomicU64,
    max_fua_us: AtomicU64,
}

impl AtomicWalStats {
    fn update_from(&self, snap: NvmeInspect) {
        self.wal_frames.store(snap.wal_frames, Ordering::Relaxed);
        self.wal_bytes.store(snap.wal_bytes, Ordering::Relaxed);
        self.last_fua_us.store(snap.last_fua_us, Ordering::Relaxed);
        self.max_fua_us.store(snap.max_fua_us, Ordering::Relaxed);
    }

    fn inspect(&self) -> NvmeInspect {
        NvmeInspect {
            enabled: true,
            wal_frames: self.wal_frames.load(Ordering::Relaxed),
            wal_bytes: self.wal_bytes.load(Ordering::Relaxed),
            last_fua_us: self.last_fua_us.load(Ordering::Relaxed),
            max_fua_us: self.max_fua_us.load(Ordering::Relaxed),
        }
    }
}

enum WalCmd {
    AppendRaft {
        bytes: Vec<u8>,
        now_ns: u64,
        reply: oneshot::Sender<io::Result<()>>,
    },
    AppendTablet {
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: Vec<u8>,
        now_ns: u64,
        reply: oneshot::Sender<io::Result<()>>,
    },
    CompactTablet {
        tablet_id: u32,
        epoch: u64,
        checkpointed_lsn: u64,
    },
}

/// Non-blocking FIFO `LocalWalStore` wrapper offloading all blocking filesystem
/// writes, `sync_data()` barriers, and crash-atomic WAL compactions onto a
/// dedicated `tokio::task::spawn_blocking` worker thread.
struct AsyncTokioWal {
    tx: mpsc::UnboundedSender<WalCmd>,
    stats: Arc<AtomicWalStats>,
}

impl AsyncTokioWal {
    fn spawn(mut store: LocalWalStore, tasks: &mut Vec<JoinHandle<()>>) -> Self {
        let stats = Arc::new(AtomicWalStats::default());
        stats.update_from(store.inspect());
        let stats_bg = Arc::clone(&stats);
        let (tx, mut rx) = mpsc::unbounded_channel::<WalCmd>();
        tasks.push(tokio::task::spawn_blocking(move || {
            while let Some(cmd) = rx.blocking_recv() {
                match cmd {
                    WalCmd::AppendRaft {
                        bytes,
                        now_ns,
                        reply,
                    } => {
                        let res = store.append_raft(&bytes, now_ns);
                        stats_bg.update_from(store.inspect());
                        let _ = reply.send(res);
                    }
                    WalCmd::AppendTablet {
                        tablet_id,
                        epoch,
                        lsn,
                        payload,
                        now_ns,
                        reply,
                    } => {
                        let res = store.append_tablet(tablet_id, epoch, lsn, &payload, now_ns);
                        stats_bg.update_from(store.inspect());
                        let _ = reply.send(res);
                    }
                    WalCmd::CompactTablet {
                        tablet_id,
                        epoch,
                        checkpointed_lsn,
                    } => {
                        let _ = store.record_tablet_checkpoint(tablet_id, epoch, checkpointed_lsn);
                        stats_bg.update_from(store.inspect());
                    }
                }
            }
        }));
        Self { tx, stats }
    }

    async fn append_raft(&self, bytes: Vec<u8>, now_ns: u64) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WalCmd::AppendRaft {
                bytes,
                now_ns,
                reply: tx,
            })
            .map_err(|_| io::Error::other("wal worker closed"))?;
        rx.await
            .map_err(|_| io::Error::other("wal worker dropped"))?
    }

    async fn append_tablet(
        &self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: Vec<u8>,
        now_ns: u64,
    ) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WalCmd::AppendTablet {
                tablet_id,
                epoch,
                lsn,
                payload,
                now_ns,
                reply: tx,
            })
            .map_err(|_| io::Error::other("wal worker closed"))?;
        rx.await
            .map_err(|_| io::Error::other("wal worker dropped"))?
    }

    fn compact_tablet(&self, tablet_id: u32, epoch: u64, checkpointed_lsn: u64) {
        let _ = self.tx.send(WalCmd::CompactTablet {
            tablet_id,
            epoch,
            checkpointed_lsn,
        });
    }

    fn inspect(&self) -> NvmeInspect {
        self.stats.inspect()
    }
}

struct PendingDurableReply {
    reply: oneshot::Sender<AppOutcome>,
    response: AppResponse,
}

struct ActionExecResult {
    tablet_wal_ok: bool,
    durable_completions: Vec<ClusterAction>,
}

/// Spawns a live Tokio-hosted cluster node running `app` over the Ops-selected
/// [`TokioTransportKind`] (`Udp`, `TcpMux`, or `MtlsMux`), TCP HTTP/1.1,
/// optional `journal-core` WAL, and optional `s3-tokio` S3 storage.
///
/// Fails closed at startup with [`io::ErrorKind::PermissionDenied`] if the
/// selected transport or Raft durability violates `cfg.boot.policy`.
pub async fn spawn_tokio_cluster_node<A>(
    mut app: A,
    mut cfg: TokioHostConfig,
) -> io::Result<TokioClusterNodeHandle>
where
    A: PartitionedApp + Send + 'static,
    A::Partition: Send + 'static,
{
    let transport_caps = cfg.transport.capabilities();
    // Fail-closed policy validation BEFORE binding sockets or opening WAL files.
    cfg.boot
        .policy
        .validate_transport(&transport_caps, cfg.policy_hook.as_deref())
        .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;
    cfg.boot
        .policy
        .validate_raft_persistence(cfg.data_dir.is_some())
        .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;

    // Open & validate WAL durability off the async reactor BEFORE binding sockets
    // or spawning transport tasks, so corrupt WAL fail-closed errors never leak
    // bound listeners or background tasks.
    let (wal_store, recovered_wal) = match &cfg.data_dir {
        Some(dir) => {
            let dir_owned = dir.clone();
            let (w, rec) = tokio::task::spawn_blocking(move || {
                LocalWalStore::open_with_tablet_wal(&dir_owned)
            })
            .await
            .map_err(|e| io::Error::other(format!("wal open join: {e}")))??;
            (Some(w), Some(rec))
        }
        None => (None, None),
    };
    let recovered_raft = recovered_wal.as_ref().and_then(|r| r.raft_state.clone());
    let recovered_tablet_records = recovered_wal
        .map(|r| r.tablet_records)
        .unwrap_or_default();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut transport = TokioControlTransport::bind_with_policy(
        cfg.transport.clone(),
        cfg.bind_ip,
        cfg.boot.swim_port,
        cfg.boot.raft_port,
        cfg.boot.mux_port,
        cfg.boot.policy.transport.max_frame_bytes,
        cfg.boot.policy.transport.control_priority_reserved_pct,
        cfg.boot.policy.security.require_crc32c,
        Some(&cfg.boot.policy),
        shutdown_rx.clone(),
    )
    .await?;

    let app_listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.app_port)).await?;
    let swim_addr = transport.swim_addr();
    let raft_addr = transport.raft_addr();
    let app_addr = app_listener.local_addr()?;

    cfg.boot.swim_port = swim_addr.port();
    cfg.boot.raft_port = raft_addr.port();
    if transport_caps.single_port_mux {
        cfg.boot.mux_port = Some(swim_addr.port());
    }
    cfg.boot.app_port = app_addr.port();

    let (admin_listener, admin_addr) = match cfg.boot.admin.mode {
        AdminMode::DedicatedPort { port } => {
            let listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, port)).await?;
            let bound = listener.local_addr()?;
            cfg.boot.admin = AdminConfig::dedicated(bound.port(), cfg.boot.admin.prefix.clone());
            (Some(listener), Some(bound))
        }
        AdminMode::SharedPort => (None, Some(app_addr)),
        AdminMode::Disabled => (None, None),
    };

    let boot_instant = Instant::now();
    let now_unix = unix_now_secs();
    let node_epoch = cfg
        .node_epoch
        .or(cfg.boot.node_epoch)
        .unwrap_or_else(|| now_unix.max(1));
    let resolved_node_id = cfg.boot.resolve_node_id(cfg.bind_ip);
    let service_name = String::from(app.service_name());

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<CoordinatorEvent>();
    let mut tasks = transport.take_tasks();
    let wal = wal_store.map(|store| AsyncTokioWal::spawn(store, &mut tasks));
    let transport = Arc::new(transport);

    // Optional S3 worker backed by `s3-tokio` (also drives dynamic S3 membership discovery).
    let discovery_cfg = S3DiscoveryConfig::from_boot_config(
        &cfg.boot,
        resolved_node_id,
        node_epoch,
        swim_addr,
        app_addr,
        cfg.discovery_poll_interval,
    );

    let s3_tx = if cfg.boot.s3_enabled() {
        let s3_cfg = S3CoreConfig::new(
            cfg.boot.s3_endpoint.clone(),
            cfg.boot.s3_bucket.clone(),
            cfg.boot
                .s3_static_access_key
                .clone()
                .unwrap_or_else(|| String::from("local")),
            cfg.boot
                .s3_static_secret_key
                .clone()
                .unwrap_or_else(|| String::from("local")),
        )
        .with_region(cfg.boot.s3_region.clone())
        .with_virtual_host_style(!cfg.boot.s3_path_style);
        let client = s3_client_tokio(s3_cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("s3 config: {e}")))?;
        let (tx, rx) = mpsc::unbounded_channel::<S3Job>();
        let handle = tokio::runtime::Handle::current();
        let ev_tx_s3 = ev_tx.clone();
        let shutdown_s3 = shutdown_rx.clone();
        let disc_bg = discovery_cfg.clone();
        tasks.push(tokio::task::spawn_blocking(move || {
            let local = tokio::task::LocalSet::new();
            handle.block_on(local.run_until(s3_worker_loop(
                client,
                rx,
                ev_tx_s3,
                shutdown_s3,
                disc_bg,
            )));
        }));
        Some(tx)
    } else {
        None
    };

    // Perform atomic S3 bootstrap voter election (`If-None-Match: *`) & seed discovery
    // before instantiating `ClusterEngine` when dynamic S3 discovery is enabled.
    if discovery_cfg.is_some()
        && (cfg.boot.initial_voters.is_empty() || cfg.boot.seeds.is_empty())
        && let Some(ref tx) = s3_tx
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = tx.send(S3Job::BootstrapDiscovery {
            timeout: cfg.discovery_bootstrap_timeout,
            reply: reply_tx,
        });
        let (voters, discovered_seeds) = reply_rx
            .await
            .map_err(|_| io::Error::other("s3 discovery worker terminated during bootstrap"))?
            .map_err(io::Error::other)?;
        S3DiscoveryOrchestrator::merge_bootstrap_into_config(
            &mut cfg.boot,
            voters,
            discovered_seeds,
        );
    }

    let mut engine = ClusterEngine::<A::Partition>::with_capabilities_and_hook(
        cfg.boot.clone(),
        cfg.bind_ip,
        node_epoch,
        PeerCapabilities::default(),
        cfg.policy_hook.clone(),
        recovered_raft.as_deref(),
        0,
    );
    if !recovered_tablet_records.is_empty() {
        let _ = engine.load_recovered_tablet_wal(recovered_tablet_records);
    }
    let node_id = engine.node_id();

    // Bridge inbound control transport frames into the coordinator channel.
    {
        let tx = ev_tx.clone();
        let tr = Arc::clone(&transport);
        let mut sh = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.changed() => {
                        if *sh.borrow() {
                            break;
                        }
                    }
                    res = tr.recv_envelope() => {
                        match res {
                            Ok(msg) => {
                                if tx.send(CoordinatorEvent::Control(msg)).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }));
    }

    // App HTTP (or HTTPS/mTLS) listener (+ shared admin routes when enabled).
    let shared_admin = matches!(cfg.boot.admin.mode, AdminMode::SharedPort);
    tasks.push(tokio::spawn(http_accept_loop(
        app_listener,
        ev_tx.clone(),
        shutdown_rx.clone(),
        shared_admin,
        false,
        cfg.http_timeout,
        cfg.max_http_body_bytes,
        #[cfg(feature = "tls")]
        cfg.app_tls.clone(),
    )));

    // Dedicated admin HTTP listener when enabled.
    if let Some(listener) = admin_listener {
        tasks.push(tokio::spawn(http_accept_loop(
            listener,
            ev_tx.clone(),
            shutdown_rx.clone(),
            true,
            true,
            cfg.http_timeout,
            cfg.max_http_body_bytes,
            #[cfg(feature = "tls")]
            None,
        )));
    }

    // Core coordinator task owning `ClusterEngine` + `PartitionedApp` with zero lock contention.
    let tick_interval = cfg.tick_interval.max(Duration::from_millis(5));
    let async_handler = cfg.async_handler.clone();
    let async_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ASYNC_APP_TASKS));
    let ev_tx_async = ev_tx.clone();
    let mut coord_shutdown = shutdown_rx.clone();
    let driver_label = String::from(transport_caps.name);
    let coord_task = tokio::spawn(async move {
        let mut ticker = time::interval(tick_interval);
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut app_requests = 0u64;
        let mut rx_packets = 0u64;
        let mut tx_packets = 0u64;
        let mut pending_durable_s3: BTreeMap<u64, PendingDurableReply> = BTreeMap::new();

        loop {
            tokio::select! {
                _ = coord_shutdown.changed() => {
                    if *coord_shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let elapsed = boot_instant.elapsed();
                    let now_ns = elapsed.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let now_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
                    let mut actions = engine.tick(now_ns);
                    actions.extend(engine.dispatch_app_tick(&mut app, now_ms, now_ns));
                    let res = execute_actions(
                        actions,
                        &transport,
                        &wal,
                        &s3_tx,
                        now_ns,
                        &mut tx_packets,
                    )
                    .await;
                    finish_durable_s3_completions(
                        res.durable_completions,
                        &mut engine,
                        &wal,
                        &mut pending_durable_s3,
                        now_ns,
                    )
                    .await;
                }
                maybe_ev = ev_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    let elapsed = boot_instant.elapsed();
                    let now_ns = elapsed.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let now_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;

                    let actions = match ev {
                        CoordinatorEvent::Control(msg) => {
                            rx_packets = rx_packets.saturating_add(1);
                            match msg.channel {
                                ControlChannel::Swim => {
                                    engine.on_swim_udp(msg.from_addr, &msg.payload, now_ns)
                                }
                                ControlChannel::Raft => {
                                    engine.on_raft_udp(msg.from_addr, &msg.payload, now_ns)
                                }
                                ControlChannel::Handoff => {
                                    engine.on_handoff_packet(msg.from_addr, &msg.payload, now_ns)
                                }
                                ControlChannel::Admin | ControlChannel::AppData => Vec::new(),
                            }
                        }
                        CoordinatorEvent::AppHttp {
                            method,
                            path,
                            raw_path,
                            body,
                            forwarded,
                            no_forward,
                            reply,
                        } => {
                            app_requests = app_requests.saturating_add(1);
                            let req = AppRequest {
                                method: &method,
                                path: &path,
                                raw_path: &raw_path,
                                body: &body,
                                forwarded,
                                no_forward,
                            };
                            let (outcome, acts) = engine.dispatch_http(&mut app, &req, now_ns);
                            match outcome {
                                AppOutcome::PersistThenRespond {
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    response,
                                } => {
                                    let res = execute_actions(
                                        acts,
                                        &transport,
                                        &wal,
                                        &s3_tx,
                                        now_ns,
                                        &mut tx_packets,
                                    )
                                    .await;
                                    if !res.tablet_wal_ok {
                                        engine.abort_staged_write(tablet_id, lsn, false);
                                        let _ = reply.send(AppOutcome::Respond(
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "wal_persist_failed",
                                            ),
                                        ));
                                    } else {
                                        let commit_ns = boot_instant
                                            .elapsed()
                                            .as_nanos()
                                            .min(u128::from(u64::MAX))
                                            as u64;
                                        match engine.commit_staged_write(
                                            tablet_id, epoch, lsn, commit_ns,
                                        ) {
                                            Ok(_) => {
                                                let _ = reply.send(AppOutcome::Respond(response));
                                            }
                                            Err(err) => {
                                                let _ = reply.send(AppOutcome::Respond(
                                                    AppResponse::error_json(
                                                        "503 Service Unavailable",
                                                        err,
                                                    ),
                                                ));
                                            }
                                        }
                                    }
                                }
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    tablet_id,
                                    lsn,
                                    response,
                                    ..
                                } => {
                                    if s3_tx.is_none() {
                                        engine.abort_staged_write(tablet_id, lsn, false);
                                        let _ = reply.send(AppOutcome::Respond(
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "s3_not_enabled",
                                            ),
                                        ));
                                    } else {
                                        pending_durable_s3.insert(
                                            durable_write_id,
                                            PendingDurableReply { reply, response },
                                        );
                                        let res = execute_actions(
                                            acts,
                                            &transport,
                                            &wal,
                                            &s3_tx,
                                            now_ns,
                                            &mut tx_packets,
                                        )
                                        .await;
                                        finish_durable_s3_completions(
                                            res.durable_completions,
                                            &mut engine,
                                            &wal,
                                            &mut pending_durable_s3,
                                            now_ns,
                                        )
                                        .await;
                                    }
                                }
                                AppOutcome::DeferAsync(task) => {
                                    let res = execute_actions(
                                        acts,
                                        &transport,
                                        &wal,
                                        &s3_tx,
                                        now_ns,
                                        &mut tx_packets,
                                    )
                                    .await;
                                    finish_durable_s3_completions(
                                        res.durable_completions,
                                        &mut engine,
                                        &wal,
                                        &mut pending_durable_s3,
                                        now_ns,
                                    )
                                    .await;
                                    match &async_handler {
                                        Some(handler) => {
                                            if let Ok(permit) =
                                                Arc::clone(&async_sem).try_acquire_owned()
                                            {
                                                let handler = Arc::clone(handler);
                                                let tx = ev_tx_async.clone();
                                                tokio::spawn(async move {
                                                    let _permit = permit;
                                                    let result = handler(task.clone()).await;
                                                    let _ = tx.send(
                                                        CoordinatorEvent::AsyncAppComplete {
                                                            task,
                                                            result,
                                                            reply,
                                                        },
                                                    );
                                                });
                                            } else {
                                                let _ = reply.send(AppOutcome::Respond(
                                                    AppResponse::error_json(
                                                        "429 Too Many Requests",
                                                        "async_io_concurrency_limit",
                                                    ),
                                                ));
                                            }
                                        }
                                        None => {
                                            let _ = ev_tx_async.send(
                                                CoordinatorEvent::AsyncAppComplete {
                                                    task,
                                                    result: Err(String::from(
                                                        "async_io_handler_not_configured",
                                                    )),
                                                    reply,
                                                },
                                            );
                                        }
                                    }
                                }
                                other => {
                                    let res = execute_actions(
                                        acts,
                                        &transport,
                                        &wal,
                                        &s3_tx,
                                        now_ns,
                                        &mut tx_packets,
                                    )
                                    .await;
                                    finish_durable_s3_completions(
                                        res.durable_completions,
                                        &mut engine,
                                        &wal,
                                        &mut pending_durable_s3,
                                        now_ns,
                                    )
                                    .await;
                                    let _ = reply.send(other);
                                }
                            }
                            Vec::new()
                        }
                        CoordinatorEvent::AsyncAppComplete {
                            task,
                            result,
                            reply,
                        } => {
                            let (outcome, acts) =
                                engine.dispatch_async_complete(&mut app, &task, result, now_ns);
                            match outcome {
                                AppOutcome::PersistThenRespond {
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    response,
                                } => {
                                    let res = execute_actions(
                                        acts,
                                        &transport,
                                        &wal,
                                        &s3_tx,
                                        now_ns,
                                        &mut tx_packets,
                                    )
                                    .await;
                                    if !res.tablet_wal_ok {
                                        engine.abort_staged_write(tablet_id, lsn, false);
                                        let _ = reply.send(AppOutcome::Respond(
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "wal_persist_failed",
                                            ),
                                        ));
                                    } else {
                                        let commit_ns = boot_instant
                                            .elapsed()
                                            .as_nanos()
                                            .min(u128::from(u64::MAX))
                                            as u64;
                                        match engine.commit_staged_write(
                                            tablet_id, epoch, lsn, commit_ns,
                                        ) {
                                            Ok(_) => {
                                                let _ = reply.send(AppOutcome::Respond(response));
                                            }
                                            Err(err) => {
                                                let _ = reply.send(AppOutcome::Respond(
                                                    AppResponse::error_json(
                                                        "503 Service Unavailable",
                                                        err,
                                                    ),
                                                ));
                                            }
                                        }
                                    }
                                }
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    tablet_id,
                                    lsn,
                                    response,
                                    ..
                                } => {
                                    if s3_tx.is_none() {
                                        engine.abort_staged_write(tablet_id, lsn, false);
                                        let _ = reply.send(AppOutcome::Respond(
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "s3_not_enabled",
                                            ),
                                        ));
                                    } else {
                                        pending_durable_s3.insert(
                                            durable_write_id,
                                            PendingDurableReply { reply, response },
                                        );
                                        let res = execute_actions(
                                            acts,
                                            &transport,
                                            &wal,
                                            &s3_tx,
                                            now_ns,
                                            &mut tx_packets,
                                        )
                                        .await;
                                        finish_durable_s3_completions(
                                            res.durable_completions,
                                            &mut engine,
                                            &wal,
                                            &mut pending_durable_s3,
                                            now_ns,
                                        )
                                        .await;
                                    }
                                }
                                AppOutcome::DeferAsync(_) => {
                                    let _ = reply.send(AppOutcome::Respond(
                                        AppResponse::error_json(
                                            "500 Internal Server Error",
                                            "nested_defer_async_not_supported",
                                        ),
                                    ));
                                }
                                other => {
                                    let res = execute_actions(
                                        acts,
                                        &transport,
                                        &wal,
                                        &s3_tx,
                                        now_ns,
                                        &mut tx_packets,
                                    )
                                    .await;
                                    finish_durable_s3_completions(
                                        res.durable_completions,
                                        &mut engine,
                                        &wal,
                                        &mut pending_durable_s3,
                                        now_ns,
                                    )
                                    .await;
                                    let _ = reply.send(other);
                                }
                            }
                            Vec::new()
                        }
                        CoordinatorEvent::AdminHttp { path, reply } => {
                            let rt = NodeRuntimeInfo {
                                runtime: String::from("tokio"),
                                service_name: service_name.clone(),
                                arch: String::from(std::env::consts::ARCH),
                                nic_driver: driver_label.clone(),
                                uptime_ms: now_ms,
                                unix_secs: unix_now_secs(),
                                cores: 1,
                                nvme: wal
                                    .as_ref()
                                    .map_or_else(NvmeInspect::default, AsyncTokioWal::inspect),
                                net_rx_packets: rx_packets,
                                net_tx_packets: tx_packets,
                                net_tx_drops: 0,
                                app_requests,
                            };
                            let _ = reply.send(engine.handle_admin_http(&path, &rt));
                            Vec::new()
                        }
                        CoordinatorEvent::S3PutDone {
                            tablet_id,
                            key,
                            etag,
                            bytes,
                            latency_ms,
                            for_drain_epoch,
                            ok,
                            error,
                        } => engine.on_s3_put_complete(
                            tablet_id,
                            key,
                            etag,
                            bytes,
                            latency_ms,
                            for_drain_epoch,
                            ok,
                            error,
                            now_ns,
                        ),
                        CoordinatorEvent::S3HydrateDone {
                            tablet_id,
                            key,
                            etag,
                            snapshot_bytes,
                            latency_ms,
                            ok,
                            error,
                        } => engine.on_s3_hydrate_complete(
                            tablet_id,
                            key,
                            etag,
                            snapshot_bytes,
                            latency_ms,
                            ok,
                            error,
                            now_ns,
                        ),
                        CoordinatorEvent::DiscoveredSeeds(seeds) => {
                            engine.ingest_discovered_seeds(&seeds, now_ns)
                        }
                    };

                    if !actions.is_empty() {
                        let res = execute_actions(
                            actions,
                            &transport,
                            &wal,
                            &s3_tx,
                            now_ns,
                            &mut tx_packets,
                        )
                        .await;
                        finish_durable_s3_completions(
                            res.durable_completions,
                            &mut engine,
                            &wal,
                            &mut pending_durable_s3,
                            now_ns,
                        )
                        .await;
                    }
                }
            }
        }
    });
    tasks.push(coord_task);

    Ok(TokioClusterNodeHandle {
        node_id,
        swim_addr,
        raft_addr,
        app_addr,
        admin_addr,
        transport_caps,
        shutdown_tx,
        tasks,
    })
}

async fn finish_durable_s3_completions<P: cluster_core::PartitionState>(
    completions: Vec<ClusterAction>,
    engine: &mut ClusterEngine<P>,
    wal: &Option<AsyncTokioWal>,
    pending_durable_s3: &mut BTreeMap<u64, PendingDurableReply>,
    now_ns: u64,
) {
    for act in completions {
        let ClusterAction::CompleteDurableS3Write(done) = act else {
            continue;
        };
        let Some(pending) = pending_durable_s3.remove(&done.durable_write_id) else {
            if !done.ok {
                engine.abort_staged_write(done.tablet_id, done.lsn, false);
            }
            continue;
        };
        if !done.ok {
            let msg = done.error.as_deref().unwrap_or("s3_durable_write_failed");
            let _ = pending.reply.send(AppOutcome::Respond(AppResponse::error_json(
                "503 Service Unavailable",
                msg,
            )));
            continue;
        }
        if let Some(w) = wal.as_ref()
            && w.append_tablet(
                done.tablet_id,
                done.epoch,
                done.lsn,
                done.wal_payload,
                now_ns,
            )
            .await
            .is_err()
        {
            engine.abort_staged_write(done.tablet_id, done.lsn, false);
            let _ = pending.reply.send(AppOutcome::Respond(AppResponse::error_json(
                "503 Service Unavailable",
                "wal_persist_failed",
            )));
            continue;
        }
        match engine.commit_staged_durable_s3(
            done.tablet_id,
            done.epoch,
            done.lsn,
            done.key,
            done.etag,
            now_ns,
        ) {
            Ok(_) => {
                let _ = pending.reply.send(AppOutcome::Respond(pending.response));
            }
            Err(err) => {
                let _ = pending.reply.send(AppOutcome::Respond(AppResponse::error_json(
                    "503 Service Unavailable",
                    err,
                )));
            }
        }
    }
}

async fn execute_actions(
    actions: Vec<ClusterAction>,
    transport: &TokioControlTransport,
    wal: &Option<AsyncTokioWal>,
    s3_tx: &Option<mpsc::UnboundedSender<S3Job>>,
    now_ns: u64,
    tx_packets: &mut u64,
) -> ActionExecResult {
    // Pass 1: persist WAL frames off-executor BEFORE emitting any control packets
    // (Raft Persist-Before-Send and tablet WAL Persist-Before-ACK invariants).
    let mut raft_persist_ok = true;
    let mut tablet_wal_ok = true;
    for act in &actions {
        match act {
            ClusterAction::PersistRaftState { bytes } => {
                if let Some(w) = wal.as_ref()
                    && w.append_raft(bytes.clone(), now_ns).await.is_err()
                {
                    raft_persist_ok = false;
                }
            }
            ClusterAction::PersistTabletWal {
                tablet_id,
                epoch,
                lsn,
                payload,
            } => {
                if let Some(w) = wal.as_ref()
                    && w.append_tablet(*tablet_id, *epoch, *lsn, payload.clone(), now_ns)
                        .await
                        .is_err()
                {
                    tablet_wal_ok = false;
                }
            }
            ClusterAction::CompactTabletWal {
                tablet_id,
                epoch,
                checkpointed_lsn,
            } => {
                if let Some(w) = wal.as_ref() {
                    w.compact_tablet(*tablet_id, *epoch, *checkpointed_lsn);
                }
            }
            _ => {}
        }
    }

    // Pass 2: transmit control envelopes, dispatch S3 jobs, and collect durable S3 completions.
    let mut durable_completions = Vec::new();
    for act in actions {
        match act.into_control_envelope() {
            Ok(env) => {
                if !raft_persist_ok && env.channel == ControlChannel::Raft {
                    continue;
                }
                if transport.send_envelope(env).await.is_ok() {
                    *tx_packets = tx_packets.saturating_add(1);
                }
            }
            Err(ClusterAction::S3PutTabletSnapshot {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
                ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.send(S3Job::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    });
                }
            }
            Err(ClusterAction::S3HydrateTablet {
                tablet_id, prefix, ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.send(S3Job::Hydrate { tablet_id, prefix });
                }
            }
            Err(ClusterAction::S3GcTabletSnapshots {
                prefix,
                confirmed_key,
                retain_count,
                ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.send(S3Job::GcSnapshots {
                        prefix,
                        confirmed_key,
                        retain_count,
                    });
                }
            }
            Err(done @ ClusterAction::CompleteDurableS3Write(_)) => {
                durable_completions.push(done);
            }
            Err(_) => {}
        }
    }
    ActionExecResult {
        tablet_wal_ok,
        durable_completions,
    }
}

async fn s3_run_bootstrap_discovery(
    client: &S3Client<TokioS3HttpClient, TokioS3Clock>,
    orch: &S3DiscoveryOrchestrator,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(Vec<u32>, Vec<SeedPeer>), String> {
    let store = S3StoreAdapter(client);
    let deadline = Instant::now() + timeout;
    loop {
        if *shutdown.borrow() {
            return Err(String::from("shutdown during S3 bootstrap discovery"));
        }
        match orch.bootstrap_step(&store, unix_now_secs()).await {
            BootstrapStepOutcome::JoinedExisting { voters, seeds }
            | BootstrapStepOutcome::WonLock { voters, seeds } => return Ok((voters, seeds)),
            BootstrapStepOutcome::RetryImmediate => continue,
            BootstrapStepOutcome::Pending { .. } => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out after {}ms waiting for S3 bootstrap_expect={} peers",
                timeout.as_millis(),
                orch.config().bootstrap_expect
            ));
        }
        let step = orch.config().poll_interval.min(Duration::from_millis(150));
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Err(String::from("shutdown during S3 bootstrap discovery"));
                }
            }
            _ = time::sleep(step) => {}
        }
    }
}

async fn s3_worker_loop(
    client: S3Client<TokioS3HttpClient, TokioS3Clock>,
    mut rx: mpsc::UnboundedReceiver<S3Job>,
    ev_tx: mpsc::UnboundedSender<CoordinatorEvent>,
    mut shutdown: watch::Receiver<bool>,
    discovery: Option<S3DiscoveryConfig>,
) {
    let orch = discovery.map(S3DiscoveryOrchestrator::new);
    let poll_every = orch
        .as_ref()
        .map_or(Duration::from_secs(3600), |o| o.config().poll_interval);
    let mut disc_ticker = time::interval(poll_every);
    disc_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut bootstrap_done = orch.is_none();

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = disc_ticker.tick(), if orch.is_some() && bootstrap_done => {
                if let Some(ref o) = orch {
                    let seeds = o.refresh_seeds(&S3StoreAdapter(&client), unix_now_secs()).await;
                    if !seeds.is_empty() && ev_tx.send(CoordinatorEvent::DiscoveredSeeds(seeds)).is_err() {
                        break;
                    }
                }
            }
            job = rx.recv() => {
                let Some(job) = job else {
                    break;
                };
                let started = Instant::now();
                match job {
                    S3Job::BootstrapDiscovery { timeout, reply } => {
                        let res = if let Some(ref o) = orch {
                            s3_run_bootstrap_discovery(&client, o, timeout, &mut shutdown).await
                        } else {
                            Err(String::from("S3 discovery not configured"))
                        };
                        bootstrap_done = true;
                        let _ = reply.send(res);
                    }
                    S3Job::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    } => {
                        let len = bytes.len() as u64;
                        let res = client.put(&key, bytes, PutCondition::Overwrite).await;
                        let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        let ev = match res {
                            Ok(meta) => CoordinatorEvent::S3PutDone {
                                tablet_id,
                                key,
                                etag: Some(meta.etag),
                                bytes: len,
                                latency_ms,
                                for_drain_epoch,
                                ok: true,
                                error: None,
                            },
                            Err(err) => CoordinatorEvent::S3PutDone {
                                tablet_id,
                                key,
                                etag: None,
                                bytes: len,
                                latency_ms,
                                for_drain_epoch,
                                ok: false,
                                error: Some(err.to_string()),
                            },
                        };
                        if ev_tx.send(ev).is_err() {
                            break;
                        }
                    }
                    S3Job::GcSnapshots {
                        prefix,
                        confirmed_key,
                        retain_count,
                    } => {
                        let _ = gc_obsolete_snapshots(
                            &S3StoreAdapter(&client),
                            &prefix,
                            &confirmed_key,
                            retain_count,
                        )
                        .await;
                    }
                    S3Job::Hydrate { tablet_id, prefix } => {
                        let res = hydrate_latest_snapshot(&S3StoreAdapter(&client), &prefix).await;
                        let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        let ev = match res {
                            Ok(Some((key, etag, data))) => CoordinatorEvent::S3HydrateDone {
                                tablet_id,
                                key: Some(key),
                                etag: Some(etag),
                                snapshot_bytes: Some(data),
                                latency_ms,
                                ok: true,
                                error: None,
                            },
                            Ok(None) => CoordinatorEvent::S3HydrateDone {
                                tablet_id,
                                key: None,
                                etag: None,
                                snapshot_bytes: None,
                                latency_ms,
                                ok: true,
                                error: None,
                            },
                            Err(err) => CoordinatorEvent::S3HydrateDone {
                                tablet_id,
                                key: None,
                                etag: None,
                                snapshot_bytes: None,
                                latency_ms,
                                ok: false,
                                error: Some(err.to_string()),
                            },
                        };
                        if ev_tx.send(ev).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Best-effort clean deregistration from S3 discovery on graceful shutdown.
    if let Some(ref o) = orch {
        o.deregister_self(&S3StoreAdapter(&client)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn http_accept_loop(
    listener: TcpListener,
    ev_tx: mpsc::UnboundedSender<CoordinatorEvent>,
    mut shutdown: watch::Receiver<bool>,
    allow_admin: bool,
    admin_only: bool,
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] app_tls: Option<TokioTlsConfig>,
) {
    #[cfg(feature = "tls")]
    let acceptor = app_tls
        .as_ref()
        .map(|cfg| TlsAcceptor::from(Arc::clone(&cfg.server_config)));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let tx = ev_tx.clone();
                #[cfg(feature = "tls")]
                let acc = acceptor.clone();
                #[cfg(feature = "tls")]
                let fwd_tls = app_tls.clone();
                tokio::spawn(async move {
                    #[cfg(feature = "tls")]
                    if let Some(acceptor) = acc {
                        if let Ok(Ok(tls_stream)) = time::timeout(timeout, acceptor.accept(stream)).await {
                            let _ = time::timeout(
                                timeout,
                                handle_http_conn(
                                    tls_stream,
                                    tx,
                                    allow_admin,
                                    admin_only,
                                    timeout,
                                    max_body,
                                    fwd_tls,
                                ),
                            )
                            .await;
                        }
                        return;
                    }
                    let _ = time::timeout(
                        timeout,
                        handle_http_conn(
                            stream,
                            tx,
                            allow_admin,
                            admin_only,
                            timeout,
                            max_body,
                            #[cfg(feature = "tls")]
                            fwd_tls,
                        ),
                    )
                    .await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ev_tx: mpsc::UnboundedSender<CoordinatorEvent>,
    allow_admin: bool,
    admin_only: bool,
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] fwd_tls: Option<TokioTlsConfig>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"header too large\n",
            )
            .await?;
            return Ok(());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let Ok(head) = parse_request_head(&buf[..hdr_end]) else {
        write_response(&mut stream, "400 Bad Request", "text/plain", b"bad request\n").await?;
        return Ok(());
    };
    let content_len = match parse_content_length(head.headers_raw) {
        Ok(Some(len)) if len <= max_body => len,
        Ok(Some(_)) => {
            write_response(
                &mut stream,
                "413 Payload Too Large",
                "text/plain",
                b"payload too large\n",
            )
            .await?;
            return Ok(());
        }
        Ok(None) => 0,
        Err(_) => {
            write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"invalid content-length\n",
            )
            .await?;
            return Ok(());
        }
    };

    let method = head.method.to_owned();
    let path = head.path.to_owned();
    let raw_path = head.raw_path.to_owned();
    let parsed_flags =
        AppRequest::from_http_parts(&method, &path, &raw_path, head.headers_raw, &[]);
    let forwarded = parsed_flags.forwarded;
    let no_forward = parsed_flags.no_forward;

    let mut body = buf.split_off(hdr_end + 4);
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > max_body {
            write_response(
                &mut stream,
                "413 Payload Too Large",
                "text/plain",
                b"payload too large\n",
            )
            .await?;
            return Ok(());
        }
    }
    body.truncate(content_len);

    if allow_admin {
        let (tx, rx) = oneshot::channel();
        if ev_tx
            .send(CoordinatorEvent::AdminHttp {
                path: path.clone(),
                reply: tx,
            })
            .is_ok()
            && let Ok(Some((status, ct, resp_body))) = rx.await
        {
            write_response(&mut stream, status, ct, &resp_body).await?;
            return Ok(());
        }
        if admin_only {
            write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n").await?;
            return Ok(());
        }
    }

    let (tx, rx) = oneshot::channel();
    if ev_tx
        .send(CoordinatorEvent::AppHttp {
            method: method.clone(),
            path,
            raw_path: raw_path.clone(),
            body: body.clone(),
            forwarded,
            no_forward,
            reply: tx,
        })
        .is_err()
    {
        write_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain",
            b"shutting down\n",
        )
        .await?;
        return Ok(());
    }

    let Ok(outcome) = rx.await else {
        write_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain",
            b"unavailable\n",
        )
        .await?;
        return Ok(());
    };

    match outcome {
        AppOutcome::Respond(resp) | AppOutcome::PersistThenRespond { response: resp, .. } => {
            write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
        }
        AppOutcome::DeferDurableS3 { .. } | AppOutcome::DeferAsync(_) => {
            let resp = AppResponse::error_json(
                "500 Internal Server Error",
                "unresolved_deferred_outcome",
            );
            write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
        }
        AppOutcome::Forward {
            owner_http_addr, ..
        } => {
            match forward_http_request(
                owner_http_addr,
                &method,
                &raw_path,
                &body,
                timeout,
                max_body,
                #[cfg(feature = "tls")]
                fwd_tls.as_ref(),
            )
            .await
            {
                Ok((status, ct, resp_body)) => {
                    write_response(&mut stream, status, &ct, &resp_body).await?;
                }
                Err(err) => {
                    let resp =
                        AppResponse::error_json("502 Bad Gateway", &format!("forward_failed: {err}"));
                    write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
                }
            }
        }
        AppOutcome::ForwardLocalCore { .. } => {
            let resp = AppResponse::service_unavailable("local shard forwarding not active");
            write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
        }
    }
    Ok(())
}

async fn forward_http_request(
    owner_addr: SocketAddr,
    method: &str,
    raw_path: &str,
    body: &[u8],
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] fwd_tls: Option<&TokioTlsConfig>,
) -> Result<(&'static str, String, Vec<u8>), String> {
    #[cfg(feature = "tls")]
    let scheme = if fwd_tls.is_some() { "https" } else { "http" };
    #[cfg(not(feature = "tls"))]
    let scheme = "http";
    let head = encode_forwarded_request_head(scheme, owner_addr, method, raw_path, body.len())?;

    let tcp = time::timeout(timeout, TcpStream::connect(owner_addr))
        .await
        .map_err(|_| String::from("connect timeout"))?
        .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_nodelay(true);

    #[cfg(feature = "tls")]
    if let Some(tls_cfg) = fwd_tls {
        let connector = TlsConnector::from(Arc::clone(&tls_cfg.client_config));
        let mut tls = time::timeout(
            timeout,
            connector.connect(tls_cfg.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| String::from("tls handshake timeout"))?
        .map_err(|e| format!("tls handshake: {e}"))?;
        return forward_over_stream(&mut tls, method, &head, body, max_body).await;
    }

    let mut tcp = tcp;
    forward_over_stream(&mut tcp, method, &head, body, max_body).await
}

async fn forward_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    head: &[u8],
    body: &[u8],
    max_body: usize,
) -> Result<(&'static str, String, Vec<u8>), String> {
    stream
        .write_all(head)
        .await
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut decoder = Http1ResponseDecoder::new(method, max_body);
    let mut tmp = [0u8; 4096];
    let wire = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break decoder.finish_eof().map_err(|e| format!("{e}"))?;
        }
        if decoder.feed(&tmp[..n]).map_err(|e| format!("{e}"))? {
            break decoder.into_response().map_err(|e| format!("{e}"))?;
        }
    };
    let ct = wire
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| String::from("application/octet-stream"));
    Ok((http_status_line(wire.status), ct, wire.body))
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(128 + body.len());
    encode_response(status, content_type, body, false, None, &mut wire);
    stream.write_all(&wire).await?;
    stream.flush().await
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs())
}
