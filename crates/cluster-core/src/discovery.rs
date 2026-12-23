//! Pluggable `#![no_std]` cluster seed discovery ([`SeedDiscovery`],
//! [`StaticSeedDiscovery`], [`SeedDirectory`]) and complete node boot
//! configuration ([`ClusterBootConfig`]) supporting EC2 IMDSv2 `/latest/user-data`,
//! Ops [`ClusterPolicy`] profiles, IPv4/IPv6 seeds, and multi-endpoint advertising.

use alloc::{boxed::Box, collections::BTreeSet, string::String, sync::Arc, vec::Vec};
use core::{
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};

use glommio_cluster_inspect::{AdminConfig, DEFAULT_ADMIN_PORT, DEFAULT_ADMIN_PREFIX};
use spin::RwLock;

use crate::{
    peer::{EndpointRole, NodeEpoch, NodeId, PeerCapabilities, PeerDescriptor},
    policy::{
        ClusterPolicy, ClusterProfile, HandoffStrategy, IpCidr, IpFamilyPolicy, PlacementPolicy,
        SbrPolicy, TopologyMode,
    },
};

/// Default SWIM gossip port.
pub const DEFAULT_SWIM_PORT: u16 = 7946;
/// Default Raft consensus and tablet handoff port.
pub const DEFAULT_RAFT_PORT: u16 = 7947;
/// Default single-port multiplexed cluster port (`MuxCodec`).
pub const DEFAULT_MUX_PORT: u16 = 7948;
/// Default application HTTP/KV port.
pub const DEFAULT_APP_PORT: u16 = 8080;
/// Default number of virtual tablets across the cluster.
pub const DEFAULT_NUM_TABLETS: u32 = 16;
/// Hard ceiling on total seed addresses retained in [`SeedDirectory`].
pub const MAX_DISCOVERED_SEEDS: usize = 512;
/// Default periodic refresh interval for [`SeedDiscovery`] polling.
pub const DEFAULT_SEED_DISCOVERY_INTERVAL: Duration = Duration::from_secs(5);
/// Default TTL for dynamic S3 membership manifest entries before considered stale.
pub const DEFAULT_MEMBERSHIP_TTL: Duration = Duration::from_secs(30);
/// Hard anti-OOM ceiling on any single decoded PEM/DER TLS material blob (`64 KiB`).
pub const MAX_TLS_MATERIAL_BYTES: usize = 64 * 1024;

/// Declarative control-plane transport mode parsed from config / IMDSv2 `user_data`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootTransportMode {
    /// Split UDP sockets for SWIM/Handoff and Raft (default private VPC mode).
    #[default]
    Udp,
    /// Single-port plaintext TCP priority mux (zero UDP).
    TcpMux,
    /// Single-port TLS 1.3 mutual-TLS priority mux (zero UDP, passes `ZeroTrustMtls`).
    MtlsMux,
    /// Single-port QUIC v1 encrypted priority mux (passes `QuicMesh`).
    QuicMux,
}

impl BootTransportMode {
    /// Parses `transport=udp|tcp-mux|mtls-mux|quic-mux` from config or `user_data`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "udp" => Some(Self::Udp),
            "tcp" | "tcp-mux" | "mux" => Some(Self::TcpMux),
            "mtls" | "mtls-mux" | "tls" | "tls-mux" => Some(Self::MtlsMux),
            "quic" | "quic-mux" => Some(Self::QuicMux),
            _ => None,
        }
    }
}

/// Declarative TLS / mTLS certificate and private-key material parsed from
/// config or IMDSv2 `user_data`.
///
/// Private key bytes are strictly redacted from [`fmt::Debug`] output so secrets
/// are never leaked into serial or structured logs.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsBootMaterial {
    /// PEM or DER CA bundle authenticating cluster peers.
    pub ca_bytes: Vec<u8>,
    /// PEM or DER node certificate chain (leaf first).
    pub cert_bytes: Vec<u8>,
    /// PEM or DER node private key (redacted in `Debug`).
    pub key_bytes: Vec<u8>,
    /// Verified server DNS or IP SNI name used for outbound dials.
    pub server_name: String,
    /// Optional dedicated HTTPS/mTLS application listener port for encrypted VPC forwarding.
    pub tls_app_port: Option<u16>,
    /// When `true`, cross-node application forwarding uses `https://` with client auth.
    pub encrypt_app_forwarding: bool,
}

impl fmt::Debug for TlsBootMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsBootMaterial")
            .field("ca_bytes_len", &self.ca_bytes.len())
            .field("cert_bytes_len", &self.cert_bytes.len())
            .field("key_bytes_len", &self.key_bytes.len())
            .field("key_bytes", &"<redacted>")
            .field("server_name", &self.server_name)
            .field("tls_app_port", &self.tls_app_port)
            .field("encrypt_app_forwarding", &self.encrypt_app_forwarding)
            .finish()
    }
}

impl Default for TlsBootMaterial {
    fn default() -> Self {
        Self {
            ca_bytes: Vec::new(),
            cert_bytes: Vec::new(),
            key_bytes: Vec::new(),
            server_name: String::from("cluster.internal"),
            tls_app_port: None,
            encrypt_app_forwarding: false,
        }
    }
}

impl TlsBootMaterial {
    /// Returns `true` when CA, node certificate, and private key bytes are all populated.
    #[inline]
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.ca_bytes.is_empty() && !self.cert_bytes.is_empty() && !self.key_bytes.is_empty()
    }
}

/// Decodes standard RFC 4648 base64 (ignoring ASCII whitespace) up to `max_bytes`.
#[must_use]
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            if qlen < 2 || qlen + pad >= 4 {
                return None;
            }
            pad += 1;
            if qlen + pad == 4 {
                let needed = if pad == 1 { 2 } else { 1 };
                if out.len().saturating_add(needed) > max_bytes {
                    return None;
                }
                let n0 = quad[0];
                let n1 = quad[1];
                out.push((n0 << 2) | (n1 >> 4));
                if pad == 1 {
                    let n2 = quad[2];
                    out.push((n1 << 4) | (n2 >> 2));
                }
                qlen = 0;
                pad = 0;
            }
            continue;
        }
        if pad > 0 {
            return None;
        }
        let v = val(b)?;
        quad[qlen] = v;
        qlen += 1;
        if qlen == 4 {
            if out.len().saturating_add(3) > max_bytes {
                return None;
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            qlen = 0;
        }
    }
    if pad > 0 || qlen == 1 {
        return None;
    }
    if qlen == 2 {
        if out.len().saturating_add(1) > max_bytes {
            return None;
        }
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if qlen == 3 {
        if out.len().saturating_add(2) > max_bytes {
            return None;
        }
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }
    Some(out)
}

/// Dynamic cluster membership record persisted in S3 (or any object store) for
/// zero-hardcoded-IP Auto Scaling Group peer discovery across all runtimes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipManifestEntry {
    /// Cluster node ID.
    pub node_id: u32,
    /// Monotonic node boot epoch.
    pub node_epoch: u64,
    /// Availability zone / rack label.
    pub az: String,
    /// Primary control socket address (SWIM UDP or 1-port Mux/QUIC TCP/UDP, IPv4 or IPv6).
    pub control_addr: SocketAddr,
    /// Application HTTP/HTTPS data-plane socket address.
    pub app_addr: SocketAddr,
    /// Last heartbeat timestamp in UTC Unix seconds.
    pub updated_unix_secs: u64,
}

/// Returns the S3 prefix holding dynamic membership manifest records for `cluster_name`.
///
/// Defaults to `clusters/<cluster>/discovery/peers/`, matching the least-privilege
/// `clusters/<cluster>/*` IAM policy prefix without widening bucket permissions.
#[must_use]
pub fn membership_prefix(cluster_name: &str, custom_prefix: Option<&str>) -> String {
    if let Some(p) = custom_prefix {
        let trimmed = p.trim().trim_matches('/');
        if !trimmed.is_empty() {
            return alloc::format!("{trimmed}/");
        }
    }
    let clean = cluster_name.trim().trim_matches('/');
    if clean.is_empty() {
        String::from("clusters/default/discovery/peers/")
    } else {
        alloc::format!("clusters/{clean}/discovery/peers/")
    }
}

/// Returns the S3 object key for `node_id`'s membership manifest record.
#[must_use]
pub fn membership_object_key(
    cluster_name: &str,
    custom_prefix: Option<&str>,
    node_id: u32,
) -> String {
    let prefix = membership_prefix(cluster_name, custom_prefix);
    alloc::format!("{prefix}node-{node_id:010}.txt")
}

/// Returns the S3 object key used for atomic `If-None-Match: *` first-cluster
/// bootstrap voter election in elastic Auto Scaling Groups.
#[must_use]
pub fn bootstrap_lock_key(cluster_name: &str, custom_prefix: Option<&str>) -> String {
    if let Some(p) = custom_prefix {
        let trimmed = p.trim().trim_matches('/');
        if !trimmed.is_empty() {
            return alloc::format!("{trimmed}/bootstrap.lock");
        }
    }
    let clean = cluster_name.trim().trim_matches('/');
    if clean.is_empty() {
        String::from("clusters/default/discovery/bootstrap.lock")
    } else {
        alloc::format!("clusters/{clean}/discovery/bootstrap.lock")
    }
}

/// Encodes a [`MembershipManifestEntry`] into a deterministic ASCII `key=value` record.
#[must_use]
pub fn encode_membership_entry(entry: &MembershipManifestEntry) -> Vec<u8> {
    let az_clean: String = entry
        .az
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .take(64)
        .collect();
    alloc::format!(
        "v=1\nnode_id={}\nnode_epoch={}\naz={}\ncontrol_addr={}\napp_addr={}\nupdated_unix_secs={}\n",
        entry.node_id,
        entry.node_epoch,
        az_clean,
        entry.control_addr,
        entry.app_addr,
        entry.updated_unix_secs
    )
    .into_bytes()
}

/// Decodes a [`MembershipManifestEntry`] written by [`encode_membership_entry`].
#[must_use]
pub fn decode_membership_entry(raw: &[u8]) -> Option<MembershipManifestEntry> {
    if raw.len() > 4096 {
        return None;
    }
    let text = core::str::from_utf8(raw).ok()?;
    let mut node_id: Option<u32> = None;
    let mut node_epoch: Option<u64> = None;
    let mut az = String::new();
    let mut control_addr: Option<SocketAddr> = None;
    let mut app_addr: Option<SocketAddr> = None;
    let mut updated_unix_secs: Option<u64> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim() {
            "node_id" => node_id = v.trim().parse::<u32>().ok().filter(|&n| n > 0),
            "node_epoch" => node_epoch = v.trim().parse::<u64>().ok(),
            "az" => az = String::from(v.trim()),
            "control_addr" => control_addr = v.trim().parse::<SocketAddr>().ok(),
            "app_addr" => app_addr = v.trim().parse::<SocketAddr>().ok(),
            "updated_unix_secs" => updated_unix_secs = v.trim().parse::<u64>().ok(),
            _ => {}
        }
    }
    Some(MembershipManifestEntry {
        node_id: node_id?,
        node_epoch: node_epoch.unwrap_or(1).max(1),
        az,
        control_addr: control_addr?,
        app_addr: app_addr?,
        updated_unix_secs: updated_unix_secs?,
    })
}

/// Encodes an atomic bootstrap lock payload identifying the winning initial Raft
/// voter set (`voters` must be non-empty) and primary bootstrapper contact.
#[must_use]
pub fn encode_bootstrap_record(voters: &[u32], control_addr: SocketAddr) -> Vec<u8> {
    let mut csv = String::new();
    for (idx, id) in voters.iter().enumerate() {
        if idx > 0 {
            csv.push(',');
        }
        let _ = core::fmt::write(&mut csv, format_args!("{id}"));
    }
    alloc::format!("v=1\ninitial_voters={csv}\ncontrol_addr={control_addr}\n").into_bytes()
}

/// Decodes a bootstrap lock payload produced by [`encode_bootstrap_record`],
/// returning `(initial_voters, bootstrap_control_addr)`.
#[must_use]
pub fn decode_bootstrap_record(raw: &[u8]) -> Option<(Vec<u32>, SocketAddr)> {
    if raw.len() > 2048 {
        return None;
    }
    let text = core::str::from_utf8(raw).ok()?;
    let mut voters: Vec<u32> = Vec::new();
    let mut control_addr: Option<SocketAddr> = None;
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k.trim() {
            "initial_voters" | "bootstrap_node_id" => {
                voters.clear();
                for tok in v.split(',') {
                    if let Ok(n) = tok.trim().parse::<u32>()
                        && n > 0
                        && !voters.contains(&n)
                    {
                        voters.push(n);
                    }
                }
                voters.sort_unstable();
            }
            "control_addr" => control_addr = v.trim().parse::<SocketAddr>().ok(),
            _ => {}
        }
    }
    if voters.is_empty() {
        return None;
    }
    Some((voters, control_addr?))
}

/// Selects a deterministic, sorted initial Raft voter list of size `bootstrap_expect`
/// from fresh [`MembershipManifestEntry`] records (always including `self_node_id`),
/// returning `None` until at least `bootstrap_expect.max(1)` live distinct nodes exist.
#[must_use]
pub fn select_bootstrap_voters(
    entries: &[MembershipManifestEntry],
    self_node_id: u32,
    bootstrap_expect: usize,
    now_unix_secs: u64,
    ttl_secs: u64,
) -> Option<Vec<u32>> {
    let target = bootstrap_expect.max(1);
    let mut ids = BTreeSet::new();
    if self_node_id > 0 {
        ids.insert(self_node_id);
    }
    for entry in entries {
        if entry.node_id == 0 {
            continue;
        }
        if ttl_secs > 0 && now_unix_secs.saturating_sub(entry.updated_unix_secs) > ttl_secs {
            continue;
        }
        ids.insert(entry.node_id);
    }
    if ids.len() < target {
        return None;
    }
    Some(ids.into_iter().take(target).collect())
}

/// Filters fresh, non-self [`MembershipManifestEntry`] records into deduplicated
/// [`SeedPeer`]s bounded by [`MAX_DISCOVERED_SEEDS`].
#[must_use]
pub fn filter_live_seed_peers(
    entries: &[MembershipManifestEntry],
    self_node_id: u32,
    now_unix_secs: u64,
    ttl_secs: u64,
) -> Vec<SeedPeer> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in entries {
        if entry.node_id == self_node_id {
            continue;
        }
        if ttl_secs > 0 && now_unix_secs.saturating_sub(entry.updated_unix_secs) > ttl_secs {
            continue;
        }
        if seen.insert((entry.node_id, entry.control_addr)) {
            out.push(SeedPeer {
                node_id: entry.node_id,
                swim_addr: entry.control_addr,
            });
            if out.len() >= MAX_DISCOVERED_SEEDS {
                break;
            }
        }
    }
    out
}

/// Error returned by [`SeedDiscovery::discover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryError(pub String);

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seed discovery error: {}", self.0)
    }
}

impl core::error::Error for DiscoveryError {}

/// Pluggable asynchronous seed discovery seam (DNS SRV/A/AAAA, Kubernetes
/// headless services, AWS EC2 tags, Consul, or static seed lists).
///
/// Returned futures are `!Send` so Linux `io_uring`, Tokio `LocalSet`, and
/// bare-metal UEFI drivers poll them on Shard 0 with zero thread overhead.
pub trait SeedDiscovery: fmt::Debug + Send + Sync + 'static {
    /// Resolves candidate peer listening addresses.
    ///
    /// Returning `Err(_)` triggers stale-while-revalidate behavior: the node
    /// retains previously discovered seeds and retries on the next interval.
    fn discover(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, DiscoveryError>> + '_>>;
}

/// Shared handle to a pluggable [`SeedDiscovery`] provider.
pub type SharedSeedDiscovery = Arc<dyn SeedDiscovery>;

/// Static in-memory [`SeedDiscovery`] returning a fixed deduplicated address set.
#[derive(Clone, Debug)]
pub struct StaticSeedDiscovery {
    addrs: Vec<SocketAddr>,
}

impl StaticSeedDiscovery {
    /// Creates a [`StaticSeedDiscovery`] from an iterator of peer socket addresses.
    #[must_use]
    pub fn new(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        let unique: BTreeSet<SocketAddr> = addrs.into_iter().take(MAX_DISCOVERED_SEEDS).collect();
        Self {
            addrs: unique.into_iter().collect(),
        }
    }

    /// Returns the configured static seed addresses.
    #[inline]
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

impl SeedDiscovery for StaticSeedDiscovery {
    fn discover(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, DiscoveryError>> + '_>> {
        let addrs = self.addrs.clone();
        Box::pin(async move { Ok(addrs) })
    }
}

/// Resolves the effective advertised [`SocketAddr`] from an optional override and
/// the actual OS-bound listening address (inheriting bound port when override port is `0`).
#[inline]
#[must_use]
pub fn resolve_advertise_addr(advertise: Option<SocketAddr>, bound: SocketAddr) -> SocketAddr {
    match advertise {
        Some(adv) if adv.port() == 0 => SocketAddr::new(adv.ip(), bound.port()),
        Some(adv) => adv,
        None => bound,
    }
}

#[derive(Default)]
struct SeedDirectoryState {
    static_seeds: BTreeSet<SocketAddr>,
    discovered_seeds: BTreeSet<SocketAddr>,
}

/// Thread-safe bounded registry merging static/runtime seeds with periodically
/// refreshed [`SeedDiscovery`] results (stale-while-revalidate on errors).
pub struct SeedDirectory {
    state: RwLock<SeedDirectoryState>,
}

impl fmt::Debug for SeedDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read();
        f.debug_struct("SeedDirectory")
            .field("static_count", &guard.static_seeds.len())
            .field("discovered_count", &guard.discovered_seeds.len())
            .finish()
    }
}

impl SeedDirectory {
    /// Creates a bounded seed directory populated with `initial_seeds`.
    #[must_use]
    pub fn new(initial_seeds: &[SocketAddr]) -> Self {
        let mut static_seeds = BTreeSet::new();
        for &addr in initial_seeds {
            if static_seeds.len() >= MAX_DISCOVERED_SEEDS {
                break;
            }
            static_seeds.insert(addr);
        }
        Self {
            state: RwLock::new(SeedDirectoryState {
                static_seeds,
                discovered_seeds: BTreeSet::new(),
            }),
        }
    }

    /// Inserts a static seed address if not present and under [`MAX_DISCOVERED_SEEDS`].
    pub fn add_static(&self, addr: SocketAddr) -> bool {
        let mut guard = self.state.write();
        if guard.static_seeds.contains(&addr) || guard.static_seeds.len() >= MAX_DISCOVERED_SEEDS {
            return false;
        }
        guard.static_seeds.insert(addr)
    }

    /// Removes `addr` from both static and discovered seed sets.
    pub fn remove_static(&self, addr: SocketAddr) -> bool {
        let mut guard = self.state.write();
        let a = guard.static_seeds.remove(&addr);
        let b = guard.discovered_seeds.remove(&addr);
        a || b
    }

    /// Atomically replaces the dynamically discovered seed set.
    pub fn replace_discovered(&self, addrs: Vec<SocketAddr>) {
        let mut next = BTreeSet::new();
        for addr in addrs {
            if next.len() >= MAX_DISCOVERED_SEEDS {
                break;
            }
            next.insert(addr);
        }
        self.state.write().discovered_seeds = next;
    }

    /// Returns a merged, deduplicated snapshot of static and discovered seeds.
    #[must_use]
    pub fn snapshot(&self) -> Vec<SocketAddr> {
        let guard = self.state.read();
        let mut merged = BTreeSet::new();
        for &addr in &guard.static_seeds {
            if merged.len() >= MAX_DISCOVERED_SEEDS {
                break;
            }
            merged.insert(addr);
        }
        for &addr in &guard.discovered_seeds {
            if merged.len() >= MAX_DISCOVERED_SEEDS {
                break;
            }
            merged.insert(addr);
        }
        merged.into_iter().collect()
    }
}

/// Seed peer descriptor parsed from `seeds=1@10.0.42.11:7946,...` or `[::1]:7946`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedPeer {
    /// Expected node ID (`0` if unknown until first SWIM handshake).
    pub node_id: u32,
    /// Primary control/SWIM socket address.
    pub swim_addr: SocketAddr,
}

impl SeedPeer {
    /// Returns [`Self::node_id`] as a canonical [`NodeId`].
    #[inline]
    #[must_use]
    pub const fn canonical_node_id(&self) -> NodeId {
        NodeId(self.node_id)
    }
}

/// Complete node configuration parsed from EC2 IMDSv2 `/latest/user-data`
/// (`key=value` lines) or constructed programmatically with [`ClusterPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterBootConfig {
    /// Logical cluster name (also prefixes S3 snapshot keys).
    pub cluster_name: String,
    /// Optional explicit node ID (`None` derives from the node's IP last octet).
    pub node_id: Option<u32>,
    /// Optional explicit boot epoch (`None` derives from boot UTC Unix seconds).
    pub node_epoch: Option<u64>,
    /// Availability zone / rack label (overridden by IMDSv2 metadata when empty).
    pub az: String,
    /// Local compute shard count advertised to `tablet-topology` (`>= 1`).
    pub num_shards: u16,
    /// Total virtual tablets in the cluster (must match across all nodes).
    pub num_tablets: u32,
    /// SWIM gossip control port (also used as primary port in 1-port mux mode).
    pub swim_port: u16,
    /// Raft consensus and migration control port (ignored when `mux_port` is set).
    pub raft_port: u16,
    /// Optional single-port multiplexed cluster port (`Some(p)` enables 1-port mux advertising).
    pub mux_port: Option<u16>,
    /// Application HTTP data-plane port.
    pub app_port: u16,
    /// Configurable admin HTTP endpoint placement and prefix.
    pub admin: AdminConfig,
    /// Declarative Ops policy governing transport, security, topology, handoff, and admin.
    pub policy: ClusterPolicy,
    /// Custom Ops peer metadata labels (`key=value`) advertised via [`PeerDescriptor`].
    pub labels: Vec<(String, String)>,
    /// Initial Raft voter IDs (`empty` or excluding `node_id` joins as a non-voting learner).
    pub initial_voters: Vec<u32>,
    /// Seed peers for cluster discovery.
    pub seeds: Vec<SeedPeer>,
    /// Duration a peer must stay SWIM-`Unreachable` before Raft leader quarantines it.
    pub quarantine_grace: Duration,
    /// Interval between automatic S3 checkpoints for dirty tablets.
    pub s3_checkpoint_interval: Duration,
    /// Optional S3 endpoint URL (`http://...` or `https://s3.<region>.amazonaws.com`).
    pub s3_endpoint: String,
    /// Optional S3 bucket name for durable tablet checkpoints and cold-node hydration.
    pub s3_bucket: String,
    /// AWS SigV4 region for S3 signing (default `"eu-north-1"`).
    pub s3_region: String,
    /// Use path-style S3 URLs (`true` for MinIO / local S3, `false` for AWS virtual-host style).
    pub s3_path_style: bool,
    /// Optional static S3 access key (used only when IMDSv2 IAM role is not present).
    pub s3_static_access_key: Option<String>,
    /// Optional static S3 secret key (used only when IMDSv2 IAM role is not present).
    pub s3_static_secret_key: Option<String>,
    /// Declarative control-plane transport mode (`Udp`, `TcpMux`, `MtlsMux`, `QuicMux`).
    pub transport_mode: BootTransportMode,
    /// Optional declarative TLS / mTLS certificate and key material.
    pub tls: Option<TlsBootMaterial>,
    /// Optional S3 prefix enabling dynamic S3 membership manifest discovery.
    pub discovery_s3_prefix: Option<String>,
    /// Freshness TTL for dynamic S3 membership manifest entries (default `30s`).
    pub discovery_ttl: Duration,
    /// Minimum peers expected before claiming the cold-boot S3 `bootstrap.lock`
    /// (`0` disables cold-boot barrier; `>= 1` waits for `bootstrap_expect` peers
    /// or an existing `bootstrap.lock` before starting Raft).
    pub bootstrap_expect: u32,
}

impl Default for ClusterBootConfig {
    fn default() -> Self {
        Self {
            cluster_name: String::from("metal-demo"),
            node_id: None,
            node_epoch: None,
            az: String::from("local"),
            num_shards: 1,
            num_tablets: DEFAULT_NUM_TABLETS,
            swim_port: DEFAULT_SWIM_PORT,
            raft_port: DEFAULT_RAFT_PORT,
            mux_port: None,
            app_port: DEFAULT_APP_PORT,
            admin: AdminConfig::default(),
            policy: ClusterPolicy::default(),
            labels: Vec::new(),
            initial_voters: Vec::new(),
            seeds: Vec::new(),
            quarantine_grace: Duration::from_millis(2_500),
            s3_checkpoint_interval: Duration::from_secs(4),
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_region: String::from("eu-north-1"),
            s3_path_style: true,
            s3_static_access_key: None,
            s3_static_secret_key: None,
            transport_mode: BootTransportMode::Udp,
            tls: None,
            discovery_s3_prefix: None,
            discovery_ttl: DEFAULT_MEMBERSHIP_TTL,
            bootstrap_expect: 0,
        }
    }
}

impl ClusterBootConfig {
    /// Applies a [`ClusterProfile`] preset onto this config (synchronizing
    /// `quarantine_grace`, `s3_checkpoint_interval`, and `admin`).
    #[must_use]
    pub fn with_profile(mut self, profile: ClusterProfile) -> Self {
        self.policy = profile.into_policy();
        self.policy.topology.quarantine_grace = self.quarantine_grace;
        self.policy.admin.config = self.admin.clone();
        self
    }

    /// Replaces this config's [`ClusterPolicy`] explicitly.
    #[must_use]
    pub fn with_policy(mut self, policy: ClusterPolicy) -> Self {
        self.quarantine_grace = policy.topology.quarantine_grace;
        self.admin = policy.admin.config.clone();
        self.policy = policy;
        self
    }

    /// Builds this node's advertised [`PeerDescriptor`] from ports, AZ, labels,
    /// and transport capabilities.
    #[must_use]
    pub fn build_peer_descriptor(&self, caps: PeerCapabilities) -> PeerDescriptor {
        let mut desc = PeerDescriptor::new(self.num_shards).with_capabilities(caps);
        if !self.az.is_empty() {
            desc = desc.with_zone(self.az.clone());
        }
        if let Some(mp) = self.mux_port {
            desc.set_endpoint(EndpointRole::Mux, mp);
        } else {
            desc.set_endpoint(EndpointRole::Swim, self.swim_port);
            desc.set_endpoint(EndpointRole::Raft, self.raft_port);
        }
        if self.app_port > 0 {
            desc.set_endpoint(EndpointRole::AppHttp, self.app_port);
        }
        if let Some(admin_port) = self.admin.effective_port(self.app_port)
            && admin_port > 0
        {
            desc.set_endpoint(EndpointRole::Admin, admin_port);
        }
        for (k, v) in &self.labels {
            desc = desc.with_label(k.clone(), v.clone());
        }
        desc
    }

    /// Parses newline-delimited `key=value` cluster configuration (ignoring blank
    /// lines and `#` comments) as supplied via EC2 IMDSv2 `/latest/user-data`.
    #[must_use]
    pub fn parse_user_data(raw: &str) -> Self {
        let mut cfg = Self::default();
        let mut admin_mode_str: Option<&str> = None;
        let mut admin_port: u16 = DEFAULT_ADMIN_PORT;
        let mut admin_prefix = String::from(DEFAULT_ADMIN_PREFIX);

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "cluster" | "cluster_name" if !val.is_empty() => {
                    cfg.cluster_name = String::from(val);
                }
                "policy_profile" | "profile" => {
                    if let Some(p) = ClusterProfile::parse(val) {
                        cfg.policy = p.into_policy();
                    }
                }
                "node_id" => {
                    if let Ok(n) = val.parse::<u32>()
                        && n > 0
                    {
                        cfg.node_id = Some(n);
                    }
                }
                "node_epoch" => {
                    if let Ok(n) = val.parse::<u64>()
                        && n > 0
                    {
                        cfg.node_epoch = Some(n);
                    }
                }
                "az" | "zone" if !val.is_empty() => cfg.az = String::from(val),
                "num_shards" => {
                    if let Ok(n) = val.parse::<u16>()
                        && n >= 1
                    {
                        cfg.num_shards = n;
                    }
                }
                "num_tablets" => {
                    if let Ok(n) = val.parse::<u32>()
                        && (1..=1024).contains(&n)
                    {
                        cfg.num_tablets = n;
                    }
                }
                "swim_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.swim_port = p;
                    }
                }
                "raft_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.raft_port = p;
                    }
                }
                "mux_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.mux_port = Some(p);
                    }
                }
                "app_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.app_port = p;
                    }
                }
                "admin_mode" => admin_mode_str = Some(val),
                "admin_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        admin_port = p;
                    }
                }
                "admin_prefix" if !val.is_empty() => admin_prefix = String::from(val),
                "admin_allow_mutations" => {
                    cfg.policy.admin.allow_mutations = matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "allow_udp" => {
                    cfg.policy.transport.allow_udp = matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "require_encryption" => {
                    let on = matches!(val, "1" | "true" | "yes" | "TRUE");
                    cfg.policy.security.require_encryption = on;
                    if on {
                        cfg.policy.transport.allow_plaintext = false;
                    }
                }
                "require_mtls" => {
                    let on = matches!(val, "1" | "true" | "yes" | "TRUE");
                    cfg.policy.security.require_mutual_tls = on;
                    if on {
                        cfg.policy.security.require_encryption = true;
                        cfg.policy.transport.allow_plaintext = false;
                    }
                }
                "require_single_port" => {
                    cfg.policy.transport.require_single_port =
                        matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "ip_family" => {
                    cfg.policy.transport.ip_family = match val {
                        "v4" | "ipv4" => IpFamilyPolicy::Ipv4Only,
                        "v6" | "ipv6" => IpFamilyPolicy::Ipv6Only,
                        _ => IpFamilyPolicy::DualStack,
                    };
                }
                "allowed_peer_cidrs" => {
                    cfg.policy.security.allowed_peer_cidrs.clear();
                    for tok in val.split(',') {
                        if let Some(cidr) = IpCidr::parse(tok) {
                            cfg.policy.security.allowed_peer_cidrs.push(cidr);
                        }
                    }
                }
                "topology_mode" => match val {
                    "gossip" | "ap" | "gossip-ap" => {
                        cfg.policy.topology.mode = TopologyMode::GossipAp;
                    }
                    "static" | "standalone" => {
                        cfg.policy.topology.mode = TopologyMode::StaticStandalone;
                    }
                    "raft" | "cp" | "raft-cp" => {
                        cfg.policy.topology.mode = TopologyMode::RaftCp {
                            sbr: SbrPolicy::QuorumKeepMajority {
                                stable_after: cfg.quarantine_grace,
                                auto_rebalance: true,
                                auto_register_members: true,
                            },
                        };
                    }
                    _ => {}
                },
                "placement" => match val {
                    "balanced" => cfg.policy.topology.placement = PlacementPolicy::Balanced,
                    "zone-spread" | "az-spread" => {
                        cfg.policy.topology.placement = PlacementPolicy::ZoneSpread;
                    }
                    other if other.starts_with("pin:") => {
                        let zones: Vec<String> = other[4..]
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                        if !zones.is_empty() {
                            cfg.policy.topology.placement = PlacementPolicy::PinZones(zones);
                        }
                    }
                    _ => {}
                },
                "handoff" => match val {
                    "s3" => {
                        cfg.policy.handoff.strategy = HandoffStrategy::S3Checkpoint {
                            checkpoint_interval: cfg.s3_checkpoint_interval,
                        };
                    }
                    "p2p" | "direct" => {
                        cfg.policy.handoff.strategy = HandoffStrategy::DirectPeerStream {
                            max_chunk_bytes: 64 * 1024,
                        };
                    }
                    "stateless" => {
                        cfg.policy.handoff.strategy = HandoffStrategy::StatelessFence;
                    }
                    "hybrid" => {
                        cfg.policy.handoff.strategy = HandoffStrategy::Hybrid {
                            checkpoint_interval: cfg.s3_checkpoint_interval,
                            max_chunk_bytes: 64 * 1024,
                        };
                    }
                    _ => {}
                },
                "labels" => {
                    cfg.labels.clear();
                    for tok in val.split(',') {
                        if let Some((lk, lv)) = tok.trim().split_once(':') {
                            let lk = lk.trim();
                            let lv = lv.trim();
                            if !lk.is_empty() {
                                cfg.labels.push((String::from(lk), String::from(lv)));
                            }
                        }
                    }
                }
                "initial_voters" => {
                    cfg.initial_voters.clear();
                    for tok in val.split(',') {
                        if let Ok(id) = tok.trim().parse::<u32>()
                            && id > 0
                            && !cfg.initial_voters.contains(&id)
                        {
                            cfg.initial_voters.push(id);
                        }
                    }
                    cfg.initial_voters.sort_unstable();
                }
                "seeds" => {
                    cfg.seeds.clear();
                    for tok in val.split(',') {
                        if let Some(seed) = parse_seed_peer(tok.trim(), cfg.swim_port) {
                            cfg.seeds.push(seed);
                        }
                    }
                }
                "quarantine_grace_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 200
                    {
                        cfg.quarantine_grace = Duration::from_millis(ms);
                        cfg.policy.topology.quarantine_grace = cfg.quarantine_grace;
                    }
                }
                "s3_checkpoint_interval_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 200
                    {
                        cfg.s3_checkpoint_interval = Duration::from_millis(ms);
                    }
                }
                "s3_endpoint" => cfg.s3_endpoint = String::from(val),
                "s3_bucket" => cfg.s3_bucket = String::from(val),
                "s3_region" if !val.is_empty() => cfg.s3_region = String::from(val),
                "s3_path_style" => {
                    cfg.s3_path_style = matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "s3_static_ak" if !val.is_empty() => {
                    cfg.s3_static_access_key = Some(String::from(val));
                }
                "s3_static_sk" if !val.is_empty() => {
                    cfg.s3_static_secret_key = Some(String::from(val));
                }
                "transport" | "transport_mode" => {
                    if let Some(m) = BootTransportMode::parse(val) {
                        cfg.transport_mode = m;
                    }
                }
                "tls_ca_b64" => {
                    if let Some(bytes) = decode_base64_bounded(val, MAX_TLS_MATERIAL_BYTES) {
                        cfg.tls.get_or_insert_with(TlsBootMaterial::default).ca_bytes = bytes;
                    }
                }
                "tls_cert_b64" => {
                    if let Some(bytes) = decode_base64_bounded(val, MAX_TLS_MATERIAL_BYTES) {
                        cfg.tls.get_or_insert_with(TlsBootMaterial::default).cert_bytes = bytes;
                    }
                }
                "tls_key_b64" => {
                    if let Some(bytes) = decode_base64_bounded(val, MAX_TLS_MATERIAL_BYTES) {
                        cfg.tls.get_or_insert_with(TlsBootMaterial::default).key_bytes = bytes;
                    }
                }
                "tls_server_name" if !val.is_empty() => {
                    cfg.tls
                        .get_or_insert_with(TlsBootMaterial::default)
                        .server_name = String::from(val);
                }
                "tls_app_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.tls
                            .get_or_insert_with(TlsBootMaterial::default)
                            .tls_app_port = Some(p);
                    }
                }
                "tls_forward" => {
                    cfg.tls
                        .get_or_insert_with(TlsBootMaterial::default)
                        .encrypt_app_forwarding = matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "discovery_s3_prefix" if !val.is_empty() => {
                    cfg.discovery_s3_prefix = Some(String::from(val));
                }
                "discovery_mode" if val == "s3-manifest" || val == "s3" => {
                    if cfg.discovery_s3_prefix.is_none() {
                        cfg.discovery_s3_prefix = Some(String::new());
                    }
                }
                "s3_discovery" => {
                    if matches!(val, "1" | "true" | "yes" | "TRUE")
                        && cfg.discovery_s3_prefix.is_none()
                    {
                        cfg.discovery_s3_prefix = Some(String::new());
                    }
                }
                "bootstrap_expect" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.bootstrap_expect = n;
                    }
                }
                "discovery_ttl_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 1_000
                    {
                        cfg.discovery_ttl = Duration::from_millis(ms);
                    }
                }
                _ => {}
            }
        }

        cfg.admin = match admin_mode_str {
            Some("shared") => AdminConfig::shared(admin_prefix),
            Some("disabled") => AdminConfig::disabled(),
            _ => AdminConfig::dedicated(admin_port, admin_prefix),
        };
        if cfg.admin.validate().is_err() {
            cfg.admin = AdminConfig::default();
        }
        cfg.policy.admin.config = cfg.admin.clone();
        cfg
    }

    /// Resolves this node's numeric ID from `self.node_id` or the last octet of `local_ip`.
    #[must_use]
    pub fn resolve_node_id(&self, local_ip: IpAddr) -> u32 {
        self.node_id
            .unwrap_or_else(|| default_node_id_for_ip(local_ip))
    }

    /// Resolves this node's canonical [`NodeId`].
    #[inline]
    #[must_use]
    pub fn resolve_canonical_node_id(&self, local_ip: IpAddr) -> NodeId {
        NodeId(self.resolve_node_id(local_ip))
    }

    /// Resolves this node's boot epoch.
    #[inline]
    #[must_use]
    pub fn resolve_node_epoch(&self, fallback: u64) -> NodeEpoch {
        NodeEpoch(self.node_epoch.unwrap_or(fallback).max(1))
    }

    /// Returns `true` if S3 checkpointing and hydration are configured.
    #[must_use]
    pub fn s3_enabled(&self) -> bool {
        !self.s3_endpoint.is_empty() && !self.s3_bucket.is_empty()
    }

    /// Returns `true` when dynamic S3 membership manifest discovery is enabled.
    #[must_use]
    pub fn s3_discovery_enabled(&self) -> bool {
        self.s3_enabled() && (self.discovery_s3_prefix.is_some() || self.bootstrap_expect > 0)
    }

    /// Effective S3 prefix holding `node-<id>.txt` membership manifests.
    #[must_use]
    pub fn effective_discovery_prefix(&self) -> String {
        membership_prefix(&self.cluster_name, self.discovery_s3_prefix.as_deref())
    }

    /// Effective S3 key holding the atomic `If-None-Match: *` `bootstrap.lock` record.
    #[must_use]
    pub fn effective_bootstrap_lock_key(&self) -> String {
        bootstrap_lock_key(&self.cluster_name, self.discovery_s3_prefix.as_deref())
    }
}

fn default_node_id_for_ip(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()).max(1),
        IpAddr::V6(v6) => journal_core::crc32c(&v6.octets()).max(1),
    }
}

/// Parses one seed entry (`"1@10.0.42.11:7946"`, `"[::1]:7946"`, `"2@[::1]:7946"`, etc.).
#[must_use]
pub fn parse_seed_peer(tok: &str, default_port: u16) -> Option<SeedPeer> {
    if tok.is_empty() {
        return None;
    }
    let (node_id, host_port) = if let Some((id_str, rest)) = tok.split_once('@') {
        (id_str.parse::<u32>().ok()?, rest)
    } else {
        (0, tok)
    };
    let (ip, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (addr_str, tail) = rest.split_once(']')?;
        let ip = IpAddr::V6(addr_str.parse::<Ipv6Addr>().ok()?);
        let port = if tail.is_empty() {
            default_port
        } else {
            let p = tail.strip_prefix(':')?;
            p.parse::<u16>().ok()?
        };
        (ip, port)
    } else if let Ok(v6) = host_port.parse::<Ipv6Addr>() {
        (IpAddr::V6(v6), default_port)
    } else if let Some((ip_str, p)) = host_port.rsplit_once(':') {
        let ip = IpAddr::V4(ip_str.parse::<Ipv4Addr>().ok()?);
        (ip, p.parse::<u16>().ok()?)
    } else {
        let ip = IpAddr::V4(host_port.parse::<Ipv4Addr>().ok()?);
        (ip, default_port)
    };
    let resolved_id = if node_id > 0 {
        node_id
    } else {
        default_node_id_for_ip(ip)
    };
    Some(SeedPeer {
        node_id: resolved_id,
        swim_addr: SocketAddr::new(ip, port),
    })
}
