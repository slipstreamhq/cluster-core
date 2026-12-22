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
}

fn default_node_id_for_ip(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4.octets()[3]).max(1),
        IpAddr::V6(v6) => u32::from(v6.octets()[15]).max(1),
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
