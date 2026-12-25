//! Zero-dependency `#![no_std]` + `alloc` deterministic in-memory multi-node
//! cluster simulator ([`SimAppCluster`]) with Jepsen-style fault injection
//! ([`SimFaultConfig`]): symmetric and asymmetric network partitions, packet
//! drop/duplication/corruption/delay/reordering, per-node clock skew, S3
//! transient failures/delays/corruption, durable Raft WAL & `journal-core`
//! tablet WAL crash-restart, and continuous safety invariant checking.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::AdminConfig;
use journal_core::{RecoveryMode, encode_event_frame, encode_segment_header, scan_segment};
use tablet_topology::{NodeId, TabletId};

use crate::{
    discovery::{ClusterBootConfig, SeedPeer, select_obsolete_snapshot_keys},
    partitioned::{
        app::{AppOutcome, AppRequest, AppResponse, DeferredAppTask, PartitionedApp},
        engine::{ClusterAction, ClusterEngine},
        linearizability::ClusterSafetyViolation,
        tablet_store::{TabletWalRecord, decode_tablet_wal_body, encode_tablet_wal_body},
    },
    policy::{ClusterPolicy, ClusterProfile, TopologyMode},
    transport::ControlChannel,
    wire::{MuxFrameDecoder, encode_mux_frame},
};

const MAX_SIM_WAL_FRAME_BYTES: usize = 256 * 1024;

/// Deterministic Jepsen-style fault injection parameters for [`SimAppCluster`].
///
/// Defaults to zero faults so standard unit tests stay completely clean while
/// chaos DST suites can turn on arbitrary combinations of network, clock, and
/// S3 failures reproducibly from a seed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimFaultConfig {
    /// Percentage (`0..=100`) of control packets randomly dropped.
    pub packet_drop_pct: u8,
    /// Percentage (`0..=100`) of control packets duplicated on the wire.
    pub packet_dup_pct: u8,
    /// Percentage (`0..=100`) of control packets with a flipped payload bit.
    pub packet_corrupt_pct: u8,
    /// Minimum simulated one-way network latency (ms).
    pub min_net_delay_ms: u64,
    /// Maximum simulated one-way network latency (ms; `> 0` enables async/out-of-order delivery).
    pub max_net_delay_ms: u64,
    /// Percentage (`0..=100`) of S3 snapshot PUT calls failing with a transient error.
    pub s3_put_fail_pct: u8,
    /// Percentage (`0..=100`) of S3 hydration GET calls failing with a transient error.
    pub s3_get_fail_pct: u8,
    /// Percentage (`0..=100`) of S3 hydration GET payloads returned with a flipped byte.
    pub s3_corrupt_pct: u8,
    /// Minimum simulated S3 round-trip delay (ms).
    pub s3_min_delay_ms: u64,
    /// Maximum simulated S3 round-trip delay (ms; `> 0` enables delayed/stale S3 callbacks).
    pub s3_max_delay_ms: u64,
}

#[derive(Clone, Debug)]
struct SimDisk {
    raft_state: Option<Vec<u8>>,
    tablet_wal: Vec<u8>,
    tablet_wal_seq: u64,
    checkpointed_watermarks: BTreeMap<u32, (u64, u64)>,
    last_config: ClusterBootConfig,
    last_ip: IpAddr,
    last_epoch: u64,
}

struct SimNode<A: PartitionedApp> {
    ip: IpAddr,
    swim_port: u16,
    raft_port: u16,
    local_now_ns: u64,
    app: A,
    engine: ClusterEngine<A::Partition>,
}

#[derive(Clone, Debug)]
struct PendingPacket {
    deliver_at_ns: u64,
    seq: u64,
    from_id: u32,
    from_addr: SocketAddr,
    target_id: u32,
    channel: ControlChannel,
    payload: Vec<u8>,
}

#[derive(Clone, Debug)]
enum PendingS3Kind {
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
}

#[derive(Clone, Debug)]
struct PendingS3 {
    deliver_at_ns: u64,
    seq: u64,
    node_id: u32,
    kind: PendingS3Kind,
}

type SimAsyncHandler =
    alloc::boxed::Box<dyn FnMut(u32, &DeferredAppTask) -> Result<Vec<u8>, String>>;

/// Deterministic in-memory cluster simulator hosting any [`PartitionedApp`]
/// over simulated UDP or 1-port `MuxCodec` transport, S3 or P2P handoff, WAL,
/// network partitions, clock skew, and S3 fault injection.
pub struct SimAppCluster<A: PartitionedApp> {
    nodes: BTreeMap<u32, SimNode<A>>,
    disks: BTreeMap<u32, SimDisk>,
    s3_objects: BTreeMap<String, Vec<u8>>,
    now_ns: u64,
    num_tablets: u32,
    use_mux_framing: bool,
    faults: SimFaultConfig,
    rng_state: u64,
    next_seq: u64,
    isolated_nodes: BTreeSet<u32>,
    dropped_links: BTreeSet<(u32, u32)>,
    paused_nodes: BTreeSet<u32>,
    paused_inbox: BTreeMap<u32, Vec<PendingPacket>>,
    disk_fail_nodes: BTreeSet<u32>,
    unpersisted_raft_nodes: BTreeSet<u32>,
    clock_drift_ppm: BTreeMap<u32, i32>,
    pending_packets: Vec<PendingPacket>,
    pending_s3: Vec<PendingS3>,
    pending_durable_http: BTreeMap<(u32, u64), Result<AppResponse, AppResponse>>,
    durable_http_templates: BTreeMap<(u32, u64), AppResponse>,
    async_handler: Option<SimAsyncHandler>,
    leaders_by_term: BTreeMap<u64, u32>,
    max_active_epoch: BTreeMap<u32, u64>,
}

impl<A: PartitionedApp> core::fmt::Debug for SimAppCluster<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimAppCluster")
            .field("nodes", &self.nodes.len())
            .field("s3_objects", &self.s3_objects.len())
            .field("now_ns", &self.now_ns)
            .field("num_tablets", &self.num_tablets)
            .field("use_mux_framing", &self.use_mux_framing)
            .field("faults", &self.faults)
            .finish()
    }
}

impl<A: PartitionedApp> SimAppCluster<A> {
    /// Creates an empty simulator (`num_tablets` virtual tablets).
    #[must_use]
    pub fn new(num_tablets: u32) -> Self {
        Self {
            nodes: BTreeMap::new(),
            disks: BTreeMap::new(),
            s3_objects: BTreeMap::new(),
            now_ns: 1_000_000_000,
            num_tablets: num_tablets.max(1),
            use_mux_framing: false,
            faults: SimFaultConfig::default(),
            rng_state: 0x9e37_79b9_7f4a_7c15,
            next_seq: 1,
            isolated_nodes: BTreeSet::new(),
            dropped_links: BTreeSet::new(),
            paused_nodes: BTreeSet::new(),
            paused_inbox: BTreeMap::new(),
            disk_fail_nodes: BTreeSet::new(),
            unpersisted_raft_nodes: BTreeSet::new(),
            clock_drift_ppm: BTreeMap::new(),
            pending_packets: Vec::new(),
            pending_s3: Vec::new(),
            pending_durable_http: BTreeMap::new(),
            durable_http_templates: BTreeMap::new(),
            async_handler: None,
            leaders_by_term: BTreeMap::new(),
            max_active_epoch: BTreeMap::new(),
        }
    }

    /// Seeds the deterministic fault-injection PRNG.
    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.rng_state = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        self
    }

    /// Configures deterministic fault-injection rates and latencies.
    #[must_use]
    pub const fn with_faults(mut self, faults: SimFaultConfig) -> Self {
        self.faults = faults;
        self
    }

    /// Attaches a deterministic handler executed whenever [`PartitionedApp::handle_http`]
    /// returns [`AppOutcome::DeferAsync`].
    pub fn set_async_handler<F>(&mut self, handler: F)
    where
        F: FnMut(u32, &DeferredAppTask) -> Result<Vec<u8>, String> + 'static,
    {
        self.async_handler = Some(alloc::boxed::Box::new(handler));
    }

    /// Mutably borrows the active [`SimFaultConfig`] so nemesis schedules can
    /// toggle packet drops, delays, or S3 errors mid-run.
    #[inline]
    pub fn faults_mut(&mut self) -> &mut SimFaultConfig {
        &mut self.faults
    }

    /// Enables round-tripping every control packet through [`crate::wire::MuxFrameDecoder`]
    /// to verify 1-port multiplexed framing end-to-end inside deterministic simulations.
    #[must_use]
    pub const fn with_mux_framing(mut self, enabled: bool) -> Self {
        self.use_mux_framing = enabled;
        self
    }

    /// Boots a zero-config standalone single-node instance.
    #[must_use]
    pub fn single_node() -> Self {
        let mut sim = Self::new(16);
        let cfg = ClusterBootConfig {
            cluster_name: String::from("standalone"),
            num_tablets: sim.num_tablets,
            ..Default::default()
        };
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 11));
        sim.add_node_with_config(cfg, ip, 1);
        for _ in 0..80 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node IPv4 cluster with S3 enabled and steps until a Raft leader is elected.
    #[must_use]
    pub fn three_node() -> Self {
        let mut sim = Self::new(16);
        for id in 1..=3 {
            sim.add_node(id, 1, vec![1, 2, 3]);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 5-node IPv4 cluster with S3 enabled and steps until a Raft leader is elected.
    #[must_use]
    pub fn five_node() -> Self {
        let mut sim = Self::new(16);
        let voters = vec![1, 2, 3, 4, 5];
        let seeds: Vec<SeedPeer> = (1..=5u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), 7946),
            })
            .collect();
        for id in 1..=5u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8));
            let cfg = ClusterBootConfig {
                cluster_name: String::from("sim-5node"),
                node_id: Some(id),
                az: format!("sim-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                initial_voters: voters.clone(),
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                s3_endpoint: String::from("http://127.0.0.1:9000"),
                s3_bucket: String::from("sim-bucket"),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..150 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node cluster configured with a specific [`ClusterProfile`]
    /// (for example `ClusterProfile::AirGappedOnPrem` with P2P handoff and 1-port Mux,
    /// or `ClusterProfile::ApStateless` with GossipAp).
    #[must_use]
    pub fn three_node_with_profile(profile: ClusterProfile) -> Self {
        let policy = profile.into_policy();
        Self::three_node_with_policy(policy)
    }

    /// Boots a 3-node cluster configured with an explicit [`ClusterPolicy`].
    #[must_use]
    pub fn three_node_with_policy(policy: ClusterPolicy) -> Self {
        let use_mux = policy.transport.require_single_port;
        let mut sim = Self::new(16).with_mux_framing(use_mux);
        let port = if use_mux { 7948 } else { 7946 };
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)), port),
            })
            .collect();
        for id in 1..=3u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8));
            let mut cfg = ClusterBootConfig {
                cluster_name: String::from("sim-policy-cluster"),
                node_id: Some(id),
                az: format!("sim-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                swim_port: port,
                raft_port: if use_mux { port } else { 7947 },
                mux_port: use_mux.then_some(port),
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            cfg.policy = policy.clone();
            cfg.policy.topology.quarantine_grace = Duration::from_millis(800);
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node IPv6 cluster (`fd00::11..13`) with simulated S3 enabled.
    #[must_use]
    pub fn three_node_ipv6() -> Self {
        let mut sim = Self::new(16);
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16)),
                    7946,
                ),
            })
            .collect();
        for id in 1..=3u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16));
            let cfg = ClusterBootConfig {
                cluster_name: String::from("sim-v6-cluster"),
                node_id: Some(id),
                az: format!("sim-v6-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                s3_endpoint: String::from("http://[::1]:9000"),
                s3_bucket: String::from("sim-bucket"),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    fn seed_peers() -> Vec<SeedPeer> {
        (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)),
                    7946,
                ),
            })
            .collect()
    }

    /// Global simulation timestamp in nanoseconds.
    #[inline]
    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Returns `node_id`'s local monotonic clock (reflecting any configured clock drift).
    #[must_use]
    pub fn node_now_ns(&self, node_id: u32) -> u64 {
        self.nodes
            .get(&node_id)
            .map_or(self.now_ns, |n| n.local_now_ns)
    }

    /// Sets per-node monotonic clock drift in parts-per-million (`-500_000..=1_000_000`,
    /// e.g. `-200_000` runs 20% slow and `+200_000` runs 20% fast).
    pub fn set_node_clock_drift_ppm(&mut self, node_id: u32, drift_ppm: i32) {
        self.clock_drift_ppm
            .insert(node_id, drift_ppm.clamp(-500_000, 1_000_000));
    }

    /// Injects an instantaneous forward or backward local clock jump (`clock-jump` /
    /// `clock-strobe` nemesis) on `node_id`.
    pub fn jump_node_clock_ms(&mut self, node_id: u32, delta_ms: i64) {
        if let Some(node) = self.nodes.get_mut(&node_id) {
            let delta_ns = i128::from(delta_ms).saturating_mul(1_000_000);
            let next = (i128::from(node.local_now_ns) + delta_ns).max(1) as u64;
            node.local_now_ns = next;
        }
    }

    /// Simulates a `SIGSTOP` / GC / hypervisor vCPU freeze on `node_id`.
    ///
    /// While paused, `node_id`'s local clock keeps advancing, ticks are suspended,
    /// HTTP requests return `503`, and inbound control packets queue in the OS
    /// receive buffer until [`Self::resume_node`] delivers them in a burst.
    pub fn pause_node(&mut self, node_id: u32) {
        if self.nodes.contains_key(&node_id) {
            self.paused_nodes.insert(node_id);
        }
    }

    /// Simulates `SIGCONT` on a paused node, immediately flushing buffered
    /// inbound control packets in arrival order.
    pub fn resume_node(&mut self, node_id: u32) {
        if !self.paused_nodes.remove(&node_id) {
            return;
        }
        let buffered = self.paused_inbox.remove(&node_id).unwrap_or_default();
        let mut queue = Vec::new();
        for pkt in buffered {
            if self.is_link_dropped(pkt.from_id, pkt.target_id) {
                continue;
            }
            if let Some(dst) = self.nodes.get_mut(&node_id) {
                let local_ns = dst.local_now_ns;
                for next in dst.engine.on_control_packet(
                    pkt.from_addr,
                    pkt.channel,
                    &pkt.payload,
                    local_ns,
                ) {
                    queue.push((node_id, next));
                }
            }
        }
        if !queue.is_empty() {
            self.drain_actions(queue);
        }
    }

    /// Returns `true` if `node_id` is currently frozen (`SIGSTOP`).
    #[must_use]
    pub fn is_node_paused(&self, node_id: u32) -> bool {
        self.paused_nodes.contains(&node_id)
    }

    /// Toggles simulated disk `EIO` / LazyFS write failure on `node_id`.
    ///
    /// While active, `PersistRaftState` fails without updating durable disk
    /// storage and subsequent outbound Raft RPCs from `node_id` are suppressed
    /// fail-closed until a later persist succeeds.
    pub fn set_disk_fail(&mut self, node_id: u32, fail: bool) {
        if fail {
            self.disk_fail_nodes.insert(node_id);
        } else {
            self.disk_fail_nodes.remove(&node_id);
        }
    }

    /// Flips a byte inside `node_id`'s durable Raft WAL blob (`bitflip-wal` nemesis)
    /// to test fail-closed CRC32C detection on restart.
    pub fn corrupt_raft_state(&mut self, node_id: u32) -> bool {
        let Some(disk) = self.disks.get_mut(&node_id) else {
            return false;
        };
        let Some(ref mut raw) = disk.raft_state else {
            return false;
        };
        if raw.is_empty() {
            return false;
        }
        let mid = raw.len() / 2;
        raw[mid] ^= 0x5A;
        true
    }

    /// Validates `node_id`'s persisted Raft state blob CRC32C without booting.
    /// Returns `None` if no Raft state was persisted yet, `Some(true)` if intact,
    /// or `Some(false)` if corrupted.
    #[must_use]
    pub fn persisted_raft_state_valid(&self, node_id: u32) -> Option<bool> {
        let raw = self.disks.get(&node_id)?.raft_state.as_deref()?;
        Some(crate::wire::decode_persistent_state(raw).is_some())
    }

    /// Enqueues a synthetic delayed S3 PUT (used to reproduce Bufstream-style
    /// delayed stale-epoch PUT resurrection attacks deterministically).
    pub fn s3_put_delayed(
        &mut self,
        node_id: u32,
        tablet_id: u32,
        key: String,
        bytes: Vec<u8>,
        deliver_at_ns: u64,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.pending_s3.push(PendingS3 {
            deliver_at_ns,
            seq,
            node_id,
            kind: PendingS3Kind::Put {
                tablet_id,
                key,
                bytes,
                for_drain_epoch: None,
            },
        });
    }

    /// Boots a node with an explicit [`ClusterBootConfig`], local [`IpAddr`], and `epoch`.
    pub fn add_node_with_config(&mut self, cfg: ClusterBootConfig, local_ip: IpAddr, epoch: u64) {
        self.add_node_with_persisted(cfg, local_ip, epoch, None);
    }

    fn add_node_with_persisted(
        &mut self,
        cfg: ClusterBootConfig,
        local_ip: IpAddr,
        epoch: u64,
        persisted_raft: Option<&[u8]>,
    ) {
        let swim_port = cfg.mux_port.unwrap_or(cfg.swim_port);
        let raft_port = cfg.mux_port.unwrap_or(cfg.raft_port);
        let saved_cfg = cfg.clone();
        let mut engine = ClusterEngine::new(cfg, local_ip, epoch, persisted_raft, self.now_ns);
        let node_id = engine.node_id();
        let recovered_records = if let Some(disk) = self.disks.get_mut(&node_id) {
            disk.last_config = saved_cfg;
            disk.last_ip = local_ip;
            disk.last_epoch = epoch;
            if let Ok(scan) = scan_segment(
                &disk.tablet_wal,
                MAX_SIM_WAL_FRAME_BYTES,
                RecoveryMode::TruncateTail,
            ) {
                let valid_end = scan.valid_end_offset;
                let mut recs = Vec::with_capacity(scan.frames.len());
                for f in scan.frames {
                    disk.tablet_wal_seq = disk.tablet_wal_seq.max(f.seq_nr);
                    if let Ok(rec) = decode_tablet_wal_body(f.payload) {
                        recs.push(rec);
                    }
                }
                if scan.truncated_tail_bytes > 0 {
                    disk.tablet_wal.truncate(valid_end);
                }
                recs
            } else {
                Vec::new()
            }
        } else {
            self.disks.insert(
                node_id,
                SimDisk {
                    raft_state: persisted_raft.map(|b| b.to_vec()),
                    tablet_wal: encode_segment_header().to_vec(),
                    tablet_wal_seq: 0,
                    checkpointed_watermarks: BTreeMap::new(),
                    last_config: saved_cfg,
                    last_ip: local_ip,
                    last_epoch: epoch,
                },
            );
            Vec::new()
        };
        if !recovered_records.is_empty() {
            let _ = engine.load_recovered_tablet_wal(recovered_records);
        }
        self.nodes.insert(
            node_id,
            SimNode {
                ip: local_ip,
                swim_port,
                raft_port,
                local_now_ns: self.now_ns,
                app: A::default(),
                engine,
            },
        );
    }

    /// Boots node `node_id` with `initial_voters`.
    pub fn add_node(&mut self, node_id: u32, epoch: u64, initial_voters: Vec<u32>) {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + node_id as u8));
        let cfg = ClusterBootConfig {
            cluster_name: String::from("sim-cluster"),
            node_id: Some(node_id),
            az: format!("sim-az-{}", ((node_id - 1) % 3) + 1),
            num_tablets: self.num_tablets,
            initial_voters,
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(400),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("sim-bucket"),
            admin: AdminConfig::dedicated(9644, "/_glommio"),
            seeds: Self::seed_peers(),
            ..Default::default()
        };
        self.add_node_with_config(cfg, ip, epoch);
    }

    /// Hard-kills `node_id` (removing it from online nodes while preserving its
    /// durable simulated Raft/WAL disk for [`Self::restart_node`]).
    pub fn kill_node(&mut self, node_id: u32) {
        self.nodes.remove(&node_id);
        self.paused_nodes.remove(&node_id);
        self.paused_inbox.remove(&node_id);
        self.unpersisted_raft_nodes.remove(&node_id);
        self.pending_packets.retain(|p| p.target_id != node_id);
        self.pending_s3.retain(|s| s.node_id != node_id);
    }

    /// Alias for [`Self::kill_node`], emphasizing crash-stop persistence semantics.
    pub fn crash_node(&mut self, node_id: u32) {
        self.kill_node(node_id);
    }

    /// Appends arbitrary trailing bytes to `node_id`'s simulated tablet WAL to
    /// model a torn-tail write during sudden power loss.
    pub fn corrupt_tablet_wal_tail(&mut self, node_id: u32, trailing_junk: &[u8]) {
        if let Some(disk) = self.disks.get_mut(&node_id) {
            disk.tablet_wal.extend_from_slice(trailing_junk);
        }
    }

    /// Hard-kills `node_id` AND permanently destroys its local Raft & tablet WAL
    /// disk (simulating whole-node hardware / NVMe loss).
    pub fn kill_and_wipe_node(&mut self, node_id: u32) {
        self.kill_node(node_id);
        self.disks.remove(&node_id);
    }

    /// Current byte length of `node_id`'s simulated `tablet.wal` segment.
    #[must_use]
    pub fn tablet_wal_bytes(&self, node_id: u32) -> usize {
        self.disks.get(&node_id).map_or(0, |d| d.tablet_wal.len())
    }

    /// Recovers all intact decoded [`TabletWalRecord`]s from `node_id`'s
    /// simulated disk, returning `(records, truncated_tail_bytes)`.
    #[must_use]
    pub fn recover_tablet_wal_records(&self, node_id: u32) -> (Vec<TabletWalRecord>, usize) {
        let Some(disk) = self.disks.get(&node_id) else {
            return (Vec::new(), 0);
        };
        match scan_segment(
            &disk.tablet_wal,
            MAX_SIM_WAL_FRAME_BYTES,
            RecoveryMode::TruncateTail,
        ) {
            Ok(scan) => {
                let mut recs = Vec::with_capacity(scan.frames.len());
                for f in scan.frames {
                    if let Ok(rec) = decode_tablet_wal_body(f.payload) {
                        recs.push(rec);
                    }
                }
                (recs, scan.truncated_tail_bytes)
            }
            Err(_) => (Vec::new(), disk.tablet_wal.len()),
        }
    }

    /// Recovers all intact CRC32C tablet WAL frames from `node_id`'s simulated
    /// disk using [`journal_core::scan_segment`] with [`RecoveryMode::TruncateTail`],
    /// returning `(frames, truncated_tail_bytes)`.
    #[must_use]
    pub fn recover_tablet_wal(&self, node_id: u32) -> (Vec<Vec<u8>>, usize) {
        let Some(disk) = self.disks.get(&node_id) else {
            return (Vec::new(), 0);
        };
        match scan_segment(
            &disk.tablet_wal,
            MAX_SIM_WAL_FRAME_BYTES,
            RecoveryMode::TruncateTail,
        ) {
            Ok(scan) => (
                scan.frames.into_iter().map(|f| f.payload.to_vec()).collect(),
                scan.truncated_tail_bytes,
            ),
            Err(_) => (Vec::new(), disk.tablet_wal.len()),
        }
    }

    /// Reboots a previously crashed node from its durable Raft WAL (`PersistRaftState`).
    ///
    /// Pass `bump_epoch = true` for a normal fresh restart (`node_epoch + 1`),
    /// or `bump_epoch = false` to simulate a zombie process reappearing under a
    /// previously quarantined boot epoch.
    pub fn restart_node(&mut self, node_id: u32, bump_epoch: bool) -> bool {
        let Some(disk) = self.disks.get(&node_id).cloned() else {
            return false;
        };
        let next_epoch = if bump_epoch {
            disk.last_epoch.saturating_add(1)
        } else {
            disk.last_epoch
        };
        self.add_node_with_persisted(
            disk.last_config,
            disk.last_ip,
            next_epoch,
            disk.raft_state.as_deref(),
        );
        true
    }

    /// Symmetric bidirectional network partition between `group_a` and `group_b`.
    pub fn partition(&mut self, group_a: &[u32], group_b: &[u32]) {
        for &a in group_a {
            for &b in group_b {
                if a != b {
                    self.dropped_links.insert((a, b));
                    self.dropped_links.insert((b, a));
                }
            }
        }
    }

    /// Classic Jepsen `bridge` partition (`group_a <-> bridge <-> group_b`):
    /// `group_a` and `group_b` cannot talk directly, while `bridge` sees both.
    pub fn partition_bridge(&mut self, group_a: &[u32], bridge: u32, group_b: &[u32]) {
        self.heal_all_partitions();
        for &a in group_a {
            if a == bridge {
                continue;
            }
            for &b in group_b {
                if b == bridge || a == b {
                    continue;
                }
                self.dropped_links.insert((a, b));
                self.dropped_links.insert((b, a));
            }
        }
    }

    /// Classic Jepsen `majorities-ring` partition over `ring`: every node can
    /// communicate ONLY with its two immediate neighbors in the circular ring,
    /// so in a 5-node ring every node sees an overlapping 3-node majority.
    pub fn partition_majorities_ring(&mut self, ring: &[u32]) {
        self.heal_all_partitions();
        let n = ring.len();
        if n < 4 {
            return;
        }
        for i in 0..n {
            let prev = ring[(i + n - 1) % n];
            let next = ring[(i + 1) % n];
            for j in 0..n {
                if i == j {
                    continue;
                }
                let peer = ring[j];
                if peer != prev && peer != next {
                    self.dropped_links.insert((ring[i], peer));
                }
            }
        }
    }

    /// Completely isolates `node_id` from all other cluster nodes (while keeping
    /// the node running so clients can still probe it for split-brain checks!).
    pub fn isolate_node(&mut self, node_id: u32) {
        self.isolated_nodes.insert(node_id);
    }

    /// Injects an asymmetric ONE-WAY network blackhole (`from -> to` dropped,
    /// while `to -> from` remains open).
    pub fn drop_link(&mut self, from: u32, to: u32) {
        if from != to {
            self.dropped_links.insert((from, to));
        }
    }

    /// Restores connectivity for a single previously isolated node.
    pub fn heal_node(&mut self, node_id: u32) {
        self.isolated_nodes.remove(&node_id);
        self.dropped_links
            .retain(|&(a, b)| a != node_id && b != node_id);
    }

    /// Heals every symmetric, asymmetric, and node-isolation network partition.
    pub fn heal_all_partitions(&mut self) {
        self.isolated_nodes.clear();
        self.dropped_links.clear();
    }

    /// Returns `true` if packets from `from` to `to` are currently blocked by a partition.
    #[must_use]
    pub fn is_link_dropped(&self, from: u32, to: u32) -> bool {
        from != to
            && (self.isolated_nodes.contains(&from)
                || self.isolated_nodes.contains(&to)
                || self.dropped_links.contains(&(from, to)))
    }

    /// Returns sorted IDs of all currently online nodes.
    #[must_use]
    pub fn online_node_ids(&self) -> Vec<u32> {
        self.nodes.keys().copied().collect()
    }

    /// Borrows `node_id`'s [`ClusterEngine`] for assertions.
    #[must_use]
    pub fn engine(&self, node_id: u32) -> Option<&ClusterEngine<A::Partition>> {
        self.nodes.get(&node_id).map(|n| &n.engine)
    }

    /// Current known leader node ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<u32> {
        self.nodes
            .values()
            .find(|n| n.engine.is_leader() && n.engine.control().has_quorum_lease(n.local_now_ns))
            .or_else(|| self.nodes.values().find(|n| n.engine.is_leader()))
            .map(|n| n.engine.node_id())
    }

    /// Number of S3 snapshot/discovery objects stored in the simulated bucket.
    #[must_use]
    pub fn s3_object_count(&self) -> usize {
        self.s3_objects.len()
    }

    /// Atomic `If-None-Match: *` PUT into the simulated S3 bucket (returns `true`
    /// iff the object did not exist and was created).
    pub fn s3_put_if_not_exists(&mut self, key: String, bytes: Vec<u8>) -> bool {
        if self.s3_objects.contains_key(&key) {
            return false;
        }
        self.s3_objects.insert(key, bytes);
        true
    }

    /// Unconditional PUT into the simulated S3 bucket.
    pub fn s3_put_raw(&mut self, key: String, bytes: Vec<u8>) {
        self.s3_objects.insert(key, bytes);
    }

    /// Reads an object from the simulated S3 bucket.
    #[must_use]
    pub fn s3_get_raw(&self, key: &str) -> Option<&[u8]> {
        self.s3_objects.get(key).map(Vec::as_slice)
    }

    /// Lists all objects under `prefix` in lexicographical key order.
    #[must_use]
    pub fn s3_list_prefix(&self, prefix: &str) -> Vec<(String, Vec<u8>)> {
        self.s3_objects
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Deletes an object from the simulated S3 bucket.
    pub fn s3_delete(&mut self, key: &str) -> bool {
        self.s3_objects.remove(key).is_some()
    }

    /// Feeds dynamically discovered [`SeedPeer`]s into `node_id` and drains resulting actions.
    pub fn ingest_discovered_seeds(&mut self, node_id: u32, seeds: &[SeedPeer]) {
        let acts = {
            let Some(node) = self.nodes.get_mut(&node_id) else {
                return;
            };
            node.engine.ingest_discovered_seeds(seeds, node.local_now_ns)
        };
        if !acts.is_empty() {
            let queue = acts.into_iter().map(|a| (node_id, a)).collect();
            self.drain_actions(queue);
        }
    }

    /// Verifies fundamental Raft and single-writer cluster safety invariants across
    /// all currently online nodes:
    /// 1. **Election safety:** at most one Raft leader ever elected per term.
    /// 2. **Zero split-brain dual writers:** for every virtual tablet in `RaftCp`
    ///    mode, at most one online node simultaneously holds an active quorum
    ///    lease and claims active local ownership.
    /// 3. **Monotonic active ownership epochs:** committed tablet ownership epochs
    ///    observed by quorum-backed owners never regress.
    pub fn assert_safety_invariants(&mut self) -> Result<(), ClusterSafetyViolation> {
        // 1. Election safety: at most 1 leader per term (across the entire run!).
        for (&id, node) in &self.nodes {
            let ctrl = node.engine.control();
            if matches!(ctrl.policy().topology.mode, TopologyMode::RaftCp { .. }) && ctrl.is_leader()
            {
                let term = ctrl.raft_term();
                if let Some(&prev) = self.leaders_by_term.get(&term) {
                    if prev != id {
                        return Err(ClusterSafetyViolation {
                            invariant: "election-safety",
                            detail: format!(
                                "term {term} elected two distinct leaders: node-{prev} and node-{id}"
                            ),
                        });
                    }
                } else {
                    self.leaders_by_term.insert(term, id);
                }
            }
        }

        // 2 & 3. Zero dual active writers with quorum lease + monotonic epochs (RaftCp).
        for tid in 0..self.num_tablets {
            let mut active_writers: Vec<(u32, u64)> = Vec::new();
            for (&id, node) in &self.nodes {
                let ctrl = node.engine.control();
                if !matches!(ctrl.policy().topology.mode, TopologyMode::RaftCp { .. }) {
                    continue;
                }
                if !ctrl.has_quorum_lease(node.local_now_ns) || ctrl.is_self_quarantined() {
                    continue;
                }
                if let Some(owner) = ctrl.tablet_owner(tid)
                    && ctrl
                        .validate_ownership(TabletId(tid), owner.epoch, NodeId(id), None)
                        .is_ok()
                {
                    active_writers.push((id, owner.epoch.as_u64()));
                }
            }
            if active_writers.len() > 1 {
                return Err(ClusterSafetyViolation {
                    invariant: "dual-writer",
                    detail: format!(
                        "tablet-{tid} has {} concurrent quorum-backed active owners: {active_writers:?}",
                        active_writers.len()
                    ),
                });
            }
            if let Some(&(owner_id, epoch)) = active_writers.first() {
                let prev = self.max_active_epoch.entry(tid).or_insert(0);
                if epoch < *prev {
                    return Err(ClusterSafetyViolation {
                        invariant: "epoch-regression",
                        detail: format!(
                            "tablet-{tid} active owner node-{owner_id} regressed epoch {epoch} < {prev}"
                        ),
                    });
                }
                *prev = epoch;
            }
        }

        Ok(())
    }

    /// Advances simulated time by `dt_ms` across all online nodes, delivering
    /// any scheduled delayed packets and S3 callbacks due at or before `now_ns`.
    pub fn step(&mut self, dt_ms: u64) {
        let dt_ns = dt_ms.saturating_mul(1_000_000);
        self.now_ns = self.now_ns.saturating_add(dt_ns);

        // Advance per-node monotonic clocks according to configured clock drift.
        for (&id, node) in &mut self.nodes {
            let drift = self.clock_drift_ppm.get(&id).copied().unwrap_or(0);
            let scale = (1_000_000i64 + i64::from(drift)).max(500_000) as u128;
            let node_dt = ((u128::from(dt_ns) * scale) / 1_000_000u128) as u64;
            node.local_now_ns = node.local_now_ns.saturating_add(node_dt.max(1));
        }

        let mut queue: Vec<(u32, ClusterAction)> = Vec::new();

        // 1. Deliver due delayed network packets.
        self.deliver_due_packets(&mut queue);

        // 2. Deliver due delayed S3 callbacks.
        self.deliver_due_s3(&mut queue);

        // 3. Tick all online, non-paused nodes.
        let ids: Vec<u32> = self.nodes.keys().copied().collect();
        for id in ids {
            if self.paused_nodes.contains(&id) {
                continue;
            }
            if let Some(node) = self.nodes.get_mut(&id) {
                let local_ns = node.local_now_ns;
                let local_ms = local_ns / 1_000_000;
                for act in node.engine.tick(local_ns) {
                    queue.push((id, act));
                }
                for act in node.engine.dispatch_app_tick(&mut node.app, local_ms, local_ns) {
                    queue.push((id, act));
                }
            }
        }
        self.drain_actions(queue);
    }

    /// Sends an HTTP request to `node_id`, transparently following [`AppOutcome::Forward`]
    /// while strictly respecting network partitions between `node_id` and `owner_node`.
    pub fn http(&mut self, node_id: u32, method: &str, raw_path: &str, body: &[u8]) -> AppResponse {
        if self.paused_nodes.contains(&node_id) {
            return AppResponse::service_unavailable("node paused");
        }
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let req = AppRequest::new(method, path, raw_path, body);
        let (outcome, actions) = {
            let Some(node) = self.nodes.get_mut(&node_id) else {
                return AppResponse::service_unavailable("node offline");
            };
            let local_ns = node.local_now_ns;
            node.engine.dispatch_http(&mut node.app, &req, local_ns)
        };
        self.finish_http_outcome_depth(
            node_id, method, path, raw_path, body, outcome, actions, false, 0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_http_outcome_depth(
        &mut self,
        node_id: u32,
        method: &str,
        path: &str,
        raw_path: &str,
        body: &[u8],
        outcome: AppOutcome,
        actions: Vec<ClusterAction>,
        is_forwarded: bool,
        async_depth: u8,
    ) -> AppResponse {
        match outcome {
            AppOutcome::Respond(resp) => {
                if !actions.is_empty() {
                    let queue = actions.into_iter().map(|a| (node_id, a)).collect();
                    self.drain_actions(queue);
                }
                resp
            }
            AppOutcome::PersistThenRespond {
                tablet_id,
                epoch,
                lsn,
                response,
            } => {
                let wal_failed = self.disk_fail_nodes.contains(&node_id);
                if !actions.is_empty() {
                    let queue = actions.into_iter().map(|a| (node_id, a)).collect();
                    self.drain_actions(queue);
                }
                if wal_failed {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.engine.abort_staged_write(tablet_id, lsn, false);
                    }
                    return AppResponse::error_json("503 Service Unavailable", "wal_persist_failed");
                }
                if let Some(node) = self.nodes.get_mut(&node_id) {
                    let local_ns = node.local_now_ns;
                    match node
                        .engine
                        .commit_staged_write(tablet_id, epoch, lsn, local_ns)
                    {
                        Ok(_) => response,
                        Err(err) => AppResponse::error_json("503 Service Unavailable", err),
                    }
                } else {
                    AppResponse::service_unavailable("node offline")
                }
            }
            AppOutcome::DeferDurableS3 {
                durable_write_id,
                response,
                ..
            } => {
                self.durable_http_templates
                    .insert((node_id, durable_write_id), response);
                if !actions.is_empty() {
                    let queue = actions.into_iter().map(|a| (node_id, a)).collect();
                    self.drain_actions(queue);
                }
                for _ in 0..250 {
                    if let Some(res) = self
                        .pending_durable_http
                        .remove(&(node_id, durable_write_id))
                    {
                        self.durable_http_templates
                            .remove(&(node_id, durable_write_id));
                        return match res {
                            Ok(r) | Err(r) => r,
                        };
                    }
                    if !self.nodes.contains_key(&node_id) {
                        self.durable_http_templates
                            .remove(&(node_id, durable_write_id));
                        return AppResponse::service_unavailable("node offline");
                    }
                    self.step(20);
                }
                self.durable_http_templates
                    .remove(&(node_id, durable_write_id));
                AppResponse::error_json("504 Gateway Timeout", "durable_s3_timeout")
            }
            AppOutcome::DeferAsync(task) => {
                if !actions.is_empty() {
                    let queue = actions.into_iter().map(|a| (node_id, a)).collect();
                    self.drain_actions(queue);
                }
                if async_depth >= 4 {
                    return AppResponse::error_json(
                        "500 Internal Server Error",
                        "defer_async_depth_exceeded",
                    );
                }
                let result = match self.async_handler.as_mut() {
                    Some(handler) => handler(node_id, &task),
                    None => Err(String::from("async_handler_not_configured")),
                };
                self.step(5);
                let (next_out, next_acts) = {
                    let Some(node) = self.nodes.get_mut(&node_id) else {
                        return AppResponse::service_unavailable("node offline");
                    };
                    let local_ns = node.local_now_ns;
                    node.engine
                        .dispatch_async_complete(&mut node.app, &task, result, local_ns)
                };
                self.finish_http_outcome_depth(
                    node_id,
                    method,
                    path,
                    raw_path,
                    body,
                    next_out,
                    next_acts,
                    is_forwarded,
                    async_depth + 1,
                )
            }
            AppOutcome::Forward { owner_node, .. } => {
                if !actions.is_empty() {
                    let queue = actions.into_iter().map(|a| (node_id, a)).collect();
                    self.drain_actions(queue);
                }
                if is_forwarded {
                    return AppResponse::service_unavailable("forward loop");
                }
                if self.paused_nodes.contains(&owner_node)
                    || self.is_link_dropped(node_id, owner_node)
                    || self.is_link_dropped(owner_node, node_id)
                {
                    return AppResponse::service_unavailable("forwarded peer partitioned");
                }
                let mut fwd_req = AppRequest::new(method, path, raw_path, body);
                fwd_req.forwarded = true;
                let (fwd_out, fwd_acts) = {
                    let Some(owner) = self.nodes.get_mut(&owner_node) else {
                        return AppResponse::service_unavailable("owner offline");
                    };
                    let local_ns = owner.local_now_ns;
                    owner
                        .engine
                        .dispatch_http(&mut owner.app, &fwd_req, local_ns)
                };
                self.finish_http_outcome_depth(
                    owner_node,
                    method,
                    path,
                    raw_path,
                    body,
                    fwd_out,
                    fwd_acts,
                    true,
                    async_depth,
                )
            }
            AppOutcome::ForwardLocalCore { .. } => {
                AppResponse::service_unavailable("unexpected multi-core forward in single-core sim")
            }
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn chance_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(pct)
    }

    fn pick_delay_ns(&mut self, min_ms: u64, max_ms: u64) -> u64 {
        if max_ms == 0 {
            return 0;
        }
        let lo = min_ms.min(max_ms);
        let span = max_ms.saturating_sub(lo).saturating_add(1);
        let ms = lo.saturating_add(self.next_u64() % span);
        ms.saturating_mul(1_000_000)
    }

    fn deliver_due_packets(&mut self, queue: &mut Vec<(u32, ClusterAction)>) {
        if self.pending_packets.is_empty() {
            return;
        }
        let now = self.now_ns;
        let mut due = Vec::new();
        let mut later = Vec::with_capacity(self.pending_packets.len());
        for pkt in self.pending_packets.drain(..) {
            if pkt.deliver_at_ns <= now {
                due.push(pkt);
            } else {
                later.push(pkt);
            }
        }
        self.pending_packets = later;
        due.sort_by_key(|p| (p.deliver_at_ns, p.seq));
        for pkt in due {
            if self.is_link_dropped(pkt.from_id, pkt.target_id) {
                continue;
            }
            if self.paused_nodes.contains(&pkt.target_id) {
                let inbox = self.paused_inbox.entry(pkt.target_id).or_default();
                if inbox.len() < 256 {
                    inbox.push(pkt);
                }
                continue;
            }
            if let Some(dst) = self.nodes.get_mut(&pkt.target_id) {
                let local_ns = dst.local_now_ns;
                for next in dst.engine.on_control_packet(
                    pkt.from_addr,
                    pkt.channel,
                    &pkt.payload,
                    local_ns,
                ) {
                    queue.push((pkt.target_id, next));
                }
            }
        }
    }

    fn deliver_due_s3(&mut self, queue: &mut Vec<(u32, ClusterAction)>) {
        if self.pending_s3.is_empty() {
            return;
        }
        let now = self.now_ns;
        let mut due = Vec::new();
        let mut later = Vec::with_capacity(self.pending_s3.len());
        for job in self.pending_s3.drain(..) {
            if job.deliver_at_ns <= now {
                due.push(job);
            } else {
                later.push(job);
            }
        }
        self.pending_s3 = later;
        due.sort_by_key(|j| (j.deliver_at_ns, j.seq));
        for job in due {
            self.complete_s3_job(job.node_id, job.kind, queue);
        }
    }

    fn complete_s3_job(
        &mut self,
        from_id: u32,
        kind: PendingS3Kind,
        queue: &mut Vec<(u32, ClusterAction)>,
    ) {
        match kind {
            PendingS3Kind::Put {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
            } => {
                let fail = self.chance_pct(self.faults.s3_put_fail_pct);
                let len = bytes.len() as u64;
                if !fail {
                    self.s3_objects.insert(key.clone(), bytes);
                }
                if let Some(node) = self.nodes.get_mut(&from_id) {
                    let local_ns = node.local_now_ns;
                    for next in node.engine.on_s3_put_complete(
                        tablet_id,
                        key,
                        (!fail).then(|| String::from("sim-etag")),
                        len,
                        1,
                        for_drain_epoch,
                        !fail,
                        fail.then(|| String::from("sim injected S3 503 PUT error")),
                        local_ns,
                    ) {
                        queue.push((from_id, next));
                    }
                }
            }
            PendingS3Kind::Hydrate { tablet_id, prefix } => {
                let fail = self.chance_pct(self.faults.s3_get_fail_pct);
                let (key, mut bytes) = if fail {
                    (None, None)
                } else {
                    match self
                        .s3_objects
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .max_by(|a, b| a.0.cmp(b.0))
                        .map(|(k, v)| (k.clone(), v.clone()))
                    {
                        Some((k, b)) => (Some(k), Some(b)),
                        None => (None, None),
                    }
                };
                if !fail
                    && self.chance_pct(self.faults.s3_corrupt_pct)
                    && let Some(ref mut raw) = bytes
                    && !raw.is_empty()
                {
                    let pos = (self.next_u64() as usize) % raw.len();
                    raw[pos] ^= 0x5A;
                }
                if let Some(node) = self.nodes.get_mut(&from_id) {
                    let local_ns = node.local_now_ns;
                    for next in node.engine.on_s3_hydrate_complete(
                        tablet_id,
                        key,
                        (!fail).then(|| String::from("sim-etag")),
                        bytes,
                        1,
                        !fail,
                        fail.then(|| String::from("sim injected S3 503 GET error")),
                        local_ns,
                    ) {
                        queue.push((from_id, next));
                    }
                }
            }
        }
    }

    fn drain_actions(&mut self, mut queue: Vec<(u32, ClusterAction)>) {
        let mut cursor = 0usize;
        while cursor < queue.len() && cursor < 20_000 {
            let (from_id, act) = queue[cursor].clone();
            cursor += 1;
            match act {
                ClusterAction::PersistRaftState { bytes } => {
                    if self.disk_fail_nodes.contains(&from_id) {
                        self.unpersisted_raft_nodes.insert(from_id);
                    } else if let Some(disk) = self.disks.get_mut(&from_id) {
                        disk.raft_state = Some(bytes);
                        self.unpersisted_raft_nodes.remove(&from_id);
                    }
                }
                ClusterAction::PersistTabletWal {
                    tablet_id,
                    epoch,
                    lsn,
                    payload,
                } => {
                    self.append_sim_tablet_wal(from_id, tablet_id, epoch, lsn, &payload);
                }
                ClusterAction::CompactTabletWal {
                    tablet_id,
                    epoch,
                    checkpointed_lsn,
                } => {
                    self.compact_sim_tablet_wal(from_id, tablet_id, epoch, checkpointed_lsn);
                }
                ClusterAction::S3GcTabletSnapshots {
                    prefix,
                    confirmed_key,
                    retain_count,
                    ..
                } => {
                    let keys: Vec<String> = self
                        .s3_objects
                        .keys()
                        .filter(|k| k.starts_with(&prefix))
                        .cloned()
                        .collect();
                    for obsolete in
                        select_obsolete_snapshot_keys(keys, &confirmed_key, retain_count)
                    {
                        self.s3_objects.remove(&obsolete);
                    }
                }
                ClusterAction::CompleteDurableS3Write(done) => {
                    let template = self
                        .durable_http_templates
                        .get(&(from_id, done.durable_write_id))
                        .cloned();
                    let resp = if done.ok {
                        if self.disk_fail_nodes.contains(&from_id) {
                            if let Some(node) = self.nodes.get_mut(&from_id) {
                                node.engine.abort_staged_write(done.tablet_id, done.lsn, false);
                            }
                            Err(AppResponse::error_json(
                                "503 Service Unavailable",
                                "wal_persist_failed",
                            ))
                        } else {
                            self.append_sim_tablet_wal(
                                from_id,
                                done.tablet_id,
                                done.epoch,
                                done.lsn,
                                &done.wal_payload,
                            );
                            if let Some(node) = self.nodes.get_mut(&from_id) {
                                let local_ns = node.local_now_ns;
                                match node.engine.commit_staged_durable_s3(
                                    done.tablet_id,
                                    done.epoch,
                                    done.lsn,
                                    done.key,
                                    done.etag,
                                    local_ns,
                                ) {
                                    Ok(_) => Ok(template.unwrap_or_else(|| {
                                        AppResponse::ok_json(b"{\"ok\":true}".to_vec())
                                    })),
                                    Err(err) => Err(AppResponse::error_json(
                                        "503 Service Unavailable",
                                        err,
                                    )),
                                }
                            } else {
                                Err(AppResponse::service_unavailable("node offline"))
                            }
                        }
                    } else {
                        let msg = done.error.as_deref().unwrap_or("s3_durable_write_failed");
                        Err(AppResponse::error_json("503 Service Unavailable", msg))
                    };
                    self.pending_durable_http
                        .insert((from_id, done.durable_write_id), resp);
                }
                ClusterAction::SendSwimUdp { to, payload } => {
                    self.deliver_packet(from_id, to, ControlChannel::Swim, payload, &mut queue);
                }
                ClusterAction::SendRaftUdp { to, payload } => {
                    if self.unpersisted_raft_nodes.contains(&from_id) {
                        continue;
                    }
                    self.deliver_packet(from_id, to, ControlChannel::Raft, payload, &mut queue);
                }
                ClusterAction::SendHandoff { to, payload } => {
                    self.deliver_packet(from_id, to, ControlChannel::Handoff, payload, &mut queue);
                }
                ClusterAction::S3PutTabletSnapshot {
                    tablet_id,
                    key,
                    bytes,
                    for_drain_epoch,
                    ..
                } => {
                    let kind = PendingS3Kind::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    };
                    if self.faults.s3_max_delay_ms > 0 {
                        let delay = self
                            .pick_delay_ns(self.faults.s3_min_delay_ms, self.faults.s3_max_delay_ms);
                        let seq = self.next_seq;
                        self.next_seq = self.next_seq.saturating_add(1);
                        self.pending_s3.push(PendingS3 {
                            deliver_at_ns: self.now_ns.saturating_add(delay),
                            seq,
                            node_id: from_id,
                            kind,
                        });
                    } else {
                        self.complete_s3_job(from_id, kind, &mut queue);
                    }
                }
                ClusterAction::S3HydrateTablet {
                    tablet_id, prefix, ..
                } => {
                    let kind = PendingS3Kind::Hydrate { tablet_id, prefix };
                    if self.faults.s3_max_delay_ms > 0 {
                        let delay = self
                            .pick_delay_ns(self.faults.s3_min_delay_ms, self.faults.s3_max_delay_ms);
                        let seq = self.next_seq;
                        self.next_seq = self.next_seq.saturating_add(1);
                        self.pending_s3.push(PendingS3 {
                            deliver_at_ns: self.now_ns.saturating_add(delay),
                            seq,
                            node_id: from_id,
                            kind,
                        });
                    } else {
                        self.complete_s3_job(from_id, kind, &mut queue);
                    }
                }
                _ => {}
            }
        }
    }

    fn append_sim_tablet_wal(
        &mut self,
        node_id: u32,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: &[u8],
    ) {
        if self.disk_fail_nodes.contains(&node_id) {
            return;
        }
        if let Some(disk) = self.disks.get_mut(&node_id) {
            if disk.tablet_wal.is_empty() {
                disk.tablet_wal
                    .extend_from_slice(&encode_segment_header());
            }
            disk.tablet_wal_seq = disk.tablet_wal_seq.saturating_add(1);
            let pid = format!("tablet-{tablet_id:04}");
            let body = encode_tablet_wal_body(tablet_id, epoch, lsn, payload);
            let _ = encode_event_frame(
                &pid,
                disk.tablet_wal_seq,
                self.now_ns,
                &body,
                MAX_SIM_WAL_FRAME_BYTES,
                &mut disk.tablet_wal,
            );
        }
    }

    fn compact_sim_tablet_wal(
        &mut self,
        node_id: u32,
        tablet_id: u32,
        epoch: u64,
        checkpointed_lsn: u64,
    ) {
        let Some(disk) = self.disks.get_mut(&node_id) else {
            return;
        };
        let entry = disk
            .checkpointed_watermarks
            .entry(tablet_id)
            .or_insert((0, 0));
        if (epoch, checkpointed_lsn) > *entry {
            *entry = (epoch, checkpointed_lsn);
        }
        if disk.tablet_wal.len() < 4096 {
            return;
        }
        let Ok(scan) = scan_segment(
            &disk.tablet_wal,
            MAX_SIM_WAL_FRAME_BYTES,
            RecoveryMode::TruncateTail,
        ) else {
            return;
        };
        let mut next = encode_segment_header().to_vec();
        for f in scan.frames {
            let keep = match decode_tablet_wal_body(f.payload) {
                Ok(rec) => disk
                    .checkpointed_watermarks
                    .get(&rec.tablet_id)
                    .is_none_or(|&(we, wl)| (rec.epoch, rec.lsn) > (we, wl)),
                Err(_) => false,
            };
            if keep {
                let _ = encode_event_frame(
                    f.persistence_id,
                    f.seq_nr,
                    f.timestamp_ns,
                    f.payload,
                    MAX_SIM_WAL_FRAME_BYTES,
                    &mut next,
                );
            }
        }
        disk.tablet_wal = next;
    }

    fn deliver_packet(
        &mut self,
        from_id: u32,
        to: SocketAddr,
        channel: ControlChannel,
        payload: Vec<u8>,
        queue: &mut Vec<(u32, ClusterAction)>,
    ) {
        let Some(src) = self.nodes.get(&from_id) else {
            return;
        };
        let src_port = match channel {
            ControlChannel::Swim | ControlChannel::Handoff => src.swim_port,
            _ => src.raft_port,
        };
        let from_addr = SocketAddr::new(src.ip, src_port);

        let target_id = self
            .nodes
            .iter()
            .find(|(_, n)| {
                n.ip == to.ip()
                    && (n.swim_port == to.port()
                        || n.raft_port == to.port()
                        || (n.engine.config().mux_port == Some(to.port())))
            })
            .map(|(&id, _)| id);

        let Some(tid) = target_id else {
            return;
        };
        if self.is_link_dropped(from_id, tid) {
            return;
        }
        if self.chance_pct(self.faults.packet_drop_pct) {
            return;
        }

        let (delivered_chan, mut delivered_payload) = if self.use_mux_framing {
            let wire = encode_mux_frame(channel, &payload, true);
            let mut dec = MuxFrameDecoder::new(4 * 1024 * 1024, true);
            dec.push_bytes(&wire);
            match dec.try_decode() {
                Ok(Some(frame)) => (frame.channel, frame.payload),
                _ => return,
            }
        } else {
            (channel, payload)
        };

        if self.chance_pct(self.faults.packet_corrupt_pct) && !delivered_payload.is_empty() {
            let pos = (self.next_u64() as usize) % delivered_payload.len();
            delivered_payload[pos] ^= 0x80;
        }

        let copies = if self.chance_pct(self.faults.packet_dup_pct) {
            2
        } else {
            1
        };

        for _ in 0..copies {
            if self.faults.max_net_delay_ms > 0 {
                let delay = self.pick_delay_ns(
                    self.faults.min_net_delay_ms,
                    self.faults.max_net_delay_ms,
                );
                let seq = self.next_seq;
                self.next_seq = self.next_seq.saturating_add(1);
                self.pending_packets.push(PendingPacket {
                    deliver_at_ns: self.now_ns.saturating_add(delay),
                    seq,
                    from_id,
                    from_addr,
                    target_id: tid,
                    channel: delivered_chan,
                    payload: delivered_payload.clone(),
                });
            } else if self.paused_nodes.contains(&tid) {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.saturating_add(1);
                let inbox = self.paused_inbox.entry(tid).or_default();
                if inbox.len() < 256 {
                    inbox.push(PendingPacket {
                        deliver_at_ns: self.now_ns,
                        seq,
                        from_id,
                        from_addr,
                        target_id: tid,
                        channel: delivered_chan,
                        payload: delivered_payload.clone(),
                    });
                }
            } else if let Some(dst) = self.nodes.get_mut(&tid) {
                let local_ns = dst.local_now_ns;
                for next in dst.engine.on_control_packet(
                    from_addr,
                    delivered_chan,
                    &delivered_payload,
                    local_ns,
                ) {
                    queue.push((tid, next));
                }
            }
        }
    }
}
