//! Unified `#![no_std]` sans-IO [`ClusterControlPlane`] orchestrating SWIM
//! membership, selectable topology consensus (`RaftCp` + quorum SBR, `GossipAp`
//! consistent-hash ring, or `StaticStandalone`), availability-zone placement,
//! learner join/promotion, two-phase lease-fenced migrations, direct peer-to-peer
//! chunked tablet handoff, fail-closed [`ClusterPolicy`] enforcement, and
//! [`glommio_cluster_inspect::ClusterInspectSnapshot`] telemetry.
//!
//! Zero knowledge of UDP vs TCP/mTLS/QUIC, zero HTTP dependency, zero S3 client
//! coupling, and zero actor coupling. Both `actor-core::cluster` and actor-free
//! partitioned apps drive this single control plane unchanged.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec,
    vec::Vec,
};
use core::{
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::{
    CLUSTER_INSPECT_SCHEMA_VERSION, ClusterEventInspect, ClusterInspectSnapshot, NvmeInspect,
    RaftInspectState, S3ActivityInspect, SwimMemberInspect, TabletInspect,
};
use journal_core::crc32c;
use raft_fsm::{Instant as RaftInstant, NodeAction, RaftAction, RaftConfig, RaftNode, RaftRole};
use swim_gossip::{
    ClusterEvent, DowningPolicy, Instant as SwimInstant, MemberRecord, MemberStatus,
    PhiAccrualConfig, SwimAction, SwimConfig, SwimMembership,
};
use tablet_topology::{
    GossipRingTopology, NodeEpoch, NodeId, RouteEpoch, RouteRejection, ShardId, TabletId,
    TabletMigration, TabletOwner, TabletTable, TopologyCommand, TopologyEffect,
};

use crate::{
    discovery::ClusterBootConfig,
    handoff::{HandoffArtifact, HandoffSource, TabletLifecycleAction},
    peer::{EndpointRole, PeerCapabilities, PeerDescriptor},
    policy::{
        ClusterPolicy, HandoffStrategy, PlacementPolicy, PolicyViolation, SbrPolicy,
        SharedPolicyHook, TopologyMode,
    },
    state_machine::TopologyRaftSm,
    transport::{ControlChannel, ControlEnvelope, TransportCapabilities},
    wire::{
        HandoffWireMsg, MAX_HANDOFF_CHUNK_BYTES, RaftWireMsg, SwimWireMsg, decode_handoff_msg,
        decode_persistent_state, decode_raft_msg, decode_swim_msg, encode_handoff_msg,
        encode_persistent_state, encode_raft_msg, encode_swim_msg,
    },
};

const MAX_RECENT_EVENTS: usize = 128;
const JOIN_REQUEST_INTERVAL_NS: u64 = 350_000_000;
const MAX_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
const RAFT_ELECTION_TIMEOUT_MIN_MS: u64 = 400;
const RAFT_ELECTION_TIMEOUT_MIN_NS: u64 = RAFT_ELECTION_TIMEOUT_MIN_MS * 1_000_000;
const MAX_INFLIGHT_REASSEMBLIES: usize = 32;

/// Live runtime telemetry supplied by the host kernel/runtime when rendering
/// [`ClusterInspectSnapshot`] or Prometheus metrics.
#[derive(Clone, Debug, Default)]
pub struct NodeRuntimeInfo {
    /// Host runtime identifier (`"glommio-metal"`, `"glommio"`, `"tokio"`, `"sim"`).
    pub runtime: String,
    /// Hosted service name (for example `"metal-kv"`, `"metal-ticker"`).
    pub service_name: String,
    /// CPU architecture label (`"x86_64"`, `"aarch64"`, `"sim"`).
    pub arch: String,
    /// NIC / transport driver label (`"aws-ena"`, `"virtio-net"`, `"tokio-mtls-mux"`).
    pub nic_driver: String,
    /// Monotonic node uptime in milliseconds.
    pub uptime_ms: u64,
    /// Calibrated UTC Unix wall-clock seconds.
    pub unix_secs: u64,
    /// Active compute cores.
    pub cores: u16,
    /// Local NVMe / block WAL stats.
    pub nvme: NvmeInspect,
    /// Total NIC RX packets.
    pub net_rx_packets: u64,
    /// Total NIC TX packets.
    pub net_tx_packets: u64,
    /// Total NIC TX drops.
    pub net_tx_drops: u64,
    /// Total application requests served.
    pub app_requests: u64,
}

/// Pure, transport-agnostic side-effect emitted by [`ClusterControlPlane`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAction {
    /// Deliver an encoded control envelope over the active [`crate::transport::ControlTransport`].
    SendControl(ControlEnvelope),
    /// Durably persist Raft `PersistentState` BEFORE transmitting subsequent Raft RPCs.
    PersistRaftState {
        /// CRC32C-encoded Raft persistent state bytes.
        bytes: Vec<u8>,
    },
    /// Tablet ownership or handoff lifecycle event for the workload layer
    /// (`actor-core::cluster` `ClusteredShardRegion` or `partitioned::TabletStore`).
    TabletLifecycle(TabletLifecycleAction),
    /// Topology routing table changed (versioned for lock-free sibling shard refresh).
    TopologyUpdated {
        /// Monotonic local topology generation counter.
        generation: u64,
        /// Latest committed routing table.
        table: TabletTable<NodeId>,
    },
    /// Membership lifecycle event emitted by SWIM.
    MembershipEvent(ClusterEvent<NodeId>),
    /// Inbound peer or migration blocked by [`ClusterPolicy`] (for observability/audit).
    PolicyRejected {
        /// Human-readable violation description.
        violation: PolicyViolation,
    },
}

/// Error returned by fallible control-plane operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Node is not currently the Raft leader.
    NotLeader {
        /// Known current leader ID, if any.
        leader: Option<NodeId>,
    },
    /// Operation is unsupported in the configured [`TopologyMode`].
    UnsupportedInMode(TopologyMode),
    /// Policy rejected the requested operation.
    Policy(PolicyViolation),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLeader { leader } => write!(f, "not raft leader (leader={leader:?})"),
            Self::UnsupportedInMode(m) => write!(f, "operation unsupported in mode {m:?}"),
            Self::Policy(v) => write!(f, "policy rejected operation: {v}"),
        }
    }
}

impl core::error::Error for ControlError {}

#[derive(Clone, Copy, Debug)]
struct IndirectProbeForward {
    orig_seq: u64,
    requester_addr: SocketAddr,
    target_id: u32,
}

#[derive(Clone, Debug)]
struct DrainTracking {
    drain_epoch: RouteEpoch,
    to_node: NodeId,
    to_shard: ShardId,
    started_ns: u64,
    artifact_token: Option<String>,
}

#[derive(Clone, Debug)]
struct InboundReassembly {
    drain_epoch: u64,
    total_chunks: u16,
    total_bytes: u32,
    full_crc32c: u32,
    chunks: BTreeMap<u16, Vec<u8>>,
}

enum TopologyEngine {
    RaftCp(Box<RaftNode<TopologyRaftSm, u32>>),
    GossipAp(GossipRingTopology<NodeId>),
    Static(TabletTable<NodeId>),
}

/// Unified pure `#![no_std]` sans-IO cluster control plane.
pub struct ClusterControlPlane {
    config: ClusterBootConfig,
    policy: ClusterPolicy,
    policy_hook: Option<SharedPolicyHook>,
    node_id: NodeId,
    node_epoch: NodeEpoch,
    local_ip: IpAddr,
    local_descriptor: PeerDescriptor,
    swim: SwimMembership<u32, PeerDescriptor>,
    topology: TopologyEngine,
    cached_table: TabletTable<NodeId>,
    topology_gen: u64,
    peer_control_addrs: BTreeMap<NodeId, SocketAddr>,
    peer_descriptors: BTreeMap<NodeId, PeerDescriptor>,
    unreachable_since: BTreeMap<NodeId, (u64, u64)>,
    voter_contacts: BTreeMap<u32, (u64, u64)>,
    leader_barrier_index: Option<(u64, u64)>,
    last_leader_contact_ns: Option<(u64, u64)>,
    /// Highest `(term, leader_commit)` observed in `AppendEntries`, preventing
    /// delayed or duplicated older-commit packets from renewing follower leases.
    highest_seen_leader_commit: Option<(u64, u64)>,
    /// Local timestamp (`now_ns`) of the last `AppendEntries` sent to each peer,
    /// used to enforce a strict lease-expiry cooldown after applying `QuarantineNode`.
    last_sent_ae_to: BTreeMap<u32, u64>,
    /// Earliest local timestamp (`now_ns`) at which tablets owned by a quarantined
    /// node may be reassigned without risking lease overlap with a delayed
    /// prior-term `QuarantineNode` commit.
    quarantined_rebalance_after: BTreeMap<u32, u64>,
    /// Timestamp of the last valid leader RPC (`AppendEntries` or `InstallSnapshot`)
    /// at `current_term`, used exclusively for Raft §4.2.3 disruptive-`RequestVote`
    /// suppression without relaxing `last_leader_contact_ns` read/write fencing.
    last_raft_leader_rx_ns: Option<(u64, u64)>,
    last_quorum_lease_valid: bool,
    drains_in_flight: BTreeMap<u32, DrainTracking>,
    direct_inbound: BTreeMap<u32, InboundReassembly>,
    direct_ready_snapshots: BTreeMap<u32, (u64, Vec<u8>)>,
    completed_direct_acks: BTreeMap<u32, (u64, u32)>,
    indirect_forwards: BTreeMap<u64, IndirectProbeForward>,
    next_proxy_seq: u64,
    last_join_req_ns: u64,
    events: VecDeque<ClusterEventInspect>,
    next_event_seq: u64,
}

impl fmt::Debug for ClusterControlPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterControlPlane")
            .field("cluster", &self.config.cluster_name)
            .field("node_id", &self.node_id)
            .field("node_epoch", &self.node_epoch)
            .field("policy", &self.policy.profile_name)
            .field("raft_role", &self.raft_role_str())
            .finish_non_exhaustive()
    }
}

impl ClusterControlPlane {
    /// Initializes a [`ClusterControlPlane`] from `config`, `local_ip`, `node_epoch`,
    /// optional recovered Raft state bytes, and monotonic timestamp `now_ns`.
    #[must_use]
    pub fn new(
        config: ClusterBootConfig,
        local_ip: IpAddr,
        node_epoch: NodeEpoch,
        persisted_raft_bytes: Option<&[u8]>,
        now_ns: u64,
    ) -> Self {
        Self::with_capabilities_and_hook(
            config,
            local_ip,
            node_epoch,
            PeerCapabilities::default(),
            None,
            persisted_raft_bytes,
            now_ns,
        )
    }

    /// Initializes a [`ClusterControlPlane`] with explicit [`PeerCapabilities`]
    /// and an optional custom Ops [`SharedPolicyHook`].
    #[must_use]
    pub fn with_capabilities_and_hook(
        config: ClusterBootConfig,
        local_ip: IpAddr,
        node_epoch: NodeEpoch,
        caps: PeerCapabilities,
        policy_hook: Option<SharedPolicyHook>,
        persisted_raft_bytes: Option<&[u8]>,
        now_ns: u64,
    ) -> Self {
        let mut policy = config.policy.clone();
        policy.topology.quarantine_grace = config.quarantine_grace;
        if let TopologyMode::RaftCp { ref mut sbr } = policy.topology.mode {
            match sbr {
                SbrPolicy::QuorumKeepMajority { stable_after, .. }
                | SbrPolicy::StaticQuorum { stable_after, .. } => {
                    *stable_after = config.quarantine_grace;
                }
                SbrPolicy::Disabled => {}
            }
        }
        policy.admin.config = config.admin.clone();

        let node_id = config.resolve_canonical_node_id(local_ip);
        let local_descriptor = config.build_peer_descriptor(caps);
        let primary_port = config.mux_port.unwrap_or(config.swim_port);
        let swim_addr = SocketAddr::new(local_ip, primary_port);

        let downing_policy = match policy.topology.mode {
            TopologyMode::GossipAp => DowningPolicy::UnreachableTimeout(config.quarantine_grace),
            TopologyMode::RaftCp { .. } | TopologyMode::StaticStandalone => DowningPolicy::Manual,
        };

        let swim_cfg = SwimConfig {
            probe_interval: Duration::from_millis(200),
            direct_probe_timeout: Duration::from_millis(150),
            indirect_probe_count: 2,
            max_digest_members: 16,
            phi: PhiAccrualConfig {
                threshold: 10.0,
                max_sample_size: 32,
                min_std_deviation: Duration::from_millis(250),
                acceptable_heartbeat_pause: Duration::from_millis(1_500),
                first_heartbeat_estimate: Duration::from_millis(600),
            },
            downing_policy,
        };

        let mut swim = SwimMembership::new(
            node_id.as_u32(),
            node_epoch.as_u64(),
            swim_addr,
            local_descriptor.clone(),
            swim_cfg,
        );

        let mut peer_control_addrs = BTreeMap::new();
        let mut peer_descriptors = BTreeMap::new();

        for seed in &config.seeds {
            let sid = NodeId(seed.node_id);
            if sid == node_id
                || (seed.swim_addr.ip() == local_ip && seed.swim_addr.port() == primary_port)
            {
                continue;
            }
            let same_ip_diff_port =
                seed.swim_addr.ip() == local_ip && seed.swim_addr.port() != primary_port;
            let mut desc = PeerDescriptor::new(1);
            if config.mux_port.is_some() {
                desc.set_endpoint(EndpointRole::Mux, seed.swim_addr.port());
            } else {
                desc.set_endpoint(EndpointRole::Swim, seed.swim_addr.port());
                if !same_ip_diff_port {
                    desc.set_endpoint(EndpointRole::Raft, config.raft_port);
                    desc.set_endpoint(EndpointRole::AppHttp, config.app_port);
                    if let Some(adm) = config.admin.effective_port(config.app_port) {
                        desc.set_endpoint(EndpointRole::Admin, adm);
                    }
                }
            }
            let _ = swim.observe_peer(
                seed.node_id,
                1,
                seed.swim_addr,
                desc.clone(),
                SwimInstant::from_nanos(now_ns),
            );
            peer_control_addrs.insert(sid, seed.swim_addr);
            peer_descriptors.insert(sid, desc);
        }

        let num_tablets = config.num_tablets.max(1) as usize;
        let is_initial_voter;
        let topology = match policy.topology.mode {
            TopologyMode::RaftCp { .. } => {
                let initial_voters: Vec<u32> = if config.initial_voters.is_empty() {
                    vec![node_id.as_u32()]
                } else {
                    config.initial_voters.clone()
                };
                // Deterministic initial state machine across all Raft replicas
                // (identical shard weight = 1 before Raft log index 1).
                let init_nodes: Vec<(u32, u16)> =
                    initial_voters.iter().map(|&id| (id, 1)).collect();
                let sm = TopologyRaftSm::new(num_tablets, &init_nodes);
                let raft_cfg = RaftConfig {
                    election_timeout_min: Duration::from_millis(RAFT_ELECTION_TIMEOUT_MIN_MS),
                    election_timeout_max: Duration::from_millis(800),
                    heartbeat_interval: Duration::from_millis(80),
                    max_entries_per_rpc: 16,
                    snapshot_threshold: 64,
                };
                let raft_now = RaftInstant::from_nanos(now_ns);
                let recovered = persisted_raft_bytes.and_then(decode_persistent_state);
                is_initial_voter = initial_voters.contains(&node_id.as_u32());
                let raft = match (is_initial_voter, recovered) {
                    (true, Some(persisted)) => RaftNode::from_persistent(
                        node_id.as_u32(),
                        initial_voters,
                        raft_cfg,
                        sm,
                        persisted,
                        raft_now,
                    ),
                    (true, None) => {
                        RaftNode::new(node_id.as_u32(), initial_voters, raft_cfg, sm, raft_now)
                    }
                    (false, Some(persisted)) => RaftNode::from_persistent_learner(
                        node_id.as_u32(),
                        raft_cfg,
                        sm,
                        persisted,
                        raft_now,
                    ),
                    (false, None) => {
                        RaftNode::new_learner(node_id.as_u32(), raft_cfg, sm, raft_now)
                    }
                };
                TopologyEngine::RaftCp(Box::new(raft))
            }
            TopologyMode::GossipAp => {
                is_initial_voter = true;
                let init_peers: Vec<(NodeId, u16)> = peer_descriptors
                    .iter()
                    .map(|(&pid, d)| (pid, d.num_shards.max(1)))
                    .collect();
                let ring = GossipRingTopology::new(
                    node_id,
                    config.num_shards.max(1),
                    num_tablets,
                    &init_peers,
                );
                TopologyEngine::GossipAp(ring)
            }
            TopologyMode::StaticStandalone => {
                is_initial_voter = true;
                let table = TabletTable::round_robin(
                    num_tablets,
                    &[(node_id, config.num_shards.max(1))],
                    RouteEpoch(1),
                );
                TopologyEngine::Static(table)
            }
        };

        let cached_table = table_from_engine(&topology);
        let initial_quorum_valid = match &topology {
            TopologyEngine::RaftCp(r) => r.voters().len() <= 1 && r.is_voter(),
            TopologyEngine::GossipAp(_) | TopologyEngine::Static(_) => true,
        };
        let mut cp = Self {
            config,
            policy,
            policy_hook,
            node_id,
            node_epoch,
            local_ip,
            local_descriptor,
            swim,
            topology,
            cached_table,
            topology_gen: 1,
            peer_control_addrs,
            peer_descriptors,
            unreachable_since: BTreeMap::new(),
            voter_contacts: BTreeMap::new(),
            leader_barrier_index: None,
            last_leader_contact_ns: None,
            highest_seen_leader_commit: None,
            last_sent_ae_to: BTreeMap::new(),
            quarantined_rebalance_after: BTreeMap::new(),
            last_raft_leader_rx_ns: None,
            last_quorum_lease_valid: initial_quorum_valid,
            drains_in_flight: BTreeMap::new(),
            direct_inbound: BTreeMap::new(),
            direct_ready_snapshots: BTreeMap::new(),
            completed_direct_acks: BTreeMap::new(),
            indirect_forwards: BTreeMap::new(),
            next_proxy_seq: 1u64 << 62,
            last_join_req_ns: 0,
            events: VecDeque::with_capacity(MAX_RECENT_EVENTS),
            next_event_seq: 1,
        };
        cp.record_event(
            now_ns,
            "boot",
            format!(
                "{node_id} booted (epoch={}, ip={}, voter={is_initial_voter}, profile={})",
                node_epoch.as_u64(),
                local_ip,
                cp.policy.profile_name,
            ),
        );
        cp
    }

    /// Validates a concrete transport's capabilities fail-closed against this
    /// node's [`ClusterPolicy`] and optional [`crate::policy::PolicyHook`].
    pub fn validate_transport(
        &self,
        caps: &TransportCapabilities,
    ) -> Result<(), PolicyViolation> {
        self.policy
            .validate_transport(caps, self.policy_hook.as_deref())
    }

    /// Validates Raft durability fail-closed against [`ClusterPolicy`].
    pub fn validate_raft_persistence(&self, is_durable: bool) -> Result<(), PolicyViolation> {
        self.policy.validate_raft_persistence(is_durable)
    }

    /// Canonical local [`NodeId`].
    #[inline]
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Local boot [`NodeEpoch`].
    #[inline]
    #[must_use]
    pub const fn node_epoch(&self) -> NodeEpoch {
        self.node_epoch
    }

    /// Local bound IP address.
    #[inline]
    #[must_use]
    pub const fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Borrows this node's active [`ClusterPolicy`].
    #[inline]
    #[must_use]
    pub const fn policy(&self) -> &ClusterPolicy {
        &self.policy
    }

    /// Borrows this node's [`ClusterBootConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &ClusterBootConfig {
        &self.config
    }

    /// Borrows this node's advertised [`PeerDescriptor`].
    #[inline]
    #[must_use]
    pub const fn local_descriptor(&self) -> &PeerDescriptor {
        &self.local_descriptor
    }

    /// Borrows the underlying [`SwimMembership`] state machine.
    #[inline]
    #[must_use]
    pub const fn swim(&self) -> &SwimMembership<u32, PeerDescriptor> {
        &self.swim
    }

    /// Borrows the underlying [`RaftNode`] when running in `RaftCp` mode.
    #[inline]
    #[must_use]
    pub fn raft(&self) -> Option<&RaftNode<TopologyRaftSm, u32>> {
        match &self.topology {
            TopologyEngine::RaftCp(r) => Some(r),
            _ => None,
        }
    }

    /// Current monotonic local topology generation counter.
    #[inline]
    #[must_use]
    pub const fn topology_gen(&self) -> u64 {
        self.topology_gen
    }

    /// Returns `true` if this node is the current Raft leader (or standalone owner).
    #[must_use]
    pub fn is_leader(&self) -> bool {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.is_leader(),
            TopologyEngine::GossipAp(_) | TopologyEngine::Static(_) => true,
        }
    }

    /// Current Raft role label (`"Leader"`, `"Candidate"`, `"Follower"`, `"GossipAp"`, `"Static"`).
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        match &self.topology {
            TopologyEngine::RaftCp(r) => raft_role_str(r.role()),
            TopologyEngine::GossipAp(_) => "GossipAp",
            TopologyEngine::Static(_) => "Static",
        }
    }

    /// Known Raft leader node ID (if in `RaftCp` mode).
    #[must_use]
    pub fn leader_id(&self) -> Option<NodeId> {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.leader_id().map(NodeId),
            TopologyEngine::GossipAp(_) | TopologyEngine::Static(_) => Some(self.node_id),
        }
    }

    /// Current Raft commit index (`0` when not in `RaftCp` mode).
    #[must_use]
    pub fn raft_commit_index(&self) -> u64 {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.commit_index(),
            _ => 0,
        }
    }

    /// Current Raft last-applied index (`0` when not in `RaftCp` mode).
    #[must_use]
    pub fn raft_last_applied(&self) -> u64 {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.last_applied(),
            _ => 0,
        }
    }

    /// Current compacted Raft snapshot index (`0` if none).
    #[must_use]
    pub fn raft_snapshot_index(&self) -> u64 {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.snapshot_index(),
            _ => 0,
        }
    }

    /// Returns `true` if this node is a voting member of the Raft quorum.
    #[must_use]
    pub fn is_voter(&self) -> bool {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.is_voter(),
            _ => true,
        }
    }

    /// Returns `true` if this node joined as a learner awaiting its initial snapshot.
    #[must_use]
    pub fn awaiting_snapshot(&self) -> bool {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.is_awaiting_snapshot(),
            _ => false,
        }
    }

    /// Returns `true` if the committed Raft topology has authoritatively
    /// quarantined this node's current boot [`NodeEpoch`].
    #[must_use]
    pub fn is_self_quarantined(&self) -> bool {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .nodes()
                .get(&self.node_id.as_u32())
                .is_some_and(|n| {
                    !n.active
                        && n.quarantined_epoch
                            .is_some_and(|e| e >= self.node_epoch.as_u64())
                }),
            TopologyEngine::GossipAp(_) | TopologyEngine::Static(_) => false,
        }
    }

    /// Duration in nanoseconds of the quorum contact lease used to fence
    /// partitioned minority nodes in `RaftCp` mode before the majority can
    /// quarantine and reassign their tablets.
    #[must_use]
    pub fn quorum_lease_ns(&self) -> u64 {
        let grace_ms = self
            .policy
            .topology
            .quarantine_grace
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        // Strictly <= quarantine_grace / 3 (clamped to [280ms, 750ms]) paired
        // with Leader CheckQuorum suppression and an SBR floor of >= 3 * lease:
        // even a 5+ node minority containing the old leader + followers expires
        // in <= 2 * lease (even at +/- 25% clock drift) strictly before majority
        // SBR (SWIM detection + >= 3 * lease) can activate migrated tablets.
        let lease_ms = (grace_ms / 3).clamp(280, 750);
        lease_ms.saturating_mul(1_000_000)
    }

    /// Returns `true` if a `RaftCp` leader has fresh contact with a strict
    /// majority of `voters()` in `current_term` (used for Raft §6.2 CheckQuorum
    /// suppression of stale heartbeats).
    fn has_leader_quorum_contact(&self, now_ns: u64) -> bool {
        let TopologyEngine::RaftCp(ref r) = self.topology else {
            return true;
        };
        let voters = r.voters();
        if voters.len() <= 1 && r.is_voter() {
            return true;
        }
        if !r.is_leader() {
            return false;
        }
        let cur_term = r.current_term();
        let lease_ns = self.quorum_lease_ns();
        let mut fresh = usize::from(r.is_voter());
        let self_id = self.node_id.as_u32();
        for &v in voters {
            if v == self_id {
                continue;
            }
            if let Some(&(t, ts)) = self.voter_contacts.get(&v)
                && t == cur_term
                && now_ns >= ts
                && (now_ns - ts) <= lease_ns
            {
                fresh += 1;
            }
        }
        fresh > voters.len() / 2
    }

    /// Returns `true` if this node currently holds valid quorum contact to serve
    /// locally owned tablets without split-brain risk.
    ///
    /// - `StaticStandalone` and `GossipAp` always return `true` (AP mode chooses
    ///   availability under partition).
    /// - Single-voter `RaftCp` always returns `true`.
    /// - Multi-voter `RaftCp` returns `true` iff:
    ///   - **Leader:** a strict majority of `voters()` (including self) responded
    ///     in `current_term` within [`Self::quorum_lease_ns`] AND the leader has
    ///     committed and applied its current-term Figure 8 barrier.
    ///   - **Follower:** an up-to-date `AppendEntries` (`last_applied >= leader_commit`)
    ///     was received from `leader_id` in `current_term` within
    ///     [`Self::quorum_lease_ns`].
    ///   - **Candidate:** `false`.
    #[must_use]
    pub fn has_quorum_lease(&self, now_ns: u64) -> bool {
        let TopologyEngine::RaftCp(ref r) = self.topology else {
            return true;
        };
        let voters = r.voters();
        if voters.len() <= 1 && r.is_voter() {
            return true;
        }
        let cur_term = r.current_term();
        let lease_ns = self.quorum_lease_ns();
        match r.role() {
            RaftRole::Leader => {
                if let Some((bt, bidx)) = self.leader_barrier_index
                    && bt == cur_term
                    && r.last_applied() < bidx
                {
                    return false;
                }
                self.has_leader_quorum_contact(now_ns)
            }
            RaftRole::Follower => {
                r.leader_id().is_some()
                    && !r.is_awaiting_snapshot()
                    && self
                        .last_leader_contact_ns
                        .is_some_and(|(t, ts)| t == cur_term && now_ns >= ts && (now_ns - ts) <= lease_ns)
            }
            RaftRole::Candidate => false,
        }
    }

    /// Monotonic deadline (in local node nanoseconds) after which this node's
    /// `RaftCp` quorum contact lease expires unless renewed by Core 0.
    ///
    /// Returns:
    /// - `None` in `StaticStandalone`, `GossipAp`, or single-voter `RaftCp` mode
    ///   (no quorum lease expiry).
    /// - `Some(0)` when quorum is already lost, the node is self-quarantined, a
    ///   candidate, awaiting snapshot, or a leader whose Figure 8 barrier has
    ///   not yet been applied.
    /// - `Some(deadline_ns)` when a valid quorum lease is held, enabling sibling
    ///   AP RSS cores to self-fence locally if Core 0 stalls or pauses beyond
    ///   the lease window.
    #[must_use]
    pub fn quorum_lease_expires_at_ns(&self) -> Option<u64> {
        let TopologyEngine::RaftCp(ref r) = self.topology else {
            return None;
        };
        let voters = r.voters();
        if voters.len() <= 1 && r.is_voter() {
            return None;
        }
        if self.is_self_quarantined() || voters.is_empty() {
            return Some(0);
        }
        let cur_term = r.current_term();
        let lease_ns = self.quorum_lease_ns();
        match r.role() {
            RaftRole::Candidate => Some(0),
            RaftRole::Follower => {
                if r.leader_id().is_none() || r.is_awaiting_snapshot() {
                    return Some(0);
                }
                match self.last_leader_contact_ns {
                    Some((t, ts)) if t == cur_term => Some(ts.saturating_add(lease_ns)),
                    _ => Some(0),
                }
            }
            RaftRole::Leader => {
                if let Some((bt, bidx)) = self.leader_barrier_index
                    && bt == cur_term
                    && r.last_applied() < bidx
                {
                    return Some(0);
                }
                let self_id = self.node_id.as_u32();
                let mut contacts: Vec<u64> = Vec::with_capacity(voters.len());
                for &v in voters {
                    if v == self_id {
                        contacts.push(u64::MAX);
                    } else if let Some(&(t, ts)) = self.voter_contacts.get(&v)
                        && t == cur_term
                    {
                        contacts.push(ts);
                    } else {
                        contacts.push(0);
                    }
                }
                contacts.sort_unstable_by(|a, b| b.cmp(a));
                let quorum_ts = contacts[voters.len() / 2];
                if quorum_ts == 0 {
                    Some(0)
                } else {
                    Some(quorum_ts.saturating_add(lease_ns))
                }
            }
        }
    }

    /// Cached quorum lease state from the most recent [`Self::tick`] or
    /// [`Self::on_control_packet`], used for lock-free [`crate::partitioned::ShardTopologySnapshot`]
    /// propagation to sibling RSS cores.
    #[inline]
    #[must_use]
    pub const fn last_quorum_lease_valid(&self) -> bool {
        self.last_quorum_lease_valid
    }

    fn sync_quorum_lease_transition(&mut self, now_ns: u64, out: &mut Vec<ControlAction>) {
        let valid = self.has_quorum_lease(now_ns);
        if valid != self.last_quorum_lease_valid {
            self.last_quorum_lease_valid = valid;
            self.topology_gen = self.topology_gen.saturating_add(1);
            let (kind, msg) = if valid {
                ("quorum_restored", alloc::format!("{} quorum lease active", self.node_id))
            } else {
                ("quorum_lost", alloc::format!("{} quorum lease expired (fencing local writes)", self.node_id))
            };
            self.record_event(now_ns, kind, msg);
            out.push(ControlAction::TopologyUpdated {
                generation: self.topology_gen,
                table: self.cached_table.clone(),
            });
        }
    }

    /// Active Raft migration metadata for `tablet_id`, if currently draining.
    #[must_use]
    pub fn migration(&self, tablet_id: u32) -> Option<TabletMigration<NodeId>> {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .migration(TabletId(tablet_id))
                .map(migration_to_node_id),
            _ => None,
        }
    }

    /// Validates that `local_node` (and optional `local_shard`) owns `tablet_id`
    /// at `expected_epoch` and is not currently draining.
    pub fn validate_ownership(
        &self,
        tablet_id: TabletId,
        expected_epoch: RouteEpoch,
        local_node: NodeId,
        local_shard: Option<u16>,
    ) -> Result<TabletOwner<NodeId>, RouteRejection<NodeId>> {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .validate_ownership(tablet_id, expected_epoch, local_node.as_u32(), local_shard)
                .map(owner_to_node_id)
                .map_err(rejection_to_node_id),
            TopologyEngine::GossipAp(g) => {
                g.table()
                    .validate_ownership(tablet_id, expected_epoch, local_node, local_shard)
            }
            TopologyEngine::Static(t) => {
                t.validate_ownership(tablet_id, expected_epoch, local_node, local_shard)
            }
        }
    }

    /// Current Raft term (`0` when not in `RaftCp` mode).
    #[must_use]
    pub fn raft_term(&self) -> u64 {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r.current_term(),
            _ => 0,
        }
    }

    /// Borrows the current authoritative virtual-tablet routing table.
    #[inline]
    #[must_use]
    pub const fn tablet_table(&self) -> &TabletTable<NodeId> {
        &self.cached_table
    }

    /// Returns the committed owner of `tablet_id`.
    #[inline]
    #[must_use]
    pub fn tablet_owner(&self, tablet_id: u32) -> Option<TabletOwner<NodeId>> {
        self.cached_table.owner(TabletId(tablet_id))
    }

    /// Returns `true` if `tablet_id` is currently in Phase 1 migration drain.
    #[must_use]
    pub fn is_draining(&self, tablet_id: u32) -> bool {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .migration(TabletId(tablet_id))
                .is_some(),
            _ => false,
        }
    }

    /// Returns the set of tablet IDs currently in Phase 1 drain.
    #[must_use]
    pub fn draining_tablet_ids(&self) -> BTreeSet<u32> {
        match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .draining()
                .keys()
                .map(|tid| tid.as_u32())
                .collect(),
            _ => BTreeSet::new(),
        }
    }

    /// Resolves `peer`'s socket address for `role` (handling both single-port mux
    /// and split multi-port peers).
    #[must_use]
    pub fn peer_addr_for(&self, peer: NodeId, role: EndpointRole) -> Option<SocketAddr> {
        if peer == self.node_id {
            let port = self.local_descriptor.port_for(role)?;
            return Some(SocketAddr::new(self.local_ip, port));
        }
        let base_addr = self.peer_control_addrs.get(&peer).copied()?;
        if let Some(desc) = self.peer_descriptors.get(&peer)
            && let Some(port) = desc.port_for(role)
            && port > 0
        {
            return Some(SocketAddr::new(base_addr.ip(), port));
        }
        if matches!(
            role,
            EndpointRole::Swim | EndpointRole::Mux | EndpointRole::Handoff
        ) {
            return Some(base_addr);
        }
        let primary_port = self.config.mux_port.unwrap_or(self.config.swim_port);
        let same_ip_diff_port =
            base_addr.ip() == self.local_ip && base_addr.port() != primary_port;
        if role == EndpointRole::Raft && self.config.mux_port.is_none() && !same_ip_diff_port {
            return Some(SocketAddr::new(base_addr.ip(), self.config.raft_port));
        }
        if role == EndpointRole::AppHttp && self.config.mux_port.is_none() && !same_ip_diff_port {
            return Some(SocketAddr::new(base_addr.ip(), self.config.app_port));
        }
        None
    }

    /// Returns all known peers' resolved addresses for `role`.
    #[must_use]
    pub fn all_peer_addrs_for(&self, role: EndpointRole) -> BTreeMap<NodeId, SocketAddr> {
        let mut out = BTreeMap::new();
        for &pid in self.peer_control_addrs.keys() {
            if let Some(addr) = self.peer_addr_for(pid, role) {
                out.insert(pid, addr);
            }
        }
        out
    }

    /// Returns known peer descriptors keyed by [`NodeId`].
    #[inline]
    #[must_use]
    pub const fn peer_descriptors(&self) -> &BTreeMap<NodeId, PeerDescriptor> {
        &self.peer_descriptors
    }

    /// Adds a dynamically discovered seed address (from [`crate::discovery::SeedDiscovery`]).
    pub fn add_discovered_seed(&mut self, node_id: NodeId, addr: SocketAddr, now_ns: u64) {
        if node_id == self.node_id {
            return;
        }
        if self
            .policy
            .admit_source_addr(addr, self.policy_hook.as_deref())
            .is_err()
        {
            return;
        }
        if !self.peer_control_addrs.contains_key(&node_id) {
            let mut desc = PeerDescriptor::new(1);
            if self.config.mux_port.is_some() {
                desc.set_endpoint(EndpointRole::Mux, addr.port());
            } else {
                desc.set_endpoint(EndpointRole::Swim, addr.port());
                desc.set_endpoint(EndpointRole::Raft, self.config.raft_port);
                desc.set_endpoint(EndpointRole::AppHttp, self.config.app_port);
            }
            let _ = self.swim.observe_peer(
                node_id.as_u32(),
                1,
                addr,
                desc.clone(),
                SwimInstant::from_nanos(now_ns),
            );
            self.peer_control_addrs.insert(node_id, addr);
            self.peer_descriptors.insert(node_id, desc);
        }
    }

    /// Dynamically ingests newly discovered [`crate::discovery::SeedPeer`]s at
    /// runtime (for example from an S3 membership manifest or EC2 tag scan).
    ///
    /// Enforces [`ClusterPolicy::admit_source_addr`] fail-closed on every seed,
    /// registers new or re-addressed peers in SWIM, and immediately emits a
    /// SWIM `Ping` so elastic Auto Scaling Group peers converge without waiting
    /// for a full gossip cycle.
    pub fn ingest_discovered_seeds(
        &mut self,
        seeds: &[crate::discovery::SeedPeer],
        now_ns: u64,
    ) -> Vec<ControlAction> {
        let mut out = Vec::new();
        let primary_port = self.config.mux_port.unwrap_or(self.config.swim_port);
        let swim_now = SwimInstant::from_nanos(now_ns);
        for seed in seeds {
            let sid = NodeId(seed.node_id);
            if sid == self.node_id
                || (seed.swim_addr.ip() == self.local_ip && seed.swim_addr.port() == primary_port)
            {
                continue;
            }
            if let Err(violation) = self
                .policy
                .admit_source_addr(seed.swim_addr, self.policy_hook.as_deref())
            {
                out.push(ControlAction::PolicyRejected { violation });
                continue;
            }
            if self
                .peer_control_addrs
                .get(&sid)
                .is_some_and(|&a| a == seed.swim_addr)
            {
                continue;
            }
            let same_ip_diff_port =
                seed.swim_addr.ip() == self.local_ip && seed.swim_addr.port() != primary_port;
            let mut desc = PeerDescriptor::new(1);
            if self.config.mux_port.is_some() {
                desc.set_endpoint(EndpointRole::Mux, seed.swim_addr.port());
            } else {
                desc.set_endpoint(EndpointRole::Swim, seed.swim_addr.port());
                if !same_ip_diff_port {
                    desc.set_endpoint(EndpointRole::Raft, self.config.raft_port);
                    desc.set_endpoint(EndpointRole::AppHttp, self.config.app_port);
                    if let Some(adm) = self.config.admin.effective_port(self.config.app_port) {
                        desc.set_endpoint(EndpointRole::Admin, adm);
                    }
                }
            }
            let _ = self
                .swim
                .observe_peer(seed.node_id, 1, seed.swim_addr, desc.clone(), swim_now);
            self.peer_control_addrs.insert(sid, seed.swim_addr);
            self.peer_descriptors.insert(sid, desc);
            let seq = self.next_proxy_seq;
            self.next_proxy_seq = self.next_proxy_seq.wrapping_add(1).max(1);
            let ping = SwimWireMsg::Ping {
                seq,
                sender: self.swim.local_record().clone(),
                digest: Vec::new(),
            };
            out.push(ControlAction::SendControl(ControlEnvelope {
                to_node: Some(sid),
                to_addr: seed.swim_addr,
                channel: ControlChannel::Swim,
                payload: encode_swim_msg(&ping),
            }));
        }
        out
    }

    /// Consumes a P2P reassembled snapshot previously received for `tablet_id`, if any.
    pub fn take_direct_snapshot(&mut self, tablet_id: u32) -> Option<Vec<u8>> {
        self.direct_ready_snapshots
            .remove(&tablet_id)
            .map(|(_, bytes)| bytes)
    }

    /// Splits a full tablet snapshot blob into CRC32C-authenticated [`ControlEnvelope`]s
    /// for direct peer-to-peer streaming (`DirectPeerStream` or `Hybrid` handoff).
    #[must_use]
    pub fn build_direct_handoff_envelopes(
        &self,
        tablet_id: u32,
        drain_epoch: RouteEpoch,
        to_node: NodeId,
        snapshot_bytes: &[u8],
    ) -> Vec<ControlEnvelope> {
        let Some(to_addr) = self.peer_addr_for(to_node, EndpointRole::Handoff) else {
            return Vec::new();
        };
        let chunk_size = match self.policy.handoff.strategy {
            HandoffStrategy::DirectPeerStream { max_chunk_bytes }
            | HandoffStrategy::Hybrid {
                max_chunk_bytes, ..
            } => max_chunk_bytes.clamp(1024, MAX_HANDOFF_CHUNK_BYTES),
            _ => 64 * 1024,
        };
        let full_crc = crc32c(snapshot_bytes);
        let total_bytes = snapshot_bytes.len() as u32;
        let total_chunks = snapshot_bytes.len().div_ceil(chunk_size).max(1) as u16;
        let mut out = Vec::with_capacity(usize::from(total_chunks));
        for idx in 0..total_chunks {
            let start = usize::from(idx) * chunk_size;
            let end = (start + chunk_size).min(snapshot_bytes.len());
            let slice = if start < snapshot_bytes.len() {
                snapshot_bytes[start..end].to_vec()
            } else {
                Vec::new()
            };
            let msg = HandoffWireMsg::Chunk {
                from: self.node_id,
                tablet_id,
                drain_epoch: drain_epoch.as_u64(),
                chunk_idx: idx,
                total_chunks,
                total_bytes,
                full_crc32c: full_crc,
                data: slice,
            };
            out.push(ControlEnvelope {
                to_node: Some(to_node),
                to_addr,
                channel: ControlChannel::Handoff,
                payload: encode_handoff_msg(&msg),
            });
        }
        out
    }

    /// Processes one inbound control-plane packet/frame after enforcing fail-closed
    /// source-address, IP-family, CIDR, and custom policy rules.
    pub fn on_control_packet(
        &mut self,
        from: SocketAddr,
        channel: ControlChannel,
        payload: &[u8],
        now_ns: u64,
    ) -> Vec<ControlAction> {
        let mut out = Vec::new();
        if let Err(violation) = self
            .policy
            .admit_source_addr(from, self.policy_hook.as_deref())
        {
            out.push(ControlAction::PolicyRejected { violation });
            return out;
        }
        match channel {
            ControlChannel::Swim => self.handle_swim_payload(from, payload, now_ns, &mut out),
            ControlChannel::Raft => self.handle_raft_payload(from, payload, now_ns, &mut out),
            ControlChannel::Handoff => self.handle_handoff_payload(from, payload, now_ns, &mut out),
            ControlChannel::Admin | ControlChannel::AppData => {}
        }
        self.sync_quorum_lease_transition(now_ns, &mut out);
        out
    }

    /// Periodic sans-IO tick advancing SWIM probes, Raft heartbeats/elections,
    /// autonomous quorum SBR, learner join requests, and migration retries.
    pub fn tick(&mut self, now_ns: u64) -> Vec<ControlAction> {
        let mut out = Vec::new();

        // 1. SWIM liveness & failure detection (active in RaftCp and GossipAp).
        if !matches!(self.policy.topology.mode, TopologyMode::StaticStandalone) {
            let swim_acts = self.swim.tick(SwimInstant::from_nanos(now_ns));
            self.process_swim_actions(swim_acts, now_ns, &mut out);
        }

        // 2. Raft consensus tick + learner join + autonomous SBR + rebalance.
        if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
            let raft_acts = raft.tick(RaftInstant::from_nanos(now_ns));
            self.process_raft_actions(raft_acts, now_ns, &mut out);

            let (is_voter, is_leader) = match &self.topology {
                TopologyEngine::RaftCp(r) => (r.is_voter(), r.is_leader()),
                _ => (false, false),
            };
            if !is_voter
                && now_ns.saturating_sub(self.last_join_req_ns) >= JOIN_REQUEST_INTERVAL_NS
            {
                self.last_join_req_ns = now_ns;
                self.emit_join_requests(&mut out);
            }
            if is_leader {
                self.leader_sbr_and_rebalance_tick(now_ns, &mut out);
            }

            // Prune superseded drains and retry stalled DrainComplete notifications.
            if let TopologyEngine::RaftCp(ref r) = self.topology {
                let topo = r.state_machine().topology();
                self.drains_in_flight.retain(|&tid, d| {
                    topo.migration(TabletId(tid))
                        .is_some_and(|m| m.drain_epoch == d.drain_epoch)
                });
            }
            let retry_ns = self
                .policy
                .topology
                .drain_retry_interval
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64;
            let mut complete_retries: Vec<(u32, RouteEpoch, String)> = Vec::new();
            let mut begin_retries: Vec<(u32, RouteEpoch, NodeId, ShardId)> = Vec::new();
            for (&tid, d) in &self.drains_in_flight {
                if now_ns.saturating_sub(d.started_ns) >= retry_ns {
                    if let Some(ref tok) = d.artifact_token {
                        complete_retries.push((tid, d.drain_epoch, tok.clone()));
                    } else {
                        begin_retries.push((tid, d.drain_epoch, d.to_node, d.to_shard));
                    }
                }
            }
            for (tid, dep, tok) in complete_retries {
                if let Some(d) = self.drains_in_flight.get_mut(&tid) {
                    d.started_ns = now_ns;
                }
                self.send_drain_complete(tid, dep, tok, now_ns, &mut out);
            }
            for (tid, dep, to_node, to_shard) in begin_retries {
                if let Some(d) = self.drains_in_flight.get_mut(&tid) {
                    d.started_ns = now_ns;
                }
                let to_addr = self.peer_addr_for(to_node, EndpointRole::Handoff);
                out.push(ControlAction::TabletLifecycle(
                    TabletLifecycleAction::BeginDrain {
                        tablet: TabletId(tid),
                        drain_epoch: dep,
                        to_node,
                        to_shard,
                        to_addr,
                    },
                ));
            }
        }

        self.sync_quorum_lease_transition(now_ns, &mut out);
        out
    }

    /// Notifies the control plane that a Phase 1 drain for `(tablet_id, drain_epoch)`
    /// finished flushing/streaming state with `artifact`.
    pub fn on_handoff_complete(
        &mut self,
        tablet_id: u32,
        drain_epoch: RouteEpoch,
        artifact: HandoffArtifact,
        now_ns: u64,
    ) -> Vec<ControlAction> {
        let mut out = Vec::new();
        let token = artifact.as_wire_token();
        if let Some(d) = self.drains_in_flight.get_mut(&tablet_id)
            && d.drain_epoch == drain_epoch
        {
            d.artifact_token = Some(token.clone());
            d.started_ns = now_ns;
        } else {
            let (to_node, to_shard) = self
                .migration(tablet_id)
                .map_or((NodeId(0), ShardId(0)), |m| (m.to_node, ShardId(m.to_shard)));
            self.drains_in_flight.insert(
                tablet_id,
                DrainTracking {
                    drain_epoch,
                    to_node,
                    to_shard,
                    started_ns: now_ns,
                    artifact_token: Some(token.clone()),
                },
            );
        }
        self.send_drain_complete(tablet_id, drain_epoch, token, now_ns, &mut out);
        out
    }

    fn send_drain_complete(
        &mut self,
        tablet_id: u32,
        drain_epoch: RouteEpoch,
        token: String,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        if self.is_leader() {
            let _ = self.propose_commit_migration(tablet_id, drain_epoch, now_ns, out);
        } else {
            let msg = RaftWireMsg::DrainComplete {
                from: self.node_id.as_u32(),
                tablet_id,
                drain_epoch: drain_epoch.as_u64(),
                artifact_token: token,
            };
            let encoded = encode_raft_msg(&msg);
            if let Some(leader) = self.leader_id()
                && let Some(addr) = self.peer_addr_for(leader, EndpointRole::Raft)
            {
                out.push(ControlAction::SendControl(ControlEnvelope {
                    to_node: Some(leader),
                    to_addr: addr,
                    channel: ControlChannel::Raft,
                    payload: encoded,
                }));
            } else {
                for &pid in self.peer_control_addrs.keys() {
                    if let Some(addr) = self.peer_addr_for(pid, EndpointRole::Raft) {
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(pid),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encoded.clone(),
                        }));
                    }
                }
            }
        }
    }

    /// Proposes a replicated [`TopologyCommand<NodeId>`] on the Raft leader.
    pub fn propose_command(
        &mut self,
        cmd: TopologyCommand<NodeId>,
        now_ns: u64,
    ) -> Result<Vec<ControlAction>, ControlError> {
        let TopologyEngine::RaftCp(ref mut raft) = self.topology else {
            return Err(ControlError::UnsupportedInMode(self.policy.topology.mode));
        };
        if !raft.is_leader() {
            return Err(ControlError::NotLeader {
                leader: raft.leader_id().map(NodeId),
            });
        }
        let mut out = Vec::new();
        if let Ok((_, acts)) = raft.propose(cmd_to_u32(cmd), RaftInstant::from_nanos(now_ns)) {
            self.process_raft_actions(acts, now_ns, &mut out);
        }
        Ok(out)
    }

    /// Triggers an immediate zone/policy-aware rebalance on the Raft leader.
    pub fn propose_rebalance(&mut self, now_ns: u64) -> Result<Vec<ControlAction>, ControlError> {
        let TopologyEngine::RaftCp(_) = self.topology else {
            return Err(ControlError::UnsupportedInMode(self.policy.topology.mode));
        };
        if !self.is_leader() {
            return Err(ControlError::NotLeader {
                leader: self.leader_id(),
            });
        }
        let mut out = Vec::new();
        self.schedule_rebalance_migrations(now_ns, &mut out);
        Ok(out)
    }

    /// Builds a unified [`ClusterInspectSnapshot`] consumable directly by
    /// `glommio-cluster-observer` and Prometheus `/metrics` across all runtimes.
    #[must_use]
    pub fn build_inspect_snapshot(
        &self,
        rt: &NodeRuntimeInfo,
        tablets: Vec<TabletInspect>,
        s3_ops: Vec<S3ActivityInspect>,
    ) -> ClusterInspectSnapshot {
        let admin_port = self
            .config
            .admin
            .effective_port(self.config.app_port)
            .unwrap_or(0);
        let swim_now = SwimInstant::from_millis(rt.uptime_ms);

        let mut members = Vec::new();
        let local = self.swim.local_record();
        members.push(SwimMemberInspect {
            node_id: local.node_id,
            node_epoch: local.node_epoch,
            swim_addr: format!("{}", local.addr),
            admin_base_url: if admin_port > 0 {
                Some(format!("http://{}", SocketAddr::new(self.local_ip, admin_port)))
            } else {
                None
            },
            status: String::from(member_status_str(local.status)),
            incarnation: local.incarnation,
            num_shards: local.meta.num_shards,
            phi: None,
        });
        for m in self.swim.members() {
            let m_admin = m.meta.admin_port();
            let admin_base_url = if m_admin > 0 {
                Some(format!("http://{}", SocketAddr::new(m.addr.ip(), m_admin)))
            } else {
                None
            };
            members.push(SwimMemberInspect {
                node_id: m.node_id,
                node_epoch: m.node_epoch,
                swim_addr: format!("{}", m.addr),
                admin_base_url,
                status: String::from(member_status_str(m.status)),
                incarnation: m.incarnation,
                num_shards: m.meta.num_shards,
                phi: self.swim.phi(m.node_id, swim_now),
            });
        }
        members.sort_by_key(|m| m.node_id);

        let raft_inspect = match &self.topology {
            TopologyEngine::RaftCp(r) => RaftInspectState {
                role: String::from(self.raft_role_str()),
                term: r.current_term(),
                leader_id: r.leader_id(),
                commit_index: r.commit_index(),
                last_applied: r.last_applied(),
                snapshot_index: r.snapshot_index(),
                voters: r.voters().to_vec(),
                is_voter: r.is_voter(),
                awaiting_snapshot: r.is_awaiting_snapshot(),
            },
            _ => RaftInspectState {
                role: String::from(self.raft_role_str()),
                term: 0,
                leader_id: Some(self.node_id.as_u32()),
                commit_index: 0,
                last_applied: 0,
                snapshot_index: 0,
                voters: vec![self.node_id.as_u32()],
                is_voter: true,
                awaiting_snapshot: false,
            },
        };

        let runtime = if rt.runtime.is_empty() {
            String::from("glommio-metal")
        } else {
            rt.runtime.clone()
        };
        let service_name = if rt.service_name.is_empty() {
            self.config.cluster_name.clone()
        } else {
            rt.service_name.clone()
        };
        let table = self.tablet_table();

        ClusterInspectSnapshot {
            schema_version: CLUSTER_INSPECT_SCHEMA_VERSION,
            cluster_name: self.config.cluster_name.clone(),
            runtime,
            service_name,
            node_id: self.node_id.as_u32(),
            node_epoch: self.node_epoch.as_u64(),
            arch: rt.arch.clone(),
            az: self.config.az.clone(),
            ipv4: format!("{}", self.local_ip),
            app_port: self.config.app_port,
            admin_port,
            admin_prefix: self.config.admin.prefix.clone(),
            swim_port: self.config.mux_port.unwrap_or(self.config.swim_port),
            raft_port: self.config.mux_port.unwrap_or(self.config.raft_port),
            uptime_ms: rt.uptime_ms,
            unix_secs: rt.unix_secs,
            cores: rt.cores.max(1),
            nic_driver: rt.nic_driver.clone(),
            s3_bucket: self.config.s3_bucket.clone(),
            s3_endpoint: self.config.s3_endpoint.clone(),
            raft: raft_inspect,
            members,
            topology_epoch: table.topology_epoch().as_u64(),
            num_tablets: table.num_tablets() as u32,
            tablets,
            nvme: rt.nvme.clone(),
            s3_ops,
            events: self.events.iter().cloned().collect(),
            net_rx_packets: rt.net_rx_packets,
            net_tx_packets: rt.net_tx_packets,
            net_tx_drops: rt.net_tx_drops,
            app_requests: rt.app_requests,
            actors: None,
        }
    }

    /// Appends a diagnostic event entry visible in [`Self::build_inspect_snapshot`].
    pub fn record_event(&mut self, now_ns: u64, kind: &str, message: String) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        if self.events.len() >= MAX_RECENT_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(ClusterEventInspect {
            seq,
            uptime_ms: now_ns / 1_000_000,
            kind: String::from(kind),
            message,
        });
    }

    fn refresh_cached_table(&mut self) {
        self.cached_table = table_from_engine(&self.topology);
    }

    fn record_peer_if_admitted(
        &mut self,
        node_id: NodeId,
        addr: SocketAddr,
        desc: &PeerDescriptor,
        out: &mut Vec<ControlAction>,
    ) -> bool {
        if node_id == self.node_id {
            return true;
        }
        if let Err(violation) =
            self.policy
                .admit_peer(node_id, addr, desc, self.policy_hook.as_deref())
        {
            out.push(ControlAction::PolicyRejected { violation });
            return false;
        }
        let prev_addr = self.peer_control_addrs.insert(node_id, addr);
        let prev_desc = self.peer_descriptors.insert(node_id, desc.clone());
        if prev_addr != Some(addr)
            || prev_desc.as_ref().and_then(|d| d.port_for(EndpointRole::AppHttp))
                != desc.port_for(EndpointRole::AppHttp)
        {
            self.topology_gen = self.topology_gen.saturating_add(1);
        }
        true
    }

    fn handle_swim_payload(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        let Some(msg) = decode_swim_msg(payload) else {
            return;
        };
        let swim_now = SwimInstant::from_nanos(now_ns);
        match msg {
            SwimWireMsg::Ping {
                seq,
                sender,
                digest,
            } => {
                let effective_addr = if sender.addr.ip().is_unspecified() {
                    from
                } else {
                    sender.addr
                };
                if !self.record_peer_if_admitted(
                    NodeId(sender.node_id),
                    effective_addr,
                    &sender.meta,
                    out,
                ) {
                    return;
                }
                let mut admitted_digest = Vec::with_capacity(digest.len());
                for rec in digest {
                    if NodeId(rec.node_id) == self.node_id
                        || self.record_peer_if_admitted(
                            NodeId(rec.node_id),
                            rec.addr,
                            &rec.meta,
                            out,
                        )
                    {
                        admitted_digest.push(rec);
                    }
                }
                let sender_id = sender.node_id;
                let sender_epoch = sender.node_epoch;
                let mut fixed_sender = sender;
                fixed_sender.addr = effective_addr;
                let (acts, reply_digest) =
                    self.swim
                        .on_gossip_ping(fixed_sender, &admitted_digest, swim_now);
                self.process_swim_actions(acts, now_ns, out);
                if !self.swim.is_quarantined(sender_id, sender_epoch) {
                    let ack = SwimWireMsg::Ack {
                        seq,
                        sender: self.swim.local_record().clone(),
                        digest: reply_digest,
                    };
                    let reply_addr = if self.config.mux_port.is_some() {
                        effective_addr
                    } else {
                        from
                    };
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(NodeId(sender_id)),
                        to_addr: reply_addr,
                        channel: ControlChannel::Swim,
                        payload: encode_swim_msg(&ack),
                    }));
                }
            }
            SwimWireMsg::Ack {
                seq,
                sender,
                digest,
            } => {
                let effective_addr = if sender.addr.ip().is_unspecified() {
                    from
                } else {
                    sender.addr
                };
                if !self.record_peer_if_admitted(
                    NodeId(sender.node_id),
                    effective_addr,
                    &sender.meta,
                    out,
                ) {
                    return;
                }
                if let Some(fwd) = self.indirect_forwards.remove(&seq) {
                    let reply = SwimWireMsg::PingReqAck {
                        seq: fwd.orig_seq,
                        target_id: fwd.target_id,
                        target_epoch: sender.node_epoch,
                        ok: true,
                    };
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: None,
                        to_addr: fwd.requester_addr,
                        channel: ControlChannel::Swim,
                        payload: encode_swim_msg(&reply),
                    }));
                }
                let mut admitted_digest = Vec::with_capacity(digest.len());
                for rec in digest {
                    if NodeId(rec.node_id) == self.node_id
                        || self.record_peer_if_admitted(
                            NodeId(rec.node_id),
                            rec.addr,
                            &rec.meta,
                            out,
                        )
                    {
                        admitted_digest.push(rec);
                    }
                }
                let mut fixed_sender = sender;
                fixed_sender.addr = effective_addr;
                let acts =
                    self.swim
                        .on_gossip_ack(seq, fixed_sender, &admitted_digest, swim_now);
                self.process_swim_actions(acts, now_ns, out);
            }
            SwimWireMsg::PingReq {
                seq,
                requester_id: _,
                requester_addr,
                target_id,
                target_addr,
            } => {
                if self
                    .policy
                    .admit_source_addr(target_addr, self.policy_hook.as_deref())
                    .is_err()
                {
                    return;
                }
                let proxy_seq = self.next_proxy_seq;
                self.next_proxy_seq = self.next_proxy_seq.wrapping_add(1).max(1);
                if self.indirect_forwards.len() >= 64 {
                    self.indirect_forwards.clear();
                }
                self.indirect_forwards.insert(
                    proxy_seq,
                    IndirectProbeForward {
                        orig_seq: seq,
                        requester_addr,
                        target_id,
                    },
                );
                let ping = SwimWireMsg::Ping {
                    seq: proxy_seq,
                    sender: self.swim.local_record().clone(),
                    digest: Vec::new(),
                };
                out.push(ControlAction::SendControl(ControlEnvelope {
                    to_node: Some(NodeId(target_id)),
                    to_addr: target_addr,
                    channel: ControlChannel::Swim,
                    payload: encode_swim_msg(&ping),
                }));
            }
            SwimWireMsg::PingReqAck {
                seq,
                target_id,
                target_epoch,
                ok,
            } => {
                let acts = self
                    .swim
                    .on_indirect_ack(seq, target_id, target_epoch, ok, swim_now);
                self.process_swim_actions(acts, now_ns, out);
            }
        }
    }

    fn process_swim_actions(
        &mut self,
        acts: Vec<SwimAction<u32, PeerDescriptor>>,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        for act in acts {
            match act {
                SwimAction::SendPing {
                    target,
                    addr,
                    seq,
                    digest,
                } => {
                    let msg = SwimWireMsg::Ping {
                        seq,
                        sender: self.swim.local_record().clone(),
                        digest,
                    };
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(NodeId(target)),
                        to_addr: addr,
                        channel: ControlChannel::Swim,
                        payload: encode_swim_msg(&msg),
                    }));
                }
                SwimAction::SendPingReq {
                    proxy,
                    proxy_addr,
                    seq,
                    target,
                    target_addr,
                } => {
                    let msg = SwimWireMsg::PingReq {
                        seq,
                        requester_id: self.node_id.as_u32(),
                        requester_addr: self.swim.local_record().addr,
                        target_id: target,
                        target_addr,
                    };
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(NodeId(proxy)),
                        to_addr: proxy_addr,
                        channel: ControlChannel::Swim,
                        payload: encode_swim_msg(&msg),
                    }));
                }
                SwimAction::UpsertPeer { node_id, addr } => {
                    let nid = NodeId(node_id);
                    if nid != self.node_id
                        && self
                            .policy
                            .admit_source_addr(addr, self.policy_hook.as_deref())
                            .is_ok()
                        && self.peer_control_addrs.insert(nid, addr) != Some(addr)
                    {
                        self.topology_gen = self.topology_gen.saturating_add(1);
                    }
                }
                SwimAction::QuarantinePeer {
                    node_id,
                    node_epoch,
                } => {
                    let nid = NodeId(node_id);
                    self.unreachable_since.remove(&nid);
                    self.record_event(
                        now_ns,
                        "swim",
                        format!("peer {nid} (epoch={node_epoch}) quarantined"),
                    );
                }
                SwimAction::EmitEvent(ev) => {
                    let pub_ev = self.handle_swim_event(ev, now_ns, out);
                    out.push(ControlAction::MembershipEvent(pub_ev));
                }
            }
        }
    }

    fn handle_swim_event(
        &mut self,
        ev: ClusterEvent<u32, PeerDescriptor>,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) -> ClusterEvent<NodeId> {
        match ev {
            ClusterEvent::MemberJoined(rec) => {
                let nid = NodeId(rec.node_id);
                let _ = self.record_peer_if_admitted(nid, rec.addr, &rec.meta, out);
                self.unreachable_since.remove(&nid);
                self.record_event(now_ns, "swim_join", format!("{nid} joined ({})", rec.addr));
                self.update_gossip_ap_member(nid, rec.meta.num_shards.max(1), true, out);
                ClusterEvent::MemberJoined(MemberRecord {
                    node_id: nid,
                    node_epoch: rec.node_epoch,
                    addr: rec.addr,
                    meta: (),
                    status: rec.status,
                    incarnation: rec.incarnation,
                })
            }
            ClusterEvent::MemberUpdated(rec) => {
                let nid = NodeId(rec.node_id);
                let _ = self.record_peer_if_admitted(nid, rec.addr, &rec.meta, out);
                self.update_gossip_ap_member(
                    nid,
                    rec.meta.num_shards.max(1),
                    rec.status == MemberStatus::Alive,
                    out,
                );
                ClusterEvent::MemberUpdated(MemberRecord {
                    node_id: nid,
                    node_epoch: rec.node_epoch,
                    addr: rec.addr,
                    meta: (),
                    status: rec.status,
                    incarnation: rec.incarnation,
                })
            }
            ClusterEvent::MemberReachable {
                node_id,
                node_epoch,
            } => {
                let nid = NodeId(node_id);
                self.unreachable_since.remove(&nid);
                self.record_event(now_ns, "swim_alive", format!("{nid} reachable"));
                let shards = self
                    .peer_descriptors
                    .get(&nid)
                    .map_or(1, |d| d.num_shards.max(1));
                self.update_gossip_ap_member(nid, shards, true, out);
                ClusterEvent::MemberReachable {
                    node_id: nid,
                    node_epoch,
                }
            }
            ClusterEvent::MemberUnreachable {
                node_id,
                node_epoch,
            } => {
                let nid = NodeId(node_id);
                self.unreachable_since
                    .entry(nid)
                    .or_insert((node_epoch, now_ns));
                self.record_event(
                    now_ns,
                    "swim_unreachable",
                    format!("{nid} epoch={node_epoch} unreachable"),
                );
                ClusterEvent::MemberUnreachable {
                    node_id: nid,
                    node_epoch,
                }
            }
            ClusterEvent::MemberQuarantined {
                node_id,
                node_epoch,
            } => {
                let nid = NodeId(node_id);
                self.unreachable_since.remove(&nid);
                self.record_event(
                    now_ns,
                    "swim_down",
                    format!("{nid} epoch={node_epoch} quarantined"),
                );
                self.update_gossip_ap_member(nid, 1, false, out);
                ClusterEvent::MemberQuarantined {
                    node_id: nid,
                    node_epoch,
                }
            }
        }
    }

    fn update_gossip_ap_member(
        &mut self,
        node_id: NodeId,
        shards: u16,
        active: bool,
        out: &mut Vec<ControlAction>,
    ) {
        let changed = match &mut self.topology {
            TopologyEngine::GossipAp(ring) => {
                let old_table = ring.table().clone();
                let did_change = if active {
                    ring.on_member_updated(node_id, shards, true)
                } else {
                    ring.on_member_unreachable(node_id)
                };
                if did_change {
                    let new_table = ring.table().clone();
                    Some((old_table, new_table))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((old_table, new_table)) = changed {
            self.cached_table = new_table.clone();
            self.emit_table_diff_activations(&old_table, &new_table, out);
        }
    }

    fn emit_table_diff_activations(
        &mut self,
        old_table: &TabletTable<NodeId>,
        new_table: &TabletTable<NodeId>,
        out: &mut Vec<ControlAction>,
    ) {
        self.topology_gen = self.topology_gen.saturating_add(1);
        for tid in 0..new_table.num_tablets() {
            let t = TabletId(tid as u32);
            let old_o = old_table.owner(t);
            let new_o = new_table.owner(t);
            let was_mine = old_o.is_some_and(|o| o.node == self.node_id);
            let is_mine = new_o.is_some_and(|o| o.node == self.node_id);
            if !was_mine
                && is_mine
                && let Some(o) = new_o
            {
                let source =
                    self.handoff_source_for_tablet(t.as_u32(), Some(o.epoch.as_u64().saturating_sub(1)));
                out.push(ControlAction::TabletLifecycle(
                    TabletLifecycleAction::Activate {
                        tablet: t,
                        epoch: o.epoch,
                        shard: ShardId(o.shard),
                        source,
                    },
                ));
            } else if was_mine && !is_mine {
                out.push(ControlAction::TabletLifecycle(
                    TabletLifecycleAction::DropLocal { tablet: t },
                ));
            }
        }
        out.push(ControlAction::TopologyUpdated {
            generation: self.topology_gen,
            table: new_table.clone(),
        });
    }

    fn handle_raft_payload(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        let Some(msg) = decode_raft_msg(payload) else {
            return;
        };
        let raft_now = RaftInstant::from_nanos(now_ns);
        match msg {
            RaftWireMsg::RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                self.learn_raft_peer_addr(candidate_id, from);
                // Raft §4.2.3 (Disruptive servers): ignore `RequestVote` without
                // updating term or stepping down when:
                // 1. This server holds recent leader contact within
                //    `election_timeout_min` (or is a healthy leader with active
                //    majority quorum contact), OR
                // 2. `candidate_id` has already been quarantined and removed from
                //    the committed voter configuration.
                let ignore_disruptive = match &self.topology {
                    TopologyEngine::RaftCp(r) => {
                        let cur_term = r.current_term();
                        let removed_quarantined = !r.voters().contains(&candidate_id)
                            && r.state_machine()
                                .topology()
                                .nodes()
                                .get(&candidate_id)
                                .is_some_and(|n| !n.active && n.quarantined_epoch.is_some());
                        let recent_leader = match r.role() {
                            RaftRole::Leader => self.has_leader_quorum_contact(now_ns),
                            RaftRole::Follower => {
                                r.leader_id().is_some()
                                    && self.last_raft_leader_rx_ns.is_some_and(|(t, ts)| {
                                        t == cur_term
                                            && now_ns.saturating_sub(ts)
                                                < RAFT_ELECTION_TIMEOUT_MIN_NS
                                    })
                            }
                            RaftRole::Candidate => false,
                        };
                        removed_quarantined || recent_leader
                    }
                    _ => false,
                };
                if ignore_disruptive {
                    return;
                }
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    let acts = raft.on_request_vote(
                        term,
                        candidate_id,
                        last_log_index,
                        last_log_term,
                        raft_now,
                    );
                    self.process_raft_actions(acts, now_ns, out);
                }
            }
            RaftWireMsg::RequestVoteResp {
                from: peer,
                term,
                vote_granted,
            } => {
                self.learn_raft_peer_addr(peer, from);
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    if vote_granted && term == raft.current_term() {
                        self.voter_contacts.insert(peer, (term, now_ns));
                    }
                    let acts = raft.on_request_vote_resp(peer, term, vote_granted, raft_now);
                    self.process_raft_actions(acts, now_ns, out);
                }
            }
            RaftWireMsg::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => {
                self.learn_raft_peer_addr(leader_id, from);
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    let acts = raft.on_append_entries(
                        term,
                        leader_id,
                        prev_log_index,
                        prev_log_term,
                        &entries,
                        leader_commit,
                        raft_now,
                    );
                    self.process_raft_actions(acts, now_ns, out);
                    if let TopologyEngine::RaftCp(ref r) = self.topology
                        && r.role() == RaftRole::Follower
                        && r.current_term() == term
                    {
                        self.last_raft_leader_rx_ns = Some((term, now_ns));
                        let high_commit = match self.highest_seen_leader_commit {
                            Some((t, c)) if t == term => c.max(leader_commit),
                            _ => leader_commit,
                        };
                        self.highest_seen_leader_commit = Some((term, high_commit));
                        if !r.is_awaiting_snapshot() && r.last_applied() >= high_commit {
                            self.last_leader_contact_ns = Some((term, now_ns));
                        }
                    }
                }
            }
            RaftWireMsg::AppendEntriesResp {
                from: peer,
                term,
                success,
                match_index,
            } => {
                self.learn_raft_peer_addr(peer, from);
                let mut promote_learner: Option<u32> = None;
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    let acts =
                        raft.on_append_entries_resp(peer, term, success, match_index, raft_now);
                    self.process_raft_actions(acts, now_ns, out);
                    if let TopologyEngine::RaftCp(ref r) = self.topology {
                        if r.is_leader() && term == r.current_term() {
                            self.voter_contacts.insert(peer, (term, now_ns));
                        }
                        if r.is_leader()
                            && r.state_machine().is_learner(peer)
                            && !r.voters().contains(&peer)
                            && match_index >= r.snapshot_index().max(1)
                        {
                            promote_learner = Some(peer);
                        }
                    }
                }
                if let Some(learner) = promote_learner {
                    self.promote_learner_to_voter(learner, now_ns, out);
                }
            }
            RaftWireMsg::InstallSnapshot {
                term,
                leader_id,
                snapshot,
            } => {
                self.learn_raft_peer_addr(leader_id, from);
                let prev_table = self.cached_table.clone();
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    let acts = raft.on_install_snapshot(term, leader_id, snapshot, raft_now);
                    self.process_raft_actions(acts, now_ns, out);
                    if let TopologyEngine::RaftCp(ref r) = self.topology
                        && r.role() == RaftRole::Follower
                        && r.current_term() == term
                    {
                        self.last_raft_leader_rx_ns = Some((term, now_ns));
                    }
                    // Intentionally do NOT refresh `last_leader_contact_ns` here:
                    // `InstallSnapshot` only restores up to `snapshot.last_included_index`,
                    // which may still lag `leader_commit`. The follow-up `AppendEntries`
                    // with `last_applied >= leader_commit` grants the quorum lease once
                    // the follower is genuinely caught up.
                    let sbr_floor_ns = self.quorum_lease_ns().saturating_mul(3);
                    if let TopologyEngine::RaftCp(ref r) = self.topology {
                        let q_ids: Vec<u32> = r
                            .state_machine()
                            .topology()
                            .nodes()
                            .iter()
                            .filter(|(_, n)| !n.active && n.quarantined_epoch.is_some())
                            .map(|(&id, _)| id)
                            .collect();
                        for qid in q_ids {
                            self.quarantined_rebalance_after
                                .entry(qid)
                                .or_insert_with(|| now_ns.saturating_add(sbr_floor_ns));
                        }
                    }
                }
                self.refresh_cached_table();
                if self.cached_table != prev_table {
                    let next_table = self.cached_table.clone();
                    self.emit_table_diff_activations(&prev_table, &next_table, out);
                }
            }
            RaftWireMsg::InstallSnapshotResp {
                from: peer,
                term,
                success,
                match_index,
            } => {
                self.learn_raft_peer_addr(peer, from);
                let mut promote_learner: Option<u32> = None;
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                    let acts =
                        raft.on_install_snapshot_resp(peer, term, success, match_index, raft_now);
                    self.process_raft_actions(acts, now_ns, out);
                    if let TopologyEngine::RaftCp(ref r) = self.topology {
                        if r.is_leader() && term == r.current_term() {
                            self.voter_contacts.insert(peer, (term, now_ns));
                        }
                        if r.is_leader()
                            && r.state_machine().is_learner(peer)
                            && !r.voters().contains(&peer)
                            && success
                            && match_index >= r.snapshot_index().max(1)
                        {
                            promote_learner = Some(peer);
                        }
                    }
                }
                if let Some(learner) = promote_learner {
                    self.promote_learner_to_voter(learner, now_ns, out);
                }
            }
            RaftWireMsg::JoinRequest {
                node_id: joiner,
                node_epoch,
                swim_addr,
                descriptor,
            } => {
                if joiner == self.node_id.as_u32() {
                    return;
                }
                let effective_addr = if swim_addr.ip().is_unspecified() {
                    from
                } else {
                    swim_addr
                };
                if !self.record_peer_if_admitted(NodeId(joiner), effective_addr, &descriptor, out) {
                    return;
                }
                let swim_acts = self.swim.observe_peer(
                    joiner,
                    node_epoch,
                    effective_addr,
                    descriptor.clone(),
                    SwimInstant::from_nanos(now_ns),
                );
                self.process_swim_actions(swim_acts, now_ns, out);

                if self.is_leader() {
                    self.admit_joining_node(joiner, descriptor.num_shards.max(1), now_ns, out);
                } else if let Some(leader) = self.leader_id()
                    && let Some(leader_addr) = self.peer_addr_for(leader, EndpointRole::Raft)
                {
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(leader),
                        to_addr: leader_addr,
                        channel: ControlChannel::Raft,
                        payload: payload.to_vec(),
                    }));
                }
            }
            RaftWireMsg::DrainComplete {
                from: peer,
                tablet_id,
                drain_epoch,
                artifact_token: _,
            } => {
                self.learn_raft_peer_addr(peer, from);
                if self.is_leader() {
                    let _ = self.propose_commit_migration(
                        tablet_id,
                        RouteEpoch(drain_epoch),
                        now_ns,
                        out,
                    );
                }
            }
        }
    }

    fn learn_raft_peer_addr(&mut self, peer_id: u32, from: SocketAddr) {
        let nid = NodeId(peer_id);
        if nid == self.node_id {
            return;
        }
        // On 1-port mux transports (TCP / mTLS / QUIC), inbound connections arrive
        // from ephemeral client source ports; never overwrite a known listening mux
        // port with an ephemeral source port.
        if self.config.mux_port.is_some() {
            return;
        }
        self.peer_control_addrs.entry(nid).or_insert(from);
        self.peer_descriptors
            .entry(nid)
            .or_insert_with(|| PeerDescriptor::new(1))
            .set_endpoint(EndpointRole::Raft, from.port());
    }

    fn admit_joining_node(
        &mut self,
        node_id: u32,
        num_shards: u16,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        if node_id == self.node_id.as_u32() {
            return;
        }
        let raft_now = RaftInstant::from_nanos(now_ns);
        let need_reg;
        if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
            if !raft.is_leader() {
                return;
            }
            if !raft.voters().contains(&node_id) {
                raft.state_machine_mut().add_learner(node_id);
                if raft.snapshot().is_none() && raft.last_applied() > 0 && raft.compact_log() {
                    out.push(ControlAction::PersistRaftState {
                        bytes: encode_persistent_state(&raft.persistent_state()),
                    });
                }
            }
            need_reg = raft
                .state_machine()
                .topology()
                .nodes()
                .get(&node_id)
                .is_none_or(|n| !n.active || n.num_shards != num_shards);
            if need_reg
                && let Ok((_, acts)) = raft.propose(
                    TopologyCommand::RegisterNode {
                        node_id,
                        num_shards: num_shards.max(1),
                    },
                    raft_now,
                )
            {
                self.process_raft_actions(acts, now_ns, out);
            }
        }
    }

    fn handle_handoff_payload(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        let Some(msg) = decode_handoff_msg(payload) else {
            return;
        };
        match msg {
            HandoffWireMsg::Chunk {
                from: sender,
                tablet_id,
                drain_epoch,
                chunk_idx,
                total_chunks,
                total_bytes,
                full_crc32c,
                data,
            } => {
                if (total_bytes as usize) > MAX_REASSEMBLY_BYTES {
                    return;
                }
                // Idempotent re-ACK if the previous ChunkAck was lost on the wire.
                if let Some(&(acked_epoch, acked_crc)) = self.completed_direct_acks.get(&tablet_id)
                    && acked_epoch == drain_epoch
                    && acked_crc == full_crc32c
                {
                    let ack = HandoffWireMsg::ChunkAck {
                        from: self.node_id,
                        tablet_id,
                        drain_epoch,
                        ok: true,
                        full_crc32c: acked_crc,
                    };
                    let reply_addr = self
                        .peer_addr_for(sender, EndpointRole::Handoff)
                        .unwrap_or(from);
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(sender),
                        to_addr: reply_addr,
                        channel: ControlChannel::Handoff,
                        payload: encode_handoff_msg(&ack),
                    }));
                    return;
                }
                if !self.direct_inbound.contains_key(&tablet_id)
                    && self.direct_inbound.len() >= MAX_INFLIGHT_REASSEMBLIES
                {
                    return;
                }
                let entry = self
                    .direct_inbound
                    .entry(tablet_id)
                    .or_insert_with(|| InboundReassembly {
                        drain_epoch,
                        total_chunks,
                        total_bytes,
                        full_crc32c,
                        chunks: BTreeMap::new(),
                    });
                if entry.drain_epoch < drain_epoch {
                    *entry = InboundReassembly {
                        drain_epoch,
                        total_chunks,
                        total_bytes,
                        full_crc32c,
                        chunks: BTreeMap::new(),
                    };
                } else if entry.drain_epoch > drain_epoch {
                    return;
                }
                entry.chunks.insert(chunk_idx, data);
                if entry.chunks.len() == usize::from(entry.total_chunks) {
                    let Some(done) = self.direct_inbound.remove(&tablet_id) else {
                        return;
                    };
                    let mut buf = Vec::with_capacity(done.total_bytes as usize);
                    for idx in 0..done.total_chunks {
                        if let Some(c) = done.chunks.get(&idx) {
                            buf.extend_from_slice(c);
                        }
                    }
                    let ok = buf.len() == done.total_bytes as usize
                        && crc32c(&buf) == done.full_crc32c;
                    if ok {
                        self.direct_ready_snapshots
                            .insert(tablet_id, (drain_epoch, buf));
                        self.completed_direct_acks
                            .insert(tablet_id, (drain_epoch, done.full_crc32c));
                        self.record_event(
                            now_ns,
                            "p2p_handoff_rx",
                            format!(
                                "tablet-{tablet_id} received {} bytes from {sender}",
                                done.total_bytes
                            ),
                        );
                    }
                    let ack = HandoffWireMsg::ChunkAck {
                        from: self.node_id,
                        tablet_id,
                        drain_epoch,
                        ok,
                        full_crc32c: done.full_crc32c,
                    };
                    let reply_addr = self
                        .peer_addr_for(sender, EndpointRole::Handoff)
                        .unwrap_or(from);
                    out.push(ControlAction::SendControl(ControlEnvelope {
                        to_node: Some(sender),
                        to_addr: reply_addr,
                        channel: ControlChannel::Handoff,
                        payload: encode_handoff_msg(&ack),
                    }));
                }
            }
            HandoffWireMsg::ChunkAck {
                from: receiver,
                tablet_id,
                drain_epoch,
                ok,
                full_crc32c,
            } => {
                if !ok {
                    return;
                }
                let matches = self
                    .drains_in_flight
                    .get(&tablet_id)
                    .is_some_and(|d| d.drain_epoch == RouteEpoch(drain_epoch));
                if matches {
                    self.record_event(
                        now_ns,
                        "p2p_handoff_ack",
                        format!("tablet-{tablet_id} acked by {receiver}"),
                    );
                    let follow = self.on_handoff_complete(
                        tablet_id,
                        RouteEpoch(drain_epoch),
                        HandoffArtifact::DirectStreamed {
                            bytes: 0,
                            crc32c: full_crc32c,
                        },
                        now_ns,
                    );
                    out.extend(follow);
                }
            }
        }
    }

    fn promote_learner_to_voter(
        &mut self,
        learner: u32,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        if let TopologyEngine::RaftCp(ref mut raft) = self.topology
            && let Ok((_, acts)) = raft.propose_add_voter(learner, RaftInstant::from_nanos(now_ns))
        {
            self.record_event(
                now_ns,
                "voter_added",
                format!("promoted node-{learner} to voter"),
            );
            self.process_raft_actions(acts, now_ns, out);
        }
    }

    fn propose_commit_migration(
        &mut self,
        tablet_id: u32,
        drain_epoch: RouteEpoch,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) -> bool {
        let TopologyEngine::RaftCp(ref mut raft) = self.topology else {
            return false;
        };
        if !raft.is_leader() {
            return false;
        }
        let still_draining = raft
            .state_machine()
            .topology()
            .migration(TabletId(tablet_id))
            .is_some_and(|m| m.drain_epoch == drain_epoch);
        if !still_draining {
            return false;
        }
        if let Ok((_, acts)) = raft.propose(
            TopologyCommand::CommitMigration {
                tablet: TabletId(tablet_id),
                drain_epoch,
            },
            RaftInstant::from_nanos(now_ns),
        ) {
            self.process_raft_actions(acts, now_ns, out);
            return true;
        }
        false
    }

    fn emit_join_requests(&self, out: &mut Vec<ControlAction>) {
        let primary_port = self.config.mux_port.unwrap_or(self.config.swim_port);
        let msg = RaftWireMsg::JoinRequest {
            node_id: self.node_id.as_u32(),
            node_epoch: self.node_epoch.as_u64(),
            swim_addr: SocketAddr::new(self.local_ip, primary_port),
            descriptor: self.local_descriptor.clone(),
        };
        let encoded = encode_raft_msg(&msg);
        for &pid in self.peer_control_addrs.keys() {
            let is_quarantined = self
                .swim
                .member(pid.as_u32())
                .is_some_and(|m| m.status == MemberStatus::Quarantined);
            if !is_quarantined
                && let Some(addr) = self.peer_addr_for(pid, EndpointRole::Raft)
            {
                out.push(ControlAction::SendControl(ControlEnvelope {
                    to_node: Some(pid),
                    to_addr: addr,
                    channel: ControlChannel::Raft,
                    payload: encoded.clone(),
                }));
            }
        }
    }

    fn leader_sbr_and_rebalance_tick(&mut self, now_ns: u64, out: &mut Vec<ControlAction>) {
        if !self.has_quorum_lease(now_ns) {
            return;
        }
        let TopologyMode::RaftCp { sbr } = self.policy.topology.mode else {
            return;
        };
        let (stable_after, auto_rebalance, auto_register, min_quorum) = match sbr {
            SbrPolicy::Disabled => return,
            SbrPolicy::QuorumKeepMajority {
                stable_after,
                auto_rebalance,
                auto_register_members,
            } => (stable_after, auto_rebalance, auto_register_members, None),
            SbrPolicy::StaticQuorum {
                min_quorum,
                stable_after,
                auto_rebalance,
            } => (stable_after, auto_rebalance, true, Some(min_quorum)),
        };

        let raft_now = RaftInstant::from_nanos(now_ns);
        let raw_grace_ns = stable_after.as_nanos().min(u128::from(u64::MAX)) as u64;
        let grace_ns = raw_grace_ns.max(self.quorum_lease_ns().saturating_mul(3));

        // 1. Check static quorum guard & self-quarantine guard.
        // A leader whose own boot epoch was already quarantined must never
        // quarantine healthy peers, and SBR must never leave zero active nodes.
        let alive_count = 1 + self
            .swim
            .members()
            .into_iter()
            .filter(|m| m.status == MemberStatus::Alive)
            .count();
        let active_nodes_count = match &self.topology {
            TopologyEngine::RaftCp(r) => r
                .state_machine()
                .topology()
                .nodes()
                .values()
                .filter(|n| n.active)
                .count(),
            _ => 0,
        };
        let min_active_floor = min_quorum.unwrap_or(1).max(1);
        let can_quarantine = !self.is_self_quarantined()
            && min_quorum.is_none_or(|mq| alive_count >= mq)
            && active_nodes_count > min_active_floor;

        // 2. Quarantine peers unreachable past `stable_after`.
        if can_quarantine {
            let mut remaining_active = active_nodes_count;
            let mut to_quarantine: Vec<(u32, u64)> = Vec::new();
            for (&pid, &(epoch, since)) in &self.unreachable_since {
                if remaining_active <= min_active_floor {
                    break;
                }
                if now_ns.saturating_sub(since) >= grace_ns {
                    let (already_q, is_active) = match &self.topology {
                        TopologyEngine::RaftCp(r) => match r
                            .state_machine()
                            .topology()
                            .nodes()
                            .get(&pid.as_u32())
                        {
                            Some(n) => (
                                !n.active && n.quarantined_epoch.is_some_and(|e| e >= epoch),
                                n.active,
                            ),
                            None => (false, false),
                        },
                        _ => (true, false),
                    };
                    if !already_q {
                        if is_active {
                            remaining_active = remaining_active.saturating_sub(1);
                        }
                        to_quarantine.push((pid.as_u32(), epoch));
                    }
                }
            }
            for (pid, epoch) in to_quarantine {
                if let TopologyEngine::RaftCp(ref mut raft) = self.topology
                    && let Ok((_, acts)) = raft.propose(
                        TopologyCommand::QuarantineNode {
                            node_id: pid,
                            node_epoch: epoch,
                        },
                        raft_now,
                    )
                {
                    self.record_event(
                        now_ns,
                        "sbr_quarantine",
                        format!("leader quarantined node-{pid} epoch={epoch}"),
                    );
                    self.process_raft_actions(acts, now_ns, out);
                }
            }
        }

        // 3. Auto-register leader & reachable SWIM peers, and promote caught-up learners.
        if auto_register {
            let own_shards = self.local_descriptor.num_shards.max(1);
            let own_id = self.node_id.as_u32();
            let own_need_reg = !self.is_self_quarantined()
                && match &self.topology {
                    TopologyEngine::RaftCp(r) => r
                        .state_machine()
                        .topology()
                        .nodes()
                        .get(&own_id)
                        .is_none_or(|n| !n.active || n.num_shards != own_shards),
                    _ => false,
                };
            if own_need_reg
                && let TopologyEngine::RaftCp(ref mut raft) = self.topology
                && let Ok((_, acts)) = raft.propose(
                    TopologyCommand::RegisterNode {
                        node_id: own_id,
                        num_shards: own_shards,
                    },
                    raft_now,
                )
            {
                self.process_raft_actions(acts, now_ns, out);
            }

            let alive_peers: Vec<(u32, u16)> = self
                .swim
                .reachable_peers()
                .into_iter()
                .map(|m| (m.node_id, m.meta.num_shards.max(1)))
                .collect();
            for (nid, shards) in alive_peers {
                let (need_reg, is_voter) = match &self.topology {
                    TopologyEngine::RaftCp(r) => (
                        r.state_machine()
                            .topology()
                            .nodes()
                            .get(&nid)
                            .is_none_or(|n| !n.active || n.num_shards != shards),
                        r.voters().contains(&nid),
                    ),
                    _ => (false, true),
                };
                if need_reg {
                    self.admit_joining_node(nid, shards, now_ns, out);
                } else if !is_voter {
                    let mut should_promote = false;
                    if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                        raft.state_machine_mut().add_learner(nid);
                        if raft.snapshot().is_none()
                            && raft.last_applied() > 0
                            && raft.compact_log()
                        {
                            out.push(ControlAction::PersistRaftState {
                                bytes: encode_persistent_state(&raft.persistent_state()),
                            });
                        }
                        let snap_floor = raft.snapshot_index().max(1);
                        if raft.peer_match_index(nid) >= snap_floor {
                            should_promote = true;
                        }
                    }
                    if should_promote {
                        self.promote_learner_to_voter(nid, now_ns, out);
                    }
                }
            }
        }

        // 4. Retire quarantined dead voter once a replacement voter has joined (> 3 voters).
        let dead_voter = match &self.topology {
            TopologyEngine::RaftCp(r) if r.voters().len() > 3 => r
                .voters()
                .iter()
                .copied()
                .find(|&v| {
                    v != self.node_id.as_u32()
                        && r.state_machine()
                            .topology()
                            .nodes()
                            .get(&v)
                            .is_some_and(|n| !n.active && n.quarantined_epoch.is_some())
                }),
            _ => None,
        };
        if let Some(dead) = dead_voter
            && let TopologyEngine::RaftCp(ref mut raft) = self.topology
            && let Ok((_, acts)) = raft.propose_remove_voter(dead, raft_now)
        {
            self.process_raft_actions(acts, now_ns, out);
        }

        // 5. Auto-commit Phase 1 drains whose outgoing owner is quarantined/inactive
        //    (respecting any post-quarantine lease-expiry cooldown).
        let auto_commit: Vec<(u32, RouteEpoch)> = match &self.topology {
            TopologyEngine::RaftCp(r) => {
                let topo = r.state_machine().topology();
                topo.draining()
                    .values()
                    .filter(|m| {
                        let fence_active = self
                            .quarantined_rebalance_after
                            .get(&m.from_node)
                            .is_some_and(|&safe_at| now_ns < safe_at);
                        let owner_inactive = !fence_active
                            && topo.nodes().get(&m.from_node).is_none_or(|n| !n.active);
                        let local_ready = self
                            .drains_in_flight
                            .get(&m.tablet.as_u32())
                            .is_some_and(|d| {
                                d.drain_epoch == m.drain_epoch && d.artifact_token.is_some()
                            });
                        owner_inactive || local_ready
                    })
                    .map(|m| (m.tablet.as_u32(), m.drain_epoch))
                    .collect()
            }
            _ => Vec::new(),
        };
        for (tid, dep) in auto_commit {
            let _ = self.propose_commit_migration(tid, dep, now_ns, out);
        }

        // 6. Schedule policy-aware rebalance migrations up to `max_concurrent_migrations`.
        if auto_rebalance {
            self.schedule_rebalance_migrations(now_ns, out);
        }
    }

    fn schedule_rebalance_migrations(&mut self, now_ns: u64, out: &mut Vec<ControlAction>) {
        let (active_migs, plan) = match &self.topology {
            TopologyEngine::RaftCp(r) => {
                let topo = r.state_machine().topology();
                let active_migs = topo.draining().len();
                let plan = match &self.policy.topology.placement {
                    PlacementPolicy::Balanced => topo.plan_rebalance(),
                    PlacementPolicy::ZoneSpread => {
                        topo.plan_rebalance_with_zones(|n| self.zone_for_node(NodeId(n)), None)
                    }
                    PlacementPolicy::PinZones(_) => {
                        let allowed = self.policy.pinned_zones();
                        topo.plan_rebalance_with_zones(
                            |n| self.zone_for_node(NodeId(n)),
                            allowed.as_ref(),
                        )
                    }
                };
                (active_migs, plan)
            }
            _ => return,
        };
        let cap = self.policy.topology.max_concurrent_migrations.max(1);
        let mut budget = cap.saturating_sub(active_migs);
        if budget == 0 {
            return;
        }
        for (tid, to_node, to_shard) in plan {
            if budget == 0 {
                break;
            }
            let from_node = self
                .tablet_owner(tid.as_u32())
                .map_or(self.node_id, |o| o.node);
            if self
                .quarantined_rebalance_after
                .get(&from_node.as_u32())
                .is_some_and(|&safe_at| now_ns < safe_at)
            {
                continue;
            }
            if let Some(ref hook) = self.policy_hook
                && let Err(reason) = hook.allow_migration(tid.as_u32(), from_node, NodeId(to_node))
            {
                out.push(ControlAction::PolicyRejected {
                    violation: PolicyViolation::CustomHookRejected { reason },
                });
                continue;
            }
            if let TopologyEngine::RaftCp(ref mut raft) = self.topology
                && let Ok((_, acts)) = raft.propose(
                    TopologyCommand::BeginMigration {
                        tablet: tid,
                        to_node,
                        to_shard,
                    },
                    RaftInstant::from_nanos(now_ns),
                )
            {
                self.process_raft_actions(acts, now_ns, out);
                budget = budget.saturating_sub(1);
            }
        }
    }

    fn zone_for_node(&self, node_id: NodeId) -> Option<String> {
        if node_id == self.node_id {
            return self.local_descriptor.zone.clone();
        }
        self.peer_descriptors
            .get(&node_id)
            .and_then(|d| d.zone.clone())
    }

    fn handoff_source_for_tablet(
        &mut self,
        tablet_id: u32,
        expected_drain_epoch: Option<u64>,
    ) -> HandoffSource {
        if let Some((stored_epoch, bytes)) = self.direct_ready_snapshots.remove(&tablet_id)
            && expected_drain_epoch.is_none_or(|exp| stored_epoch == exp)
        {
            return HandoffSource::DirectBytes(bytes);
        }
        match &self.policy.handoff.strategy {
            HandoffStrategy::S3Checkpoint { .. } | HandoffStrategy::Hybrid { .. } => {
                if self.config.s3_enabled() {
                    HandoffSource::S3Prefix(format!(
                        "clusters/{}/tablets/tablet-{tablet_id:04}/",
                        self.config.cluster_name
                    ))
                } else {
                    HandoffSource::Stateless
                }
            }
            HandoffStrategy::DirectPeerStream { .. } | HandoffStrategy::StatelessFence => {
                HandoffSource::Stateless
            }
        }
    }

    fn prune_stale_direct_handoff(&mut self, tid: u32, obsolete_below_epoch: u64) {
        if self
            .direct_ready_snapshots
            .get(&tid)
            .is_some_and(|(ep, _)| *ep < obsolete_below_epoch)
        {
            self.direct_ready_snapshots.remove(&tid);
        }
        if self
            .direct_inbound
            .get(&tid)
            .is_some_and(|inb| inb.drain_epoch < obsolete_below_epoch)
        {
            self.direct_inbound.remove(&tid);
        }
        if self
            .completed_direct_acks
            .get(&tid)
            .is_some_and(|(ep, _)| *ep < obsolete_below_epoch)
        {
            self.completed_direct_acks.remove(&tid);
        }
    }

    fn process_raft_actions(
        &mut self,
        acts: Vec<NodeAction<TopologyRaftSm, u32>>,
        now_ns: u64,
        out: &mut Vec<ControlAction>,
    ) {
        let mut topology_changed = false;
        let mut effects = Vec::new();
        for act in acts {
            match act {
                RaftAction::PersistState => {
                    if let TopologyEngine::RaftCp(ref raft) = self.topology {
                        out.push(ControlAction::PersistRaftState {
                            bytes: encode_persistent_state(&raft.persistent_state()),
                        });
                    }
                }
                RaftAction::SendRequestVote {
                    to,
                    term,
                    candidate_id,
                    last_log_index,
                    last_log_term,
                } => {
                    if let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft) {
                        let msg = RaftWireMsg::RequestVote {
                            term,
                            candidate_id,
                            last_log_index,
                            last_log_term,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SendRequestVoteResp {
                    to,
                    term,
                    vote_granted,
                } => {
                    if let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft) {
                        let msg = RaftWireMsg::RequestVoteResp {
                            from: self.node_id.as_u32(),
                            term,
                            vote_granted,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SendAppendEntries {
                    to,
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit,
                } => {
                    // Raft §6.2 CheckQuorum + asymmetric-partition lease fence:
                    // 1. A leader that lost majority contact MUST NOT keep
                    //    refreshing follower leases in a >= 2-node minority.
                    // 2. While an active (non-quarantined) leader holds an
                    //    unreachable active peer in `unreachable_since` on the
                    //    path to SBR quarantine, pause renewing that peer's
                    //    follower lease so an asymmetric `leader -> follower`
                    //    link cannot renew its lease 1 ms before `QuarantineNode`.
                    let suppress_for_quarantine = !self.is_self_quarantined()
                        && self.unreachable_since.contains_key(&NodeId(to))
                        && match &self.topology {
                            TopologyEngine::RaftCp(r) => r
                                .state_machine()
                                .topology()
                                .nodes()
                                .get(&to)
                                .is_some_and(|n| n.active),
                            _ => false,
                        };
                    if self.has_leader_quorum_contact(now_ns)
                        && !suppress_for_quarantine
                        && let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft)
                    {
                        self.last_sent_ae_to.insert(to, now_ns);
                        let msg = RaftWireMsg::AppendEntries {
                            term,
                            leader_id,
                            prev_log_index,
                            prev_log_term,
                            entries,
                            leader_commit,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SendAppendEntriesResp {
                    to,
                    term,
                    success,
                    match_index,
                } => {
                    if let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft) {
                        let msg = RaftWireMsg::AppendEntriesResp {
                            from: self.node_id.as_u32(),
                            term,
                            success,
                            match_index,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SendInstallSnapshot {
                    to,
                    term,
                    leader_id,
                    snapshot,
                } => {
                    if let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft) {
                        let msg = RaftWireMsg::InstallSnapshot {
                            term,
                            leader_id,
                            snapshot,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SendInstallSnapshotResp {
                    to,
                    term,
                    success,
                    match_index,
                } => {
                    if let Some(addr) = self.peer_addr_for(NodeId(to), EndpointRole::Raft) {
                        let msg = RaftWireMsg::InstallSnapshotResp {
                            from: self.node_id.as_u32(),
                            term,
                            success,
                            match_index,
                        };
                        out.push(ControlAction::SendControl(ControlEnvelope {
                            to_node: Some(NodeId(to)),
                            to_addr: addr,
                            channel: ControlChannel::Raft,
                            payload: encode_raft_msg(&msg),
                        }));
                    }
                }
                RaftAction::SnapshotInstalled => {
                    topology_changed = true;
                    let idx = self.raft_snapshot_index();
                    self.record_event(
                        now_ns,
                        "raft_snapshot",
                        format!("installed topology snapshot at index {idx}"),
                    );
                }
                RaftAction::ApplyEffect {
                    log_index: _,
                    effect,
                } => {
                    effects.push(effect);
                }
                RaftAction::VotersUpdated {
                    log_index: _,
                    voters,
                } => {
                    topology_changed = true;
                    if let TopologyEngine::RaftCp(ref mut raft) = self.topology {
                        for &v in &voters {
                            raft.state_machine_mut().remove_learner(v);
                        }
                    }
                    self.record_event(now_ns, "raft_voters", format!("voters updated: {voters:?}"));
                }
                RaftAction::LeadershipChanged {
                    role,
                    leader_id,
                    term,
                } => {
                    if role == RaftRole::Leader {
                        if let TopologyEngine::RaftCp(ref r) = self.topology {
                            self.leader_barrier_index = Some((term, r.last_log_index()));
                        }
                        // Reset unreachable timers on new leadership so a freshly
                        // elected leader always observes a full lease-safe grace
                        // window in its own term before quarantining any peer
                        // that might still hold a previous-term lease.
                        for (_, since) in self.unreachable_since.values_mut() {
                            *since = now_ns;
                        }
                    } else {
                        self.leader_barrier_index = None;
                    }
                    self.topology_gen = self.topology_gen.saturating_add(1);
                    self.record_event(
                        now_ns,
                        "raft_role",
                        format!(
                            "role={} leader={:?} term={term}",
                            raft_role_str(role),
                            leader_id
                        ),
                    );
                }
            }
        }

        for eff in effects {
            topology_changed = true;
            match eff {
                TopologyEffect::NodeRegistered {
                    node_id,
                    num_shards,
                } => {
                    self.quarantined_rebalance_after.remove(&node_id);
                    self.record_event(
                        now_ns,
                        "node_registered",
                        format!("node-{node_id} shards={num_shards}"),
                    );
                }
                TopologyEffect::QuarantineNode {
                    node_id,
                    node_epoch,
                } => {
                    let swim_acts = self.swim.quarantine_node(node_id, node_epoch);
                    self.process_swim_actions(swim_acts, now_ns, out);
                    let was_unreach = self.unreachable_since.remove(&NodeId(node_id));
                    let sbr_floor_ns = self.quorum_lease_ns().saturating_mul(3);
                    let last_ae = self.last_sent_ae_to.get(&node_id).copied().unwrap_or(0);
                    let safe_reassign_at = match was_unreach {
                        Some((_, unreach_ts)) if last_ae <= unreach_ts => {
                            unreach_ts.saturating_add(sbr_floor_ns)
                        }
                        _ => now_ns.saturating_add(sbr_floor_ns),
                    };
                    self.quarantined_rebalance_after
                        .insert(node_id, safe_reassign_at);
                    self.record_event(
                        now_ns,
                        "node_quarantined",
                        format!("node-{node_id} epoch={node_epoch}"),
                    );
                }
                TopologyEffect::BeginDrain { migration } => {
                    let tid = migration.tablet.as_u32();
                    self.record_event(
                        now_ns,
                        "begin_drain",
                        format!(
                            "tablet-{tid} node-{} -> node-{} epoch={}",
                            migration.from_node,
                            migration.to_node,
                            migration.drain_epoch.as_u64()
                        ),
                    );
                    if migration.from_node == self.node_id.as_u32() {
                        let to_node = NodeId(migration.to_node);
                        let to_shard = ShardId(migration.to_shard);
                        self.drains_in_flight.insert(
                            tid,
                            DrainTracking {
                                drain_epoch: migration.drain_epoch,
                                to_node,
                                to_shard,
                                started_ns: now_ns,
                                artifact_token: None,
                            },
                        );
                        let to_addr = self.peer_addr_for(to_node, EndpointRole::Handoff);
                        out.push(ControlAction::TabletLifecycle(
                            TabletLifecycleAction::BeginDrain {
                                tablet: migration.tablet,
                                drain_epoch: migration.drain_epoch,
                                to_node,
                                to_shard,
                                to_addr,
                            },
                        ));
                    }
                }
                TopologyEffect::CommitMigration {
                    tablet,
                    previous_owner,
                    new_owner,
                } => {
                    let tid = tablet.as_u32();
                    self.drains_in_flight.remove(&tid);
                    self.record_event(
                        now_ns,
                        "commit_migration",
                        format!(
                            "tablet-{tid} node-{} -> node-{} epoch={}",
                            previous_owner.node,
                            new_owner.node,
                            new_owner.epoch.as_u64()
                        ),
                    );
                    if new_owner.node == self.node_id.as_u32() {
                        let expected_drain = new_owner.epoch.as_u64().saturating_sub(1);
                        let source = self.handoff_source_for_tablet(tid, Some(expected_drain));
                        self.prune_stale_direct_handoff(tid, new_owner.epoch.as_u64());
                        out.push(ControlAction::TabletLifecycle(
                            TabletLifecycleAction::Activate {
                                tablet,
                                epoch: new_owner.epoch,
                                shard: ShardId(new_owner.shard),
                                source,
                            },
                        ));
                    } else if previous_owner.node == self.node_id.as_u32() {
                        self.prune_stale_direct_handoff(tid, new_owner.epoch.as_u64());
                        out.push(ControlAction::TabletLifecycle(
                            TabletLifecycleAction::DropLocal { tablet },
                        ));
                    } else {
                        self.prune_stale_direct_handoff(tid, new_owner.epoch.as_u64());
                    }
                }
                TopologyEffect::AbortMigration { tablet, owner } => {
                    let tid = tablet.as_u32();
                    self.drains_in_flight.remove(&tid);
                    self.prune_stale_direct_handoff(tid, owner.epoch.as_u64());
                    self.record_event(
                        now_ns,
                        "abort_migration",
                        format!(
                            "tablet-{tid} restored to node-{} epoch={}",
                            owner.node,
                            owner.epoch.as_u64()
                        ),
                    );
                }
            }
        }

        // Compact Raft log cleanly when past configured threshold.
        let compact_thresh = self.policy.topology.raft_compact_threshold.max(8);
        if let TopologyEngine::RaftCp(ref mut raft) = self.topology
            && raft.log_len() >= compact_thresh
            && raft.compact_log()
        {
            out.push(ControlAction::PersistRaftState {
                bytes: encode_persistent_state(&raft.persistent_state()),
            });
        }

        if topology_changed {
            self.refresh_cached_table();
            self.topology_gen = self.topology_gen.saturating_add(1);
            out.push(ControlAction::TopologyUpdated {
                generation: self.topology_gen,
                table: self.cached_table.clone(),
            });
        }
    }
}

fn table_from_engine(engine: &TopologyEngine) -> TabletTable<NodeId> {
    match engine {
        TopologyEngine::RaftCp(r) => table_u32_to_node_id(r.state_machine().topology().table()),
        TopologyEngine::GossipAp(g) => g.table().clone(),
        TopologyEngine::Static(t) => t.clone(),
    }
}

fn table_u32_to_node_id(table: &TabletTable<u32>) -> TabletTable<NodeId> {
    let owners: Vec<TabletOwner<NodeId>> = table
        .owners()
        .iter()
        .copied()
        .map(owner_to_node_id)
        .collect();
    TabletTable::new(table.topology_epoch(), owners)
}

const fn owner_to_node_id(o: TabletOwner<u32>) -> TabletOwner<NodeId> {
    TabletOwner {
        node: NodeId(o.node),
        shard: o.shard,
        epoch: o.epoch,
    }
}

const fn migration_to_node_id(m: TabletMigration<u32>) -> TabletMigration<NodeId> {
    TabletMigration {
        tablet: m.tablet,
        from_node: NodeId(m.from_node),
        from_shard: m.from_shard,
        to_node: NodeId(m.to_node),
        to_shard: m.to_shard,
        drain_epoch: m.drain_epoch,
        target_epoch: m.target_epoch,
    }
}

fn rejection_to_node_id(r: RouteRejection<u32>) -> RouteRejection<NodeId> {
    match r {
        RouteRejection::InvalidTablet {
            tablet,
            num_tablets,
        } => RouteRejection::InvalidTablet {
            tablet,
            num_tablets,
        },
        RouteRejection::NotOwner {
            current_epoch,
            owner_hint,
        } => RouteRejection::NotOwner {
            current_epoch,
            owner_hint: owner_hint.map(owner_to_node_id),
        },
    }
}

const fn cmd_to_u32(cmd: TopologyCommand<NodeId>) -> TopologyCommand<u32> {
    match cmd {
        TopologyCommand::Noop => TopologyCommand::Noop,
        TopologyCommand::RegisterNode {
            node_id,
            num_shards,
        } => TopologyCommand::RegisterNode {
            node_id: node_id.as_u32(),
            num_shards,
        },
        TopologyCommand::QuarantineNode {
            node_id,
            node_epoch,
        } => TopologyCommand::QuarantineNode {
            node_id: node_id.as_u32(),
            node_epoch,
        },
        TopologyCommand::BeginMigration {
            tablet,
            to_node,
            to_shard,
        } => TopologyCommand::BeginMigration {
            tablet,
            to_node: to_node.as_u32(),
            to_shard,
        },
        TopologyCommand::CommitMigration {
            tablet,
            drain_epoch,
        } => TopologyCommand::CommitMigration {
            tablet,
            drain_epoch,
        },
        TopologyCommand::AbortMigration {
            tablet,
            drain_epoch,
        } => TopologyCommand::AbortMigration {
            tablet,
            drain_epoch,
        },
    }
}

const fn raft_role_str(role: RaftRole) -> &'static str {
    match role {
        RaftRole::Leader => "Leader",
        RaftRole::Candidate => "Candidate",
        RaftRole::Follower => "Follower",
    }
}

const fn member_status_str(st: MemberStatus) -> &'static str {
    match st {
        MemberStatus::Alive => "Alive",
        MemberStatus::Suspect => "Suspect",
        MemberStatus::Unreachable => "Unreachable",
        MemberStatus::Quarantined => "Quarantined",
    }
}
