//! Pure `#![no_std]` per-core RSS shard state machine ([`LocalShardEngine`])
//! and read-only topology snapshot ([`ShardTopologySnapshot`]) for lock-free
//! multi-core data-plane execution on AP cores (`1..Q-1`).

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};

use tablet_topology::{NodeId, TabletId, TabletOwner, TabletTable};

use crate::partitioned::{
    app::{AppContext, AppOutcome, AppRequest, PartitionedApp},
    tablet_store::{KvPartition, PartitionState, TabletStore},
};

/// Core-0 metadata cache for a locally owned virtual tablet whose live
/// [`PartitionState`] resides on a sibling AP core (`shard_id >= 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteShardTabletMeta {
    /// Monotonic tablet mutation sequence number reported by the owning core.
    pub lsn: u64,
    /// `true` if mutated since the last successful checkpoint.
    pub dirty: bool,
    /// `true` while Core 0 is hydrating this tablet's snapshot for the shard.
    pub hydrating: bool,
    /// Latest logical item/key count reported by the owning core.
    pub item_count: u64,
    /// Monotonic uptime (ns) of the last checkpoint attempt or completion.
    pub last_checkpoint_ns: u64,
    /// Latest S3 snapshot object key written or hydrated for this tablet.
    pub last_s3_key: Option<String>,
    /// Normalized ETag of [`Self::last_s3_key`].
    pub last_s3_etag: Option<String>,
}

/// Immutable topology and routing snapshot published from Core 0's
/// [`crate::partitioned::ClusterEngine`] to sibling RSS data-plane cores (`1..Q-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardTopologySnapshot {
    /// Monotonic generation counter incremented by Core 0 on every state change.
    pub generation: u64,
    /// Logical cluster name.
    pub cluster_name: String,
    /// Local cluster node ID.
    pub node_id: u32,
    /// Local availability zone label.
    pub az: String,
    /// Local IP address bound by this node (IPv4 or IPv6).
    pub local_ip: IpAddr,
    /// Current topology role string (`"Leader"`, `"Candidate"`, `"Follower"`, `"GossipAp"`, `"Static"`).
    pub raft_role: &'static str,
    /// `true` if this node is currently the leader/owner.
    pub is_leader: bool,
    /// `true` if `RaftCp` quorum contact has expired and local writes/reads must fail closed.
    pub quorum_lost: bool,
    /// Optional local monotonic deadline (ns) after which this node's `RaftCp`
    /// quorum lease self-expires even if Core 0 is stalled/paused (`None` for
    /// single-voter `RaftCp`, `GossipAp`, and `StaticStandalone`).
    pub lease_expires_at_ns: Option<u64>,
    /// Exact committed `tablet-topology` virtual-tablet routing table.
    pub table: TabletTable<NodeId>,
    /// Virtual tablets currently in Phase 1 migration drain (writes fenced).
    pub draining_tablets: BTreeSet<u32>,
    /// Virtual tablets owned by this node that are currently hydrating.
    pub hydrating_tablets: BTreeSet<u32>,
    /// Known cluster peer private HTTP addresses (`node_id -> ip:app_port`).
    pub peer_http_addrs: BTreeMap<u32, SocketAddr>,
    /// `true` if S3 checkpointing/hydration is enabled on this node.
    pub s3_enabled: bool,
}

impl ShardTopologySnapshot {
    /// Returns `true` if quorum is lost statically OR the local monotonic
    /// quorum lease deadline published by Core 0 has elapsed at `now_ns`.
    #[inline]
    #[must_use]
    pub const fn is_quorum_lost(&self, now_ns: u64) -> bool {
        if self.quorum_lost {
            return true;
        }
        match self.lease_expires_at_ns {
            Some(exp) => now_ns > exp,
            None => false,
        }
    }

    /// Resolves `node_id`'s private HTTP `ip:app_port` socket address if known.
    #[inline]
    #[must_use]
    pub fn peer_http_addr(&self, node_id: u32) -> Option<SocketAddr> {
        self.peer_http_addrs.get(&node_id).copied()
    }

    /// Returns the committed [`TabletOwner<NodeId>`] for `tablet_id`, if in bounds.
    #[inline]
    #[must_use]
    pub fn owner(&self, tablet_id: u32) -> Option<TabletOwner<NodeId>> {
        self.table.owner(TabletId(tablet_id))
    }

    /// Returns `true` if `tablet_id` is currently in Phase 1 drain.
    #[inline]
    #[must_use]
    pub fn is_draining(&self, tablet_id: u32) -> bool {
        self.draining_tablets.contains(&tablet_id)
    }

    /// Returns `true` if `tablet_id` is currently hydrating.
    #[inline]
    #[must_use]
    pub fn is_hydrating(&self, tablet_id: u32) -> bool {
        self.hydrating_tablets.contains(&tablet_id)
    }
}

/// Side-effect emitted by [`LocalShardEngine`] on an AP core (`1..Q-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShardEffect {
    /// Durably persist a virtual-tablet mutation frame onto this core's WAL.
    PersistTabletWal {
        /// Owning virtual tablet ID.
        tablet_id: u32,
        /// Monotonic tablet mutation sequence number.
        lsn: u64,
        /// Encoded mutation payload.
        payload: Vec<u8>,
    },
    /// Report updated tablet durability/telemetry metadata to Core 0.
    ReportTabletMeta {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Current monotonic mutation sequence number.
        lsn: u64,
        /// `true` if mutated since last checkpoint.
        dirty: bool,
        /// Current logical item/key count.
        item_count: u64,
    },
    /// Notify Core 0 to trigger immediate checkpoints across all dirty tablets.
    TriggerAllCheckpoints,
}

/// Lock-free per-core virtual-tablet data-plane engine executed on AP RSS cores.
pub struct LocalShardEngine<P: PartitionState = KvPartition> {
    shard_id: usize,
    num_shards: usize,
    topology: ShardTopologySnapshot,
    store: TabletStore<P>,
}

impl<P: PartitionState> core::fmt::Debug for LocalShardEngine<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalShardEngine")
            .field("shard_id", &self.shard_id)
            .field("num_shards", &self.num_shards)
            .field("node_id", &self.topology.node_id)
            .field("topo_gen", &self.topology.generation)
            .finish_non_exhaustive()
    }
}

impl<P: PartitionState> LocalShardEngine<P> {
    /// Creates a new per-core data-plane shard engine.
    #[must_use]
    pub fn new(shard_id: usize, num_shards: usize, topology: ShardTopologySnapshot) -> Self {
        let total = num_shards.max(1);
        Self {
            shard_id: shard_id.min(total - 1),
            num_shards: total,
            topology,
            store: TabletStore::new(),
        }
    }

    /// 0-based local core / shard index owned by this engine.
    #[inline]
    #[must_use]
    pub const fn shard_id(&self) -> usize {
        self.shard_id
    }

    /// Total number of local RSS shards on this node.
    #[inline]
    #[must_use]
    pub const fn num_shards(&self) -> usize {
        self.num_shards
    }

    /// Computes which local core index (`0..num_shards`) owns `tablet_id`.
    #[inline]
    #[must_use]
    pub const fn core_for_tablet(&self, tablet_id: u32) -> usize {
        (tablet_id as usize) % self.num_shards
    }

    /// Returns `true` if `tablet_id` hashes to this core's local shard slot.
    #[inline]
    #[must_use]
    pub const fn owns_tablet_slot(&self, tablet_id: u32) -> bool {
        self.core_for_tablet(tablet_id) == self.shard_id
    }

    /// Borrows the current [`ShardTopologySnapshot`].
    #[inline]
    #[must_use]
    pub const fn topology(&self) -> &ShardTopologySnapshot {
        &self.topology
    }

    /// Installs a newer [`ShardTopologySnapshot`] broadcast from Core 0.
    pub fn update_topology(&mut self, topology: ShardTopologySnapshot) {
        if topology.generation >= self.topology.generation {
            self.topology = topology;
        }
    }

    /// Marks `tablet_id` as draining immediately prior to encoding a Phase 1 snapshot.
    pub fn mark_tablet_draining(&mut self, tablet_id: u32) {
        self.topology.draining_tablets.insert(tablet_id);
    }

    /// Borrows this core's local [`TabletStore`].
    #[inline]
    #[must_use]
    pub const fn store(&self) -> &TabletStore<P> {
        &self.store
    }

    /// Mutable access to this core's local [`TabletStore`].
    #[inline]
    pub(crate) fn store_mut(&mut self) -> &mut TabletStore<P> {
        &mut self.store
    }

    /// Dispatches an incoming application-plane HTTP request through `app`.
    pub fn dispatch_http<A: PartitionedApp<Partition = P>>(
        &mut self,
        app: &mut A,
        req: &AppRequest<'_>,
        now_ns: u64,
    ) -> (AppOutcome, Vec<ShardEffect>) {
        let mut ctx = AppContext::new_shard(self, now_ns);
        let outcome = app.handle_http(req, &mut ctx);
        (outcome, ctx.into_shard_effects())
    }

    /// Runs `app`'s periodic timer hook over tablets owned by this core.
    pub fn dispatch_app_tick<A: PartitionedApp<Partition = P>>(
        &mut self,
        app: &mut A,
        now_ms: u64,
        now_ns: u64,
    ) -> Vec<ShardEffect> {
        let mut ctx = AppContext::new_shard(self, now_ns);
        app.on_tick(now_ms, &mut ctx);
        ctx.into_shard_effects()
    }

    /// Encodes `tablet_id` into a CRC32C-authenticated `journal-core` snapshot blob.
    #[must_use]
    pub fn encode_tablet_snapshot(&self, tablet_id: u32) -> (u64, Vec<u8>) {
        self.store.encode_tablet_snapshot(tablet_id)
    }

    /// Installs a hydrated snapshot (or clears hydration when `raw_snapshot` is `None`).
    ///
    /// Fails closed: `hydrating_tablets` is ONLY cleared after CRC32C verification
    /// and partition decode succeed.
    pub fn install_tablet_snapshot(
        &mut self,
        tablet_id: u32,
        raw_snapshot: Option<&[u8]>,
        s3_key: Option<String>,
        s3_etag: Option<String>,
        now_ns: u64,
    ) -> Result<(u64, u64), &'static str> {
        match raw_snapshot {
            Some(raw) => {
                let lsn = self
                    .store
                    .install_tablet_snapshot(tablet_id, raw, s3_key, s3_etag, now_ns)?;
                self.topology.hydrating_tablets.remove(&tablet_id);
                let items = self
                    .store
                    .get_tablet(tablet_id)
                    .map_or(0, |t| t.state.item_count());
                Ok((lsn, items))
            }
            None => {
                self.topology.hydrating_tablets.remove(&tablet_id);
                let t = self.store.tablet_mut(tablet_id);
                t.hydrating = false;
                t.last_checkpoint_ns = now_ns;
                Ok((t.lsn, t.state.item_count()))
            }
        }
    }

    /// Marks `tablet_id` as checkpointed through `uploaded_lsn`.
    pub fn mark_checkpointed(
        &mut self,
        tablet_id: u32,
        uploaded_lsn: u64,
        s3_key: Option<String>,
        s3_etag: Option<String>,
        now_ns: u64,
    ) {
        let t = self.store.tablet_mut(tablet_id);
        if t.lsn <= uploaded_lsn {
            t.dirty = false;
        }
        t.last_checkpoint_ns = now_ns;
        if s3_key.is_some() {
            t.last_s3_key = s3_key;
        }
        if s3_etag.is_some() {
            t.last_s3_etag = s3_etag;
        }
    }

    /// Drops local state for a tablet that finished migrating to another node.
    pub fn drop_tablet(&mut self, tablet_id: u32) {
        self.topology.draining_tablets.remove(&tablet_id);
        self.topology.hydrating_tablets.remove(&tablet_id);
        self.store.drop_tablet(tablet_id);
    }
}
