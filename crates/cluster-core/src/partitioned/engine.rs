//! Thin partitioned-application cluster engine ([`ClusterEngine<P>`]) built
//! directly over the unified transport-agnostic [`ClusterControlPlane`],
//! [`TabletStore<P>`], multi-core [`crate::partitioned::LocalShardEngine`], and selectable
//! handoff strategies (`S3Checkpoint`, `DirectPeerStream`, `StatelessFence`, `Hybrid`).

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec::Vec,
};
use core::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use glommio_cluster_inspect::{
    AdminRoute, ClusterInspectSnapshot, S3ActivityInspect, TabletInspect,
    format_prometheus_metrics,
};
use tablet_topology::{NodeEpoch, NodeId, RouteEpoch};

use crate::{
    control::{ClusterControlPlane, ControlAction, NodeRuntimeInfo},
    discovery::ClusterBootConfig,
    handoff::{HandoffArtifact, HandoffSource, TabletLifecycleAction},
    partitioned::{
        app::{AppContext, AppOutcome, AppRequest, KvApp, PartitionedApp},
        shard::{RemoteShardTabletMeta, ShardTopologySnapshot},
        tablet_store::{
            KvPartition, PartitionState, TabletStore, TabletWalRecord, parse_snapshot_key_epoch,
            tablet_snapshot_key, tablet_snapshot_prefix,
        },
    },
    peer::{EndpointRole, PeerCapabilities},
    policy::{ClusterPolicy, HandoffStrategy, SharedPolicyHook},
    transport::{ControlChannel, ControlEnvelope},
};

const MAX_RECENT_S3_OPS: usize = 64;
const S3_HYDRATE_RETRY_DELAY_NS: u64 = 250_000_000;

/// Payload carried by [`ClusterAction::CompleteDurableS3Write`] (boxed so
/// hot-path [`ClusterAction`] variants stay compact on the stack).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableS3Completion {
    /// Local owning core index (`0` for Core 0, `>= 1` for AP RSS shard).
    pub target_core: usize,
    /// Correlation ID returned by [`AppOutcome::DeferDurableS3`].
    pub durable_write_id: u64,
    /// Virtual tablet ID.
    pub tablet_id: u32,
    /// Ownership epoch at which the write was staged.
    pub epoch: u64,
    /// Candidate tablet LSN.
    pub lsn: u64,
    /// S3 snapshot object key.
    pub key: String,
    /// Normalized S3 ETag when `ok == true`.
    pub etag: Option<String>,
    /// Encoded tablet WAL payload to persist locally before committing.
    pub wal_payload: Vec<u8>,
    /// `true` iff S3 PUT succeeded AND quorum/ownership at `epoch` remain valid.
    pub ok: bool,
    /// Optional failure reason when `!ok`.
    pub error: Option<String>,
}

/// Side-effect emitted by [`ClusterEngine`] for the transport, WAL, S3, and
/// sibling RSS shard drivers to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterAction {
    /// Transmit an encoded SWIM control envelope to `to`.
    SendSwimUdp {
        /// Destination peer SWIM/control address.
        to: SocketAddr,
        /// Encoded SWIM payload bytes.
        payload: Vec<u8>,
    },
    /// Transmit an encoded Raft / migration control envelope to `to`.
    SendRaftUdp {
        /// Destination peer Raft/control address.
        to: SocketAddr,
        /// Encoded Raft payload bytes.
        payload: Vec<u8>,
    },
    /// Transmit a direct peer-to-peer chunked tablet handoff envelope to `to`.
    SendHandoff {
        /// Destination peer handoff/mux address.
        to: SocketAddr,
        /// Encoded [`crate::wire::HandoffWireMsg`] payload bytes.
        payload: Vec<u8>,
    },
    /// Durably persist the serialized Raft `PersistentState` BEFORE sending Raft RPCs.
    PersistRaftState {
        /// Encoded CRC32C `PersistentState` bytes.
        bytes: Vec<u8>,
    },
    /// Durably persist a virtual-tablet mutation frame onto local WAL.
    PersistTabletWal {
        /// Owning virtual tablet ID.
        tablet_id: u32,
        /// Committed ownership epoch at which this mutation was accepted.
        epoch: u64,
        /// Monotonic tablet mutation sequence number.
        lsn: u64,
        /// Encoded mutation payload.
        payload: Vec<u8>,
    },
    /// Notifies the local WAL store that `tablet_id` is durably persisted in S3
    /// (or dropped when `epoch == u64::MAX`) through `(epoch, checkpointed_lsn)`,
    /// enabling bounded crash-atomic WAL compaction.
    CompactTabletWal {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Ownership epoch covered by the durable S3 snapshot (or `u64::MAX` on drop).
        epoch: u64,
        /// Highest LSN durably persisted in S3 for `epoch`.
        checkpointed_lsn: u64,
    },
    /// Upload a CRC32C `journal-core` tablet snapshot to S3.
    S3PutTabletSnapshot {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Ownership or drain fencing epoch.
        epoch: u64,
        /// Tablet LSN covered by this snapshot.
        lsn: u64,
        /// Target S3 object key.
        key: String,
        /// Complete CRC32C-framed snapshot bytes.
        bytes: Vec<u8>,
        /// If `Some(drain_epoch)`, completing this PUT unblocks Phase 1 drain.
        for_drain_epoch: Option<u64>,
    },
    /// Signals the host that a synchronous `?durable=s3` write-through snapshot
    /// PUT finished (or was cancelled by tablet drop). When `ok` is `true`, the
    /// host must persist the local WAL record and call
    /// [`ClusterEngine::commit_staged_durable_s3`] (or the owning AP shard's
    /// commit method) before replying `200 OK` to the deferred HTTP client.
    CompleteDurableS3Write(Box<DurableS3Completion>),
    /// Best-effort garbage collection of obsolete S3 tablet snapshots strictly
    /// older than `confirmed_key`, retaining at least `retain_count` newest snapshots.
    S3GcTabletSnapshots {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Tablet S3 key prefix (`clusters/<cluster>/tablets/tablet-<id>/`).
        prefix: String,
        /// Durably confirmed latest S3 snapshot key (never deleted, nor any key `>` it).
        confirmed_key: String,
        /// Minimum newest snapshots retained per tablet (`>= 1`).
        retain_count: usize,
    },
    /// Hydrate a newly assigned tablet from the latest S3 snapshot under `prefix`.
    S3HydrateTablet {
        /// Virtual tablet ID to hydrate.
        tablet_id: u32,
        /// Newly committed ownership epoch.
        epoch: u64,
        /// S3 key prefix.
        prefix: String,
    },
    /// Request a CRC32C tablet snapshot from sibling RSS core `target_core` (`>= 1`).
    RequestShardSnapshot {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Ownership or drain fencing epoch.
        epoch: u64,
        /// If `Some(drain_epoch)`, completing this snapshot unblocks Phase 1 drain.
        for_drain_epoch: Option<u64>,
    },
    /// Install a hydrated snapshot (or empty completion) onto sibling RSS core `target_core`.
    InstallShardSnapshot {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Raw CRC32C-framed `journal-core` snapshot bytes.
        raw_snapshot: Option<Vec<u8>>,
        /// Source S3 snapshot key, if any.
        s3_key: Option<String>,
        /// Normalized ETag of `s3_key`, if any.
        s3_etag: Option<String>,
    },
    /// Notify sibling RSS core `target_core` that `tablet_id` was checkpointed through `lsn`.
    MarkShardCheckpointed {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Tablet LSN covered by the completed checkpoint.
        lsn: u64,
        /// Uploaded S3 object key.
        s3_key: Option<String>,
        /// Normalized ETag returned by S3.
        s3_etag: Option<String>,
    },
    /// Drop local state for `tablet_id` on sibling RSS core `target_core`.
    DropShardTablet {
        /// Previous local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID to drop.
        tablet_id: u32,
    },
}

impl ClusterAction {
    /// Converts any outbound network control action (`SendSwimUdp`, `SendRaftUdp`,
    /// `SendHandoff`) into a transport-agnostic [`ControlEnvelope`] so 1-port
    /// multiplexed transports (`TCP Mux`, `mTLS Mux`, `QUIC`) can send all of
    /// them uniformly.
    pub fn into_control_envelope(self) -> Result<ControlEnvelope, Self> {
        match self {
            Self::SendSwimUdp { to, payload } => Ok(ControlEnvelope {
                to_node: None,
                to_addr: to,
                channel: ControlChannel::Swim,
                payload,
            }),
            Self::SendRaftUdp { to, payload } => Ok(ControlEnvelope {
                to_node: None,
                to_addr: to,
                channel: ControlChannel::Raft,
                payload,
            }),
            Self::SendHandoff { to, payload } => Ok(ControlEnvelope {
                to_node: None,
                to_addr: to,
                channel: ControlChannel::Handoff,
                payload,
            }),
            other => Err(other),
        }
    }
}

/// Outcome of handling an application data-plane HTTP request (`GET/PUT /kv/<key>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppHttpResponse {
    /// HTTP status line token.
    pub status: &'static str,
    /// HTTP `Content-Type` header value.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Actions emitted as a side effect.
    pub actions: Vec<ClusterAction>,
}

#[derive(Clone, Debug)]
struct PendingEpochFence {
    epoch: u64,
    key: String,
    lsn: u64,
    bytes: Vec<u8>,
    /// Deferred payload to forward via `InstallShardSnapshot` on AP cores (`core != 0`).
    raw_for_shard: Option<Vec<u8>>,
    /// Monotonic retry timestamp (`0` while PUT is currently in flight).
    retry_at_ns: u64,
}

#[derive(Clone, Debug)]
struct StagedCore0Write {
    epoch: u64,
    lsn: u64,
    payload: Vec<u8>,
    durable_write_id: Option<u64>,
    s3_key: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingShardDurableS3 {
    target_core: usize,
    durable_write_id: u64,
    epoch: u64,
    lsn: u64,
    key: String,
    wal_payload: Vec<u8>,
}

/// Partitioned-app cluster engine composing [`ClusterControlPlane`] +
/// [`TabletStore<P>`] + selectable S3 / P2P / Stateless handoff.
pub struct ClusterEngine<P: PartitionState = KvPartition> {
    control: ClusterControlPlane,
    store: TabletStore<P>,
    local_shards: usize,
    remote_shard_meta: BTreeMap<u32, RemoteShardTabletMeta>,
    staged_writes: BTreeMap<u32, StagedCore0Write>,
    pending_shard_durable_s3: BTreeMap<u32, PendingShardDurableS3>,
    recovered_wal: BTreeMap<u32, Vec<TabletWalRecord>>,
    next_durable_write_id: u64,
    s3_put_meta: BTreeMap<u32, (u64, u64)>,
    s3_puts_in_flight: BTreeSet<u32>,
    s3_hydrates_in_flight: BTreeMap<u32, (u64, String)>,
    pending_s3_hydrate_retries: BTreeMap<u32, (u64, String, u64)>,
    pending_epoch_fences: BTreeMap<u32, PendingEpochFence>,
    pending_p2p_drains: BTreeMap<u32, (RouteEpoch, NodeId)>,
    s3_ops: VecDeque<S3ActivityInspect>,
    next_s3_seq: u64,
}

impl<P: PartitionState> fmt::Debug for ClusterEngine<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterEngine")
            .field("control", &self.control)
            .field("local_shards", &self.local_shards)
            .finish_non_exhaustive()
    }
}

impl<P: PartitionState> ClusterEngine<P> {
    /// Initializes a [`ClusterEngine`] over a fresh [`ClusterControlPlane`].
    #[must_use]
    pub fn new(
        config: ClusterBootConfig,
        local_ip: IpAddr,
        node_epoch: u64,
        persisted_raft_bytes: Option<&[u8]>,
        now_ns: u64,
    ) -> Self {
        let control = ClusterControlPlane::new(
            config,
            local_ip,
            NodeEpoch(node_epoch.max(1)),
            persisted_raft_bytes,
            now_ns,
        );
        Self::from_control(control)
    }

    /// Initializes a [`ClusterEngine`] with explicit [`PeerCapabilities`] and
    /// optional custom Ops [`SharedPolicyHook`].
    #[must_use]
    pub fn with_capabilities_and_hook(
        config: ClusterBootConfig,
        local_ip: IpAddr,
        node_epoch: u64,
        caps: PeerCapabilities,
        policy_hook: Option<SharedPolicyHook>,
        persisted_raft_bytes: Option<&[u8]>,
        now_ns: u64,
    ) -> Self {
        let control = ClusterControlPlane::with_capabilities_and_hook(
            config,
            local_ip,
            NodeEpoch(node_epoch.max(1)),
            caps,
            policy_hook,
            persisted_raft_bytes,
            now_ns,
        );
        Self::from_control(control)
    }

    /// Wraps an already-initialized [`ClusterControlPlane`].
    ///
    /// When S3 checkpointing/hydration is enabled, every locally owned tablet
    /// starts in the `hydrating` state and schedules an immediate S3 hydration
    /// on the first [`Self::tick`]. This prevents fast rolling restarts or
    /// simultaneous `kill-all` cold reboots from serving empty `404` state
    /// before recovering checkpointed snapshots from S3.
    #[must_use]
    pub fn from_control(control: ClusterControlPlane) -> Self {
        let mut engine = Self {
            control,
            store: TabletStore::new(),
            local_shards: 1,
            remote_shard_meta: BTreeMap::new(),
            staged_writes: BTreeMap::new(),
            pending_shard_durable_s3: BTreeMap::new(),
            recovered_wal: BTreeMap::new(),
            next_durable_write_id: 1,
            s3_put_meta: BTreeMap::new(),
            s3_puts_in_flight: BTreeSet::new(),
            s3_hydrates_in_flight: BTreeMap::new(),
            pending_s3_hydrate_retries: BTreeMap::new(),
            pending_epoch_fences: BTreeMap::new(),
            pending_p2p_drains: BTreeMap::new(),
            s3_ops: VecDeque::new(),
            next_s3_seq: 1,
        };
        engine.schedule_boot_s3_hydrations();
        engine
    }

    /// Loads recovered CRC32C [`TabletWalRecord`]s from local disk / NVMe WAL.
    ///
    /// - Records for Core-0 tablets that are currently owned and **not** hydrating
    ///   are replayed immediately (matching `record.epoch == owner.epoch`).
    /// - Records for hydrating or not-yet-activated tablets are retained and
    ///   replayed atomically right after S3 hydration or Raft log activation.
    ///
    /// Returns the number of WAL records immediately replayed onto Core 0.
    pub fn load_recovered_tablet_wal(&mut self, records: Vec<TabletWalRecord>) -> usize {
        for rec in records {
            if self.core_for_tablet(rec.tablet_id) == 0 {
                self.recovered_wal
                    .entry(rec.tablet_id)
                    .or_default()
                    .push(rec);
            }
        }
        let local_node = NodeId(self.node_id());
        let tids: Vec<u32> = self.recovered_wal.keys().copied().collect();
        let mut replayed_total = 0usize;
        for tid in tids {
            let Some(owner) = self.control.tablet_owner(tid) else {
                continue;
            };
            if owner.node != local_node
                || self.is_tablet_hydrating(tid)
                || self.control.is_draining(tid)
            {
                continue;
            }
            let owner_epoch = owner.epoch.as_u64();
            let min_lsn = self.store.get_tablet(tid).map_or(0, |t| t.lsn);
            if let Some(recs) = self.recovered_wal.get(&tid).cloned()
                && let Ok(n) = self.store.replay_wal_records(tid, &recs, owner_epoch, min_lsn)
            {
                replayed_total = replayed_total.saturating_add(n);
            }
            if let Some(recs) = self.recovered_wal.get_mut(&tid) {
                recs.retain(|r| r.epoch > owner_epoch);
                if recs.is_empty() {
                    self.recovered_wal.remove(&tid);
                }
            }
        }
        replayed_total
    }

    /// Returns `true` if `tablet_id` currently has an uncommitted staged write
    /// in flight on Core 0.
    #[inline]
    #[must_use]
    pub fn has_staged_write(&self, tablet_id: u32) -> bool {
        self.staged_writes.contains_key(&tablet_id)
            || self.pending_shard_durable_s3.contains_key(&tablet_id)
    }

    pub(crate) fn stage_wal_write(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        payload: Vec<u8>,
    ) -> Result<u64, &'static str> {
        if self.staged_writes.contains_key(&tablet_id) {
            return Err("tablet_busy");
        }
        let lsn = self.store.next_lsn(tablet_id);
        self.staged_writes.insert(
            tablet_id,
            StagedCore0Write {
                epoch,
                lsn,
                payload,
                durable_write_id: None,
                s3_key: None,
            },
        );
        Ok(lsn)
    }

    pub(crate) fn stage_durable_s3_write(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        payload: Vec<u8>,
    ) -> Result<(u64, u64, String, Vec<u8>), &'static str> {
        if !self.config().s3_enabled() {
            return Err("s3_not_enabled");
        }
        if self.staged_writes.contains_key(&tablet_id) || self.s3_puts_in_flight.contains(&tablet_id)
        {
            return Err("tablet_busy");
        }
        let lsn = self.store.next_lsn(tablet_id);
        let bytes = self
            .store
            .encode_candidate_snapshot(tablet_id, lsn, &payload)?;
        let key = tablet_snapshot_key(&self.config().cluster_name, tablet_id, epoch, lsn);
        let id = self.next_durable_write_id;
        self.next_durable_write_id = id.saturating_add(1);
        self.staged_writes.insert(
            tablet_id,
            StagedCore0Write {
                epoch,
                lsn,
                payload,
                durable_write_id: Some(id),
                s3_key: Some(key.clone()),
            },
        );
        self.s3_puts_in_flight.insert(tablet_id);
        self.s3_put_meta.insert(tablet_id, (epoch, lsn));
        Ok((id, lsn, key, bytes))
    }

    /// Registers and dispatches an AP RSS shard's synchronous `?durable=s3` PUT
    /// through Core 0's S3 worker.
    #[allow(clippy::too_many_arguments)]
    pub fn on_shard_durable_s3_put(
        &mut self,
        target_core: usize,
        durable_write_id: u64,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        key: String,
        bytes: Vec<u8>,
        wal_payload: Vec<u8>,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        if !self.config().s3_enabled()
            || self.s3_puts_in_flight.contains(&tablet_id)
            || self.pending_shard_durable_s3.contains_key(&tablet_id)
        {
            out.push(ClusterAction::CompleteDurableS3Write(Box::new(
                DurableS3Completion {
                    target_core,
                    durable_write_id,
                    tablet_id,
                    epoch,
                    lsn,
                    key,
                    etag: None,
                    wal_payload,
                    ok: false,
                    error: Some(String::from("tablet_busy_or_s3_disabled")),
                },
            )));
            return out;
        }
        self.pending_shard_durable_s3.insert(
            tablet_id,
            PendingShardDurableS3 {
                target_core,
                durable_write_id,
                epoch,
                lsn,
                key: key.clone(),
                wal_payload,
            },
        );
        self.s3_puts_in_flight.insert(tablet_id);
        self.s3_put_meta.insert(tablet_id, (epoch, lsn));
        out.push(ClusterAction::S3PutTabletSnapshot {
            tablet_id,
            epoch,
            lsn,
            key,
            bytes,
            for_drain_epoch: None,
        });
        out
    }

    /// Returns `true` if staged write `(tablet_id, epoch, lsn)` on Core 0 is
    /// still authorized to commit (valid quorum lease, ownership, epoch, not draining).
    #[must_use]
    pub fn can_commit_staged_write(
        &self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        now_ns: u64,
    ) -> bool {
        if !self.control.has_quorum_lease(now_ns)
            || self.control.is_self_quarantined()
            || self.control.is_draining(tablet_id)
            || self.is_tablet_hydrating(tablet_id)
        {
            return false;
        }
        let local_node = NodeId(self.node_id());
        let owned = self
            .control
            .tablet_owner(tablet_id)
            .is_some_and(|o| o.node == local_node && o.epoch.as_u64() == epoch);
        owned
            && self
                .staged_writes
                .get(&tablet_id)
                .is_some_and(|w| w.epoch == epoch && w.lsn == lsn)
    }

    /// Commits a previously staged local WAL write into Core 0's [`TabletStore`]
    /// AFTER durable WAL persistence succeeds.
    pub fn commit_staged_write(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        now_ns: u64,
    ) -> Result<u64, &'static str> {
        if !self.can_commit_staged_write(tablet_id, epoch, lsn, now_ns) {
            self.abort_staged_write(tablet_id, lsn, true);
            return Err("quorum_or_ownership_lost");
        }
        let Some(staged) = self.staged_writes.remove(&tablet_id) else {
            return Err("missing_staged_write");
        };
        let items = self
            .store
            .apply_committed_wal(tablet_id, lsn, &staged.payload)?;
        self.recovered_wal.remove(&tablet_id);
        Ok(items)
    }

    /// Commits a previously staged `?durable=s3` write into Core 0's
    /// [`TabletStore`] AFTER both S3 PUT and local WAL persistence succeed.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_staged_durable_s3(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        s3_key: String,
        s3_etag: Option<String>,
        now_ns: u64,
    ) -> Result<u64, &'static str> {
        if !self.can_commit_staged_write(tablet_id, epoch, lsn, now_ns) {
            self.abort_staged_write(tablet_id, lsn, true);
            return Err("quorum_or_ownership_lost");
        }
        let Some(staged) = self.staged_writes.remove(&tablet_id) else {
            return Err("missing_staged_write");
        };
        let items = self
            .store
            .apply_committed_wal(tablet_id, lsn, &staged.payload)?;
        let tm = self.store.tablet_mut(tablet_id);
        if tm.lsn <= lsn {
            tm.dirty = false;
        }
        tm.last_checkpoint_ns = now_ns;
        tm.last_s3_key = Some(s3_key);
        tm.last_s3_etag = s3_etag;
        self.recovered_wal.remove(&tablet_id);
        Ok(items)
    }

    /// Aborts a staged write on Core 0 without mutating [`TabletStore`].
    ///
    /// Pass `wal_hit_disk = true` if the WAL record was already written to disk
    /// (preventing LSN reuse on later writes).
    pub fn abort_staged_write(&mut self, tablet_id: u32, lsn: u64, wal_hit_disk: bool) {
        if self
            .staged_writes
            .get(&tablet_id)
            .is_some_and(|w| w.lsn == lsn)
        {
            self.staged_writes.remove(&tablet_id);
            if wal_hit_disk {
                self.store.bump_lsn_floor(tablet_id, lsn);
            }
        }
    }

    /// Configures multi-core local RSS sharding across `local_shards` CPU cores.
    #[must_use]
    pub fn with_local_shards(mut self, local_shards: usize) -> Self {
        self.local_shards = local_shards.max(1);
        self.reconcile_boot_hydration_shards();
        self
    }

    fn schedule_boot_s3_hydrations(&mut self) {
        if !self.config().s3_enabled()
            || !matches!(
                self.policy().handoff.strategy,
                HandoffStrategy::S3Checkpoint { .. } | HandoffStrategy::Hybrid { .. }
            )
        {
            return;
        }
        let local_node = NodeId(self.node_id());
        let cluster_name = self.config().cluster_name.clone();
        let owners: Vec<(u32, u64)> = self
            .control
            .tablet_table()
            .owners()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.node == local_node)
            .map(|(idx, o)| (idx as u32, o.epoch.as_u64()))
            .collect();
        for (tid, epoch) in owners {
            let core_idx = self.core_for_tablet(tid);
            if core_idx == 0 {
                self.store.mark_hydrating(tid);
            } else {
                self.remote_shard_meta.entry(tid).or_default().hydrating = true;
            }
            let prefix = tablet_snapshot_prefix(&cluster_name, tid);
            self.pending_s3_hydrate_retries.insert(tid, (epoch, prefix, 0));
        }
    }

    fn reconcile_boot_hydration_shards(&mut self) {
        let pending_ids: Vec<u32> = self.pending_s3_hydrate_retries.keys().copied().collect();
        for tid in pending_ids {
            if self.core_for_tablet(tid) != 0 {
                self.store.drop_tablet(tid);
                self.remote_shard_meta.entry(tid).or_default().hydrating = true;
            } else {
                self.remote_shard_meta.remove(&tid);
                self.store.mark_hydrating(tid);
            }
        }
    }

    /// Borrows the underlying transport-agnostic [`ClusterControlPlane`].
    #[inline]
    #[must_use]
    pub const fn control(&self) -> &ClusterControlPlane {
        &self.control
    }

    /// Mutably borrows the underlying [`ClusterControlPlane`].
    #[inline]
    pub fn control_mut(&mut self) -> &mut ClusterControlPlane {
        &mut self.control
    }

    /// Borrows this node's active [`ClusterPolicy`].
    #[inline]
    #[must_use]
    pub const fn policy(&self) -> &ClusterPolicy {
        self.control.policy()
    }

    /// Borrows this node's [`ClusterBootConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &ClusterBootConfig {
        self.control.config()
    }

    /// Local node ID (`u32`).
    #[inline]
    #[must_use]
    pub const fn node_id(&self) -> u32 {
        self.control.node_id().as_u32()
    }

    /// Local bound IP address.
    #[inline]
    #[must_use]
    pub const fn local_ip(&self) -> IpAddr {
        self.control.local_ip()
    }

    /// Total local RSS shards (`>= 1`).
    #[inline]
    #[must_use]
    pub const fn local_shards(&self) -> usize {
        self.local_shards
    }

    /// Local core index (`0..local_shards`) hosting `tablet_id`.
    #[inline]
    #[must_use]
    pub const fn core_for_tablet(&self, tablet_id: u32) -> usize {
        (tablet_id as usize) % self.local_shards
    }

    /// Returns `true` if `tablet_id` is currently hydrating.
    #[must_use]
    pub fn is_tablet_hydrating(&self, tablet_id: u32) -> bool {
        if self.core_for_tablet(tablet_id) != 0 {
            self.remote_shard_meta
                .get(&tablet_id)
                .is_some_and(|m| m.hydrating)
        } else {
            self.store
                .get_tablet(tablet_id)
                .is_some_and(|t| t.hydrating)
        }
    }

    /// Borrows Core 0's local [`TabletStore`].
    #[inline]
    #[must_use]
    pub const fn store(&self) -> &TabletStore<P> {
        &self.store
    }

    /// Mutably borrows Core 0's local [`TabletStore`].
    #[inline]
    pub(crate) fn store_mut(&mut self) -> &mut TabletStore<P> {
        &mut self.store
    }

    /// Current topology role label (`"Leader"`, `"Candidate"`, `"Follower"`, `"GossipAp"`, `"Static"`).
    #[inline]
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        self.control.raft_role_str()
    }

    /// Returns `true` if this node is the current leader/owner.
    #[inline]
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.control.is_leader()
    }

    /// Known Raft leader node ID, if any.
    #[inline]
    #[must_use]
    pub fn leader_id(&self) -> Option<u32> {
        self.control.leader_id().map(NodeId::as_u32)
    }

    /// Resolves `node_id`'s private HTTP address (`ip:app_port`), if known.
    #[must_use]
    pub fn peer_http_addr(&self, node_id: u32) -> Option<SocketAddr> {
        self.control.peer_addr_for(NodeId(node_id), EndpointRole::AppHttp)
    }

    /// Exports an immutable [`ShardTopologySnapshot`] for sibling RSS cores (`1..Q-1`).
    #[must_use]
    pub fn export_shard_topology(&self) -> ShardTopologySnapshot {
        let mut hydrating = BTreeSet::new();
        for (tid, d) in self.store.iter() {
            if d.hydrating {
                hydrating.insert(tid);
            }
        }
        for (&tid, m) in &self.remote_shard_meta {
            if m.hydrating {
                hydrating.insert(tid);
            }
        }
        let peer_http_addrs: BTreeMap<u32, SocketAddr> = self
            .control
            .all_peer_addrs_for(EndpointRole::AppHttp)
            .into_iter()
            .map(|(n, a)| (n.as_u32(), a))
            .collect();

        ShardTopologySnapshot {
            generation: self.control.topology_gen(),
            cluster_name: self.config().cluster_name.clone(),
            node_id: self.node_id(),
            az: self.config().az.clone(),
            local_ip: self.local_ip(),
            raft_role: self.raft_role_str(),
            is_leader: self.is_leader(),
            quorum_lost: !self.control.last_quorum_lease_valid()
                || self.control.is_self_quarantined(),
            lease_expires_at_ns: self.control.quorum_lease_expires_at_ns(),
            table: self.control.tablet_table().clone(),
            draining_tablets: self.control.draining_tablet_ids(),
            hydrating_tablets: hydrating,
            peer_http_addrs,
            s3_enabled: self.config().s3_enabled(),
        }
    }

    /// Records updated tablet durability/telemetry metadata reported by an AP RSS core.
    pub fn on_shard_tablet_meta(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        dirty: bool,
        item_count: u64,
    ) {
        let m = self.remote_shard_meta.entry(tablet_id).or_default();
        m.lsn = m.lsn.max(lsn);
        if dirty {
            m.dirty = true;
        }
        m.item_count = item_count;
    }

    /// Handles a CRC32C tablet snapshot encoded by an AP RSS core, dispatching it
    /// to either S3 or direct P2P streaming according to [`crate::policy::HandoffPolicy`].
    pub fn on_shard_snapshot_ready(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        bytes: Vec<u8>,
        for_drain_epoch: Option<u64>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        if let Some(dep) = for_drain_epoch
            && let Some((expected_dep, to_node)) = self.pending_p2p_drains.remove(&tablet_id)
            && expected_dep.as_u64() == dep
        {
            for env in self
                .control
                .build_direct_handoff_envelopes(tablet_id, expected_dep, to_node, &bytes)
            {
                out.push(ClusterAction::SendHandoff {
                    to: env.to_addr,
                    payload: env.payload,
                });
            }
            return out;
        }
        if !self.config().s3_enabled() {
            if let Some(dep) = for_drain_epoch {
                let acts = self.control.on_handoff_complete(
                    tablet_id,
                    RouteEpoch(dep),
                    HandoffArtifact::Stateless,
                    now_ns,
                );
                self.translate_control_actions(acts, now_ns, &mut out);
            }
            return out;
        }
        let key = tablet_snapshot_key(&self.config().cluster_name, tablet_id, epoch, lsn);
        self.s3_puts_in_flight.insert(tablet_id);
        self.s3_put_meta.insert(tablet_id, (epoch, lsn));
        if let Some(m) = self.remote_shard_meta.get_mut(&tablet_id) {
            m.last_checkpoint_ns = now_ns;
        }
        out.push(ClusterAction::S3PutTabletSnapshot {
            tablet_id,
            epoch,
            lsn,
            key,
            bytes,
            for_drain_epoch,
        });
        out
    }

    /// Triggers immediate S3 checkpoints for all dirty local tablets across all cores.
    pub fn trigger_all_checkpoints(&mut self, now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        if self.config().s3_enabled() {
            self.force_s3_checkpoints(now_ns, &mut out);
        }
        out
    }

    /// Dispatches an application-plane HTTP request through `app` on Core 0.
    pub fn dispatch_http<A: PartitionedApp<Partition = P>>(
        &mut self,
        app: &mut A,
        req: &AppRequest<'_>,
        now_ns: u64,
    ) -> (AppOutcome, Vec<ClusterAction>) {
        let mut ctx = AppContext::new(self, now_ns);
        let outcome = app.handle_http(req, &mut ctx);
        (outcome, ctx.into_actions())
    }

    /// Runs `app`'s periodic timer hook (~50 Hz) on Core 0.
    /// Dispatches an async I/O completion from [`AppOutcome::DeferAsync`] back
    /// into [`PartitionedApp::on_async_complete`] on Core 0.
    pub fn dispatch_async_complete<A: PartitionedApp<Partition = P>>(
        &mut self,
        app: &mut A,
        task: &crate::partitioned::app::DeferredAppTask,
        async_result: Result<Vec<u8>, String>,
        now_ns: u64,
    ) -> (AppOutcome, Vec<ClusterAction>) {
        let mut ctx = AppContext::new(self, now_ns);
        let outcome = app.on_async_complete(task, async_result, &mut ctx);
        (outcome, ctx.into_actions())
    }

    /// Invokes [`PartitionedApp::on_tick`] on Core 0 and returns any emitted actions.
    pub fn dispatch_app_tick<A: PartitionedApp<Partition = P>>(
        &mut self,
        app: &mut A,
        now_ms: u64,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut ctx = AppContext::new(self, now_ns);
        app.on_tick(now_ms, &mut ctx);
        ctx.into_actions()
    }

    /// Advances SWIM, Raft/Gossip, SBR, migrations, failed S3 hydrate retries,
    /// and periodic S3 checkpoints.
    pub fn tick(&mut self, now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let had_quorum = self.control.last_quorum_lease_valid();
        let ctrl_acts = self.control.tick(now_ns);
        self.translate_control_actions(ctrl_acts, now_ns, &mut out);
        self.retry_pending_s3_hydrates(now_ns, &mut out);
        self.retry_pending_epoch_fences(now_ns, &mut out);
        self.maybe_schedule_s3_flushes(had_quorum, now_ns, &mut out);
        out
    }

    fn maybe_schedule_s3_flushes(
        &mut self,
        had_quorum: bool,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        if !self.config().s3_enabled()
            || self.control.is_self_quarantined()
            || !matches!(
                self.policy().handoff.strategy,
                HandoffStrategy::S3Checkpoint { .. } | HandoffStrategy::Hybrid { .. }
            )
        {
            return;
        }
        let has_quorum = self.control.has_quorum_lease(now_ns);
        if had_quorum && !has_quorum {
            // Immediate best-effort flush of already-accepted dirty tablets upon
            // losing quorum lease (strictly fenced by committed `epoch` and
            // S3 Epoch-Fence-on-Hydration on any future owner).
            self.force_s3_checkpoints(now_ns, out);
        } else {
            // Periodic checkpointing (and retry if a flush-on-lease-loss hit a
            // transient S3 503 while this non-quarantined node's tablets are frozen).
            self.maybe_schedule_periodic_s3_checkpoints(now_ns, out);
        }
    }

    fn retry_pending_s3_hydrates(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let local_node = NodeId(self.node_id());
        let due: Vec<(u32, u64, String)> = self
            .pending_s3_hydrate_retries
            .iter()
            .filter(|(_, (_, _, retry_at))| now_ns >= *retry_at)
            .map(|(&tid, (epoch, prefix, _))| (tid, *epoch, prefix.clone()))
            .collect();
        for (tid, epoch, prefix) in due {
            self.pending_s3_hydrate_retries.remove(&tid);
            let still_owned = self
                .control
                .tablet_owner(tid)
                .is_some_and(|o| o.node == local_node && o.epoch.as_u64() == epoch);
            if !still_owned || self.s3_hydrates_in_flight.contains_key(&tid) {
                continue;
            }
            self.s3_hydrates_in_flight
                .insert(tid, (epoch, prefix.clone()));
            out.push(ClusterAction::S3HydrateTablet {
                tablet_id: tid,
                epoch,
                prefix,
            });
        }
    }

    fn retry_pending_epoch_fences(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let local_node = NodeId(self.node_id());
        let due: Vec<u32> = self
            .pending_epoch_fences
            .iter()
            .filter(|(_, f)| f.retry_at_ns != 0 && now_ns >= f.retry_at_ns)
            .map(|(&tid, _)| tid)
            .collect();
        for tid in due {
            let Some(fence) = self.pending_epoch_fences.get_mut(&tid) else {
                continue;
            };
            let still_owned = self
                .control
                .tablet_owner(tid)
                .is_some_and(|o| o.node == local_node && o.epoch.as_u64() == fence.epoch);
            if !still_owned {
                self.pending_epoch_fences.remove(&tid);
                continue;
            }
            if self.s3_puts_in_flight.contains(&tid) {
                continue;
            }
            fence.retry_at_ns = 0;
            self.s3_puts_in_flight.insert(tid);
            self.s3_put_meta.insert(tid, (fence.epoch, fence.lsn));
            out.push(ClusterAction::S3PutTabletSnapshot {
                tablet_id: tid,
                epoch: fence.epoch,
                lsn: fence.lsn,
                key: fence.key.clone(),
                bytes: fence.bytes.clone(),
                for_drain_epoch: None,
            });
        }
    }

    /// Processes any inbound control-plane packet/frame (`Swim`, `Raft`, or `Handoff`).
    pub fn on_control_packet(
        &mut self,
        from: SocketAddr,
        channel: ControlChannel,
        raw: &[u8],
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let had_quorum = self.control.last_quorum_lease_valid();
        let ctrl_acts = self.control.on_control_packet(from, channel, raw, now_ns);
        self.translate_control_actions(ctrl_acts, now_ns, &mut out);
        if had_quorum && !self.control.has_quorum_lease(now_ns) {
            self.maybe_schedule_s3_flushes(true, now_ns, &mut out);
        }
        out
    }

    /// Convenience entrypoint for inbound SWIM UDP datagrams.
    pub fn on_swim_udp(&mut self, from: SocketAddr, raw: &[u8], now_ns: u64) -> Vec<ClusterAction> {
        self.on_control_packet(from, ControlChannel::Swim, raw, now_ns)
    }

    /// Convenience entrypoint for inbound Raft UDP datagrams.
    pub fn on_raft_udp(&mut self, from: SocketAddr, raw: &[u8], now_ns: u64) -> Vec<ClusterAction> {
        self.on_control_packet(from, ControlChannel::Raft, raw, now_ns)
    }

    /// Convenience entrypoint for inbound P2P tablet handoff frames.
    pub fn on_handoff_packet(
        &mut self,
        from: SocketAddr,
        raw: &[u8],
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        self.on_control_packet(from, ControlChannel::Handoff, raw, now_ns)
    }

    /// Dynamically ingests newly discovered [`crate::discovery::SeedPeer`]s at
    /// runtime (for example from an S3 membership manifest or EC2 tag scan).
    pub fn ingest_discovered_seeds(
        &mut self,
        seeds: &[crate::discovery::SeedPeer],
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let ctrl_acts = self.control.ingest_discovered_seeds(seeds, now_ns);
        self.translate_control_actions(ctrl_acts, now_ns, &mut out);
        out
    }

    /// Reports completion of an asynchronous S3 snapshot PUT.
    #[allow(clippy::too_many_arguments)]
    pub fn on_s3_put_complete(
        &mut self,
        tablet_id: u32,
        key: String,
        etag: Option<String>,
        bytes: u64,
        latency_ms: u64,
        for_drain_epoch: Option<u64>,
        ok: bool,
        error: Option<String>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        self.s3_puts_in_flight.remove(&tablet_id);
        let (uploaded_epoch, uploaded_lsn) = self.s3_put_meta.remove(&tablet_id).unwrap_or_else(|| {
            (parse_snapshot_key_epoch(&key).unwrap_or(0), 0)
        });
        self.record_s3_op(
            now_ns,
            "PUT",
            Some(tablet_id),
            key.clone(),
            bytes,
            latency_ms,
            ok,
            etag.clone(),
            error.clone(),
        );
        // Handle synchronous `?durable=s3` write-through completion (Core 0 or AP shard).
        let matching_core0_durable = self
            .staged_writes
            .get(&tablet_id)
            .is_some_and(|w| w.durable_write_id.is_some() && w.s3_key.as_deref() == Some(key.as_str()));
        if matching_core0_durable {
            let Some(staged) = self.staged_writes.get(&tablet_id).cloned() else {
                return out;
            };
            let durable_write_id = staged.durable_write_id.unwrap_or(0);
            let authorized = ok
                && self.can_commit_staged_write(tablet_id, staged.epoch, staged.lsn, now_ns);
            if !authorized {
                self.staged_writes.remove(&tablet_id);
            }
            if ok {
                out.push(ClusterAction::CompactTabletWal {
                    tablet_id,
                    epoch: staged.epoch,
                    checkpointed_lsn: staged.lsn,
                });
                if self.config().s3_snapshot_retention > 0 {
                    out.push(ClusterAction::S3GcTabletSnapshots {
                        tablet_id,
                        prefix: tablet_snapshot_prefix(&self.config().cluster_name, tablet_id),
                        confirmed_key: key.clone(),
                        retain_count: self.config().s3_snapshot_retention,
                    });
                }
            }
            out.push(ClusterAction::CompleteDurableS3Write(Box::new(
                DurableS3Completion {
                    target_core: 0,
                    durable_write_id,
                    tablet_id,
                    epoch: staged.epoch,
                    lsn: staged.lsn,
                    key,
                    etag,
                    wal_payload: staged.payload,
                    ok: authorized,
                    error: if authorized {
                        None
                    } else if ok {
                        Some(String::from("quorum_or_ownership_lost"))
                    } else {
                        error.or_else(|| Some(String::from("s3_durable_write_failed")))
                    },
                },
            )));
            return out;
        }
        let matching_shard_durable = self
            .pending_shard_durable_s3
            .get(&tablet_id)
            .is_some_and(|p| p.key == key);
        if matching_shard_durable {
            if let Some(pending) = self.pending_shard_durable_s3.remove(&tablet_id) {
                let local_node = NodeId(self.node_id());
                let still_owned = ok
                    && self.control.has_quorum_lease(now_ns)
                    && !self.control.is_self_quarantined()
                    && !self.control.is_draining(tablet_id)
                    && self
                        .control
                        .tablet_owner(tablet_id)
                        .is_some_and(|o| o.node == local_node && o.epoch.as_u64() == pending.epoch);
                if still_owned {
                    let m = self.remote_shard_meta.entry(tablet_id).or_default();
                    m.lsn = m.lsn.max(pending.lsn);
                    if m.lsn <= pending.lsn {
                        m.dirty = false;
                    }
                    m.last_checkpoint_ns = now_ns;
                    m.last_s3_key = Some(key.clone());
                    m.last_s3_etag = etag.clone();
                }
                if ok {
                    out.push(ClusterAction::CompactTabletWal {
                        tablet_id,
                        epoch: pending.epoch,
                        checkpointed_lsn: pending.lsn,
                    });
                    if self.config().s3_snapshot_retention > 0 {
                        out.push(ClusterAction::S3GcTabletSnapshots {
                            tablet_id,
                            prefix: tablet_snapshot_prefix(&self.config().cluster_name, tablet_id),
                            confirmed_key: key.clone(),
                            retain_count: self.config().s3_snapshot_retention,
                        });
                    }
                }
                out.push(ClusterAction::CompleteDurableS3Write(Box::new(
                    DurableS3Completion {
                        target_core: pending.target_core,
                        durable_write_id: pending.durable_write_id,
                        tablet_id,
                        epoch: pending.epoch,
                        lsn: pending.lsn,
                        key,
                        etag,
                        wal_payload: pending.wal_payload,
                        ok: still_owned,
                        error: if still_owned {
                            None
                        } else if ok {
                            Some(String::from("quorum_or_ownership_lost"))
                        } else {
                            error.or_else(|| Some(String::from("s3_durable_write_failed")))
                        },
                    },
                )));
            }
            return out;
        }
        // Handle S3 Epoch-Fence-on-Hydration completion before regular checkpoint bookkeeping.
        let matching_fence = self
            .pending_epoch_fences
            .get(&tablet_id)
            .is_some_and(|f| f.key == key);
        if matching_fence {
            if ok {
                let fence = self.pending_epoch_fences.remove(&tablet_id);
                if let Some(fence) = fence {
                    if self.config().s3_snapshot_retention > 0 {
                        out.push(ClusterAction::S3GcTabletSnapshots {
                            tablet_id,
                            prefix: tablet_snapshot_prefix(&self.config().cluster_name, tablet_id),
                            confirmed_key: key.clone(),
                            retain_count: self.config().s3_snapshot_retention,
                        });
                    }
                    let local_node = NodeId(self.node_id());
                    let still_owned = self.control.tablet_owner(tablet_id).is_some_and(|o| {
                        o.node == local_node && o.epoch.as_u64() == fence.epoch
                    });
                    if still_owned {
                        let core_idx = self.core_for_tablet(tablet_id);
                        if core_idx == 0 {
                            let tm = self.store.tablet_mut(tablet_id);
                            if tm.lsn <= fence.lsn {
                                tm.dirty = false;
                            }
                            tm.hydrating = false;
                            tm.last_checkpoint_ns = now_ns;
                            tm.last_s3_key = Some(key);
                            tm.last_s3_etag = etag;
                        } else {
                            let m = self.remote_shard_meta.entry(tablet_id).or_default();
                            if m.lsn <= fence.lsn {
                                m.dirty = false;
                            }
                            m.hydrating = false;
                            m.last_checkpoint_ns = now_ns;
                            m.last_s3_key = Some(key.clone());
                            m.last_s3_etag = etag.clone();
                            out.push(ClusterAction::InstallShardSnapshot {
                                target_core: core_idx,
                                tablet_id,
                                raw_snapshot: fence.raw_for_shard,
                                s3_key: Some(key),
                                s3_etag: etag,
                            });
                        }
                    }
                }
            } else if let Some(fence) = self.pending_epoch_fences.get_mut(&tablet_id) {
                fence.retry_at_ns = now_ns.saturating_add(S3_HYDRATE_RETRY_DELAY_NS);
            }
            return out;
        }
        if ok {
            out.push(ClusterAction::CompactTabletWal {
                tablet_id,
                epoch: uploaded_epoch,
                checkpointed_lsn: uploaded_lsn,
            });
            if self.config().s3_snapshot_retention > 0 {
                out.push(ClusterAction::S3GcTabletSnapshots {
                    tablet_id,
                    prefix: tablet_snapshot_prefix(&self.config().cluster_name, tablet_id),
                    confirmed_key: key.clone(),
                    retain_count: self.config().s3_snapshot_retention,
                });
            }
            let core_idx = self.core_for_tablet(tablet_id);
            if core_idx == 0 {
                if let Some(t) = self.store.get_tablet(tablet_id) {
                    let cur_lsn = t.lsn;
                    let tm = self.store.tablet_mut(tablet_id);
                    if cur_lsn <= uploaded_lsn {
                        tm.dirty = false;
                    }
                    tm.last_checkpoint_ns = now_ns;
                    tm.last_s3_key = Some(key.clone());
                    tm.last_s3_etag = etag.clone();
                }
            } else {
                let m = self.remote_shard_meta.entry(tablet_id).or_default();
                if m.lsn <= uploaded_lsn {
                    m.dirty = false;
                }
                m.last_checkpoint_ns = now_ns;
                m.last_s3_key = Some(key.clone());
                m.last_s3_etag = etag.clone();
                out.push(ClusterAction::MarkShardCheckpointed {
                    target_core: core_idx,
                    tablet_id,
                    lsn: uploaded_lsn,
                    s3_key: Some(key.clone()),
                    s3_etag: etag,
                });
            }
            if let Some(dep) = for_drain_epoch {
                let acts = self.control.on_handoff_complete(
                    tablet_id,
                    RouteEpoch(dep),
                    HandoffArtifact::S3Key(key),
                    now_ns,
                );
                self.translate_control_actions(acts, now_ns, &mut out);
            }
        }
        out
    }

    /// Reports completion of an asynchronous S3 snapshot hydration GET.
    #[allow(clippy::too_many_arguments)]
    pub fn on_s3_hydrate_complete(
        &mut self,
        tablet_id: u32,
        key: Option<String>,
        etag: Option<String>,
        snapshot_bytes: Option<Vec<u8>>,
        latency_ms: u64,
        ok: bool,
        error: Option<String>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let inflight = self.s3_hydrates_in_flight.remove(&tablet_id);
        let default_prefix = inflight
            .as_ref()
            .map(|(_, p)| p.clone())
            .unwrap_or_else(|| tablet_snapshot_prefix(&self.config().cluster_name, tablet_id));
        let byte_len = snapshot_bytes.as_ref().map_or(0, |b| b.len() as u64);
        self.record_s3_op(
            now_ns,
            "GET",
            Some(tablet_id),
            key.clone().unwrap_or_else(|| default_prefix.clone()),
            byte_len,
            latency_ms,
            ok,
            etag.clone(),
            error,
        );

        // Fence stale/delayed S3 hydration responses if ownership moved away
        // or advanced to a newer epoch while the S3 GET was in flight.
        let local_node = NodeId(self.node_id());
        let current_owner = self.control.tablet_owner(tablet_id);
        let Some(owner) = current_owner else {
            return out;
        };
        if owner.node != local_node {
            return out;
        }
        if let Some((expected_epoch, _)) = inflight.as_ref()
            && owner.epoch.as_u64() != *expected_epoch
        {
            return out;
        }

        let core_idx = self.core_for_tablet(tablet_id);
        let mut need_retry = !ok;
        let hydrated_epoch = key.as_deref().and_then(parse_snapshot_key_epoch);
        let needs_epoch_fence = self.config().s3_enabled()
            && owner.epoch.as_u64() >= 2
            && hydrated_epoch.is_none_or(|e| e < owner.epoch.as_u64());

        if ok {
            if core_idx == 0 {
                let decoded_lsn = if let Some(ref raw) = snapshot_bytes {
                    match self.store.install_tablet_snapshot(
                        tablet_id,
                        raw,
                        key.clone(),
                        etag.clone(),
                        now_ns,
                    ) {
                        Ok(lsn) => Some(lsn),
                        Err(err) => {
                            need_retry = true;
                            self.control.record_event(
                                now_ns,
                                "s3_hydrate_err",
                                format!(
                                    "tablet-{tablet_id} snapshot decode error (retrying): {err}"
                                ),
                            );
                            None
                        }
                    }
                } else {
                    let t = self.store.tablet_mut(tablet_id);
                    t.state = P::default();
                    t.lsn = 0;
                    t.dirty = false;
                    t.hydrating = false;
                    t.last_checkpoint_ns = now_ns;
                    Some(0)
                };

                if !need_retry && let Some(base_lsn) = decoded_lsn {
                    // Replay any epoch-matched local WAL records newer than the
                    // hydrated S3 snapshot BEFORE clearing hydration or encoding
                    // an epoch-fence snapshot (`RPO = 0` crash recovery).
                    let owner_ep = owner.epoch.as_u64();
                    let mut final_lsn = base_lsn;
                    if hydrated_epoch.is_none_or(|he| owner_ep >= he)
                        && let Some(recs) = self.recovered_wal.get(&tablet_id).cloned()
                    {
                        let min_lsn = if hydrated_epoch == Some(owner_ep) {
                            base_lsn
                        } else {
                            0
                        };
                        match self
                            .store
                            .replay_wal_records(tablet_id, &recs, owner_ep, min_lsn)
                        {
                            Ok(replayed) => {
                                if replayed > 0 {
                                    final_lsn = self
                                        .store
                                        .get_tablet(tablet_id)
                                        .map_or(base_lsn, |t| t.lsn);
                                    self.control.record_event(
                                        now_ns,
                                        "wal_replay",
                                        format!(
                                            "tablet-{tablet_id} replayed {replayed} local WAL record(s) at epoch {owner_ep} (lsn={final_lsn})"
                                        ),
                                    );
                                }
                                if let Some(rem) = self.recovered_wal.get_mut(&tablet_id) {
                                    rem.retain(|r| r.epoch > owner_ep);
                                    if rem.is_empty() {
                                        self.recovered_wal.remove(&tablet_id);
                                    }
                                }
                            }
                            Err(err) => {
                                self.control.record_event(
                                    now_ns,
                                    "wal_replay_err",
                                    format!(
                                        "tablet-{tablet_id} WAL replay error at epoch {owner_ep}: {err}"
                                    ),
                                );
                            }
                        }
                    }

                    if needs_epoch_fence {
                        // S3 Epoch-Fence-on-Hydration: keep `hydrating = true` until a
                        // snapshot at `owner.epoch` is durably written to S3 so a delayed
                        // async PUT from an earlier epoch can never outrank us after crash.
                        self.store.mark_hydrating(tablet_id);
                        let (enc_lsn, fence_bytes) = self.store.encode_tablet_snapshot(tablet_id);
                        let fence_lsn = enc_lsn.max(final_lsn);
                        let fence_key = tablet_snapshot_key(
                            &self.config().cluster_name,
                            tablet_id,
                            owner_ep,
                            fence_lsn,
                        );
                        self.pending_epoch_fences.insert(
                            tablet_id,
                            PendingEpochFence {
                                epoch: owner_ep,
                                key: fence_key.clone(),
                                lsn: fence_lsn,
                                bytes: fence_bytes.clone(),
                                raw_for_shard: None,
                                retry_at_ns: 0,
                            },
                        );
                        self.s3_puts_in_flight.insert(tablet_id);
                        self.s3_put_meta.insert(tablet_id, (owner_ep, fence_lsn));
                        out.push(ClusterAction::S3PutTabletSnapshot {
                            tablet_id,
                            epoch: owner_ep,
                            lsn: fence_lsn,
                            key: fence_key,
                            bytes: fence_bytes,
                            for_drain_epoch: None,
                        });
                    }
                }
            } else {
                let valid_lsn = match snapshot_bytes.as_deref() {
                    Some(raw) => match TabletStore::<P>::validate_tablet_snapshot(raw) {
                        Ok(lsn) => Some(lsn),
                        Err(err) => {
                            need_retry = true;
                            self.control.record_event(
                                now_ns,
                                "s3_hydrate_err",
                                format!(
                                    "tablet-{tablet_id} (core-{core_idx}) snapshot decode error (retrying): {err}"
                                ),
                            );
                            None
                        }
                    },
                    None => Some(0),
                };
                if let Some(lsn) = valid_lsn {
                    if needs_epoch_fence {
                        let fence_bytes = snapshot_bytes
                            .clone()
                            .unwrap_or_else(|| TabletStore::<P>::encode_empty_snapshot(tablet_id));
                        let fence_key = tablet_snapshot_key(
                            &self.config().cluster_name,
                            tablet_id,
                            owner.epoch.as_u64(),
                            lsn,
                        );
                        let m = self.remote_shard_meta.entry(tablet_id).or_default();
                        m.hydrating = true;
                        m.lsn = lsn;
                        self.pending_epoch_fences.insert(
                            tablet_id,
                            PendingEpochFence {
                                epoch: owner.epoch.as_u64(),
                                key: fence_key.clone(),
                                lsn,
                                bytes: fence_bytes.clone(),
                                raw_for_shard: snapshot_bytes,
                                retry_at_ns: 0,
                            },
                        );
                        self.s3_puts_in_flight.insert(tablet_id);
                        self.s3_put_meta
                            .insert(tablet_id, (owner.epoch.as_u64(), lsn));
                        out.push(ClusterAction::S3PutTabletSnapshot {
                            tablet_id,
                            epoch: owner.epoch.as_u64(),
                            lsn,
                            key: fence_key,
                            bytes: fence_bytes,
                            for_drain_epoch: None,
                        });
                    } else {
                        let m = self.remote_shard_meta.entry(tablet_id).or_default();
                        m.hydrating = false;
                        m.last_checkpoint_ns = now_ns;
                        m.last_s3_key = key.clone();
                        m.last_s3_etag = etag.clone();
                        out.push(ClusterAction::InstallShardSnapshot {
                            target_core: core_idx,
                            tablet_id,
                            raw_snapshot: snapshot_bytes,
                            s3_key: key,
                            s3_etag: etag,
                        });
                    }
                }
            }
        }
        if need_retry {
            // Fail closed: NEVER clear `hydrating` on transient S3 error or
            // corrupt snapshot payload; retry with backoff until S3 succeeds
            // or ownership leaves this node.
            if core_idx == 0 {
                self.store.mark_hydrating(tablet_id);
            } else {
                self.remote_shard_meta.entry(tablet_id).or_default().hydrating = true;
            }
            self.pending_s3_hydrate_retries.insert(
                tablet_id,
                (
                    owner.epoch.as_u64(),
                    default_prefix,
                    now_ns.saturating_add(S3_HYDRATE_RETRY_DELAY_NS),
                ),
            );
        } else {
            self.pending_s3_hydrate_retries.remove(&tablet_id);
        }
        out
    }

    /// Handles configured admin inspection HTTP endpoints (`<prefix>/{cluster,metrics,health}`).
    #[must_use]
    pub fn handle_admin_http(
        &self,
        path: &str,
        runtime: &NodeRuntimeInfo,
    ) -> Option<(&'static str, &'static str, Vec<u8>)> {
        let route = self.config().admin.match_route(path)?;
        match route {
            AdminRoute::Cluster => {
                let snap = self.inspect_snapshot(runtime);
                let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                Some(("200 OK", "application/json", body))
            }
            AdminRoute::Metrics => {
                let snap = self.inspect_snapshot(runtime);
                let text = format_prometheus_metrics(&snap);
                Some((
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    text.into_bytes(),
                ))
            }
            AdminRoute::Health => {
                let body = format!(
                    "{{\"ok\":true,\"node_id\":{},\"raft_role\":\"{}\",\"term\":{},\"uptime_ms\":{}}}\n",
                    self.node_id(),
                    self.raft_role_str(),
                    self.control.raft_term(),
                    runtime.uptime_ms
                )
                .into_bytes();
                Some(("200 OK", "application/json", body))
            }
        }
    }

    /// Builds a complete [`ClusterInspectSnapshot`] describing this node.
    #[must_use]
    pub fn inspect_snapshot(&self, runtime: &NodeRuntimeInfo) -> ClusterInspectSnapshot {
        let local_node = NodeId(self.node_id());
        let table = self.control.tablet_table();
        let mut tablets = Vec::with_capacity(table.num_tablets());
        for (idx, owner) in table.owners().iter().enumerate() {
            let tid = idx as u32;
            let draining = self.control.migration(tid);
            let target_core = self.core_for_tablet(tid);
            let (hydrating, key_count, lsn, last_s3_key, last_s3_etag) =
                if owner.node == local_node && target_core != 0 {
                    match self.remote_shard_meta.get(&tid) {
                        Some(m) => (
                            m.hydrating,
                            m.item_count,
                            m.lsn,
                            m.last_s3_key.clone(),
                            m.last_s3_etag.clone(),
                        ),
                        None => (false, 0, 0, None, None),
                    }
                } else {
                    match self.store.get_tablet(tid) {
                        Some(d) => (
                            d.hydrating,
                            d.state.item_count(),
                            d.lsn,
                            d.last_s3_key.clone(),
                            d.last_s3_etag.clone(),
                        ),
                        None => (false, 0, 0, None, None),
                    }
                };
            let state = if draining.is_some() {
                "Draining"
            } else if owner.node == local_node && hydrating {
                "Hydrating"
            } else {
                "Active"
            };
            let owner_shard = if owner.node == local_node {
                target_core as u16
            } else {
                owner.shard
            };
            tablets.push(TabletInspect {
                tablet_id: tid,
                owner_node: owner.node.as_u32(),
                owner_shard,
                epoch: owner.epoch.as_u64(),
                state: String::from(state),
                migrating_to: draining.map(|m| m.to_node.as_u32()),
                key_count,
                lsn,
                last_s3_key,
                last_s3_etag,
            });
        }
        self.control
            .build_inspect_snapshot(runtime, tablets, self.s3_ops.iter().cloned().collect())
    }

    pub(crate) fn force_s3_checkpoints(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let local_node = NodeId(self.node_id());
        let owners: Vec<(u32, u64)> = self
            .control
            .tablet_table()
            .owners()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.node == local_node)
            .map(|(i, o)| (i as u32, o.epoch.as_u64()))
            .collect();
        for (tid, epoch) in owners {
            if self.s3_puts_in_flight.contains(&tid)
                || self.control.is_draining(tid)
                || self.has_staged_write(tid)
            {
                continue;
            }
            let core_idx = self.core_for_tablet(tid);
            if core_idx == 0 {
                let dirty = self
                    .store
                    .get_tablet(tid)
                    .is_some_and(|d| d.dirty && !d.hydrating);
                if dirty {
                    let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
                    let key = tablet_snapshot_key(&self.config().cluster_name, tid, epoch, lsn);
                    self.s3_puts_in_flight.insert(tid);
                    self.s3_put_meta.insert(tid, (epoch, lsn));
                    self.store.tablet_mut(tid).last_checkpoint_ns = now_ns;
                    out.push(ClusterAction::S3PutTabletSnapshot {
                        tablet_id: tid,
                        epoch,
                        lsn,
                        key,
                        bytes,
                        for_drain_epoch: None,
                    });
                }
            } else {
                let dirty = self
                    .remote_shard_meta
                    .get(&tid)
                    .is_some_and(|m| m.dirty && !m.hydrating);
                if dirty {
                    self.s3_puts_in_flight.insert(tid);
                    out.push(ClusterAction::RequestShardSnapshot {
                        target_core: core_idx,
                        tablet_id: tid,
                        epoch,
                        for_drain_epoch: None,
                    });
                }
            }
        }
    }

    fn maybe_schedule_periodic_s3_checkpoints(
        &mut self,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        let interval_ns = self
            .config()
            .s3_checkpoint_interval
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        let local_node = NodeId(self.node_id());
        let owners: Vec<(u32, u64)> = self
            .control
            .tablet_table()
            .owners()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.node == local_node)
            .map(|(i, o)| (i as u32, o.epoch.as_u64()))
            .collect();
        for (tid, epoch) in owners {
            if self.s3_puts_in_flight.contains(&tid)
                || self.control.is_draining(tid)
                || self.has_staged_write(tid)
            {
                continue;
            }
            let core_idx = self.core_for_tablet(tid);
            if core_idx == 0 {
                let due = self.store.get_tablet(tid).is_some_and(|d| {
                    d.dirty
                        && !d.hydrating
                        && now_ns.saturating_sub(d.last_checkpoint_ns) >= interval_ns
                });
                if due {
                    let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
                    let key = tablet_snapshot_key(&self.config().cluster_name, tid, epoch, lsn);
                    self.s3_puts_in_flight.insert(tid);
                    self.s3_put_meta.insert(tid, (epoch, lsn));
                    self.store.tablet_mut(tid).last_checkpoint_ns = now_ns;
                    out.push(ClusterAction::S3PutTabletSnapshot {
                        tablet_id: tid,
                        epoch,
                        lsn,
                        key,
                        bytes,
                        for_drain_epoch: None,
                    });
                }
            } else {
                let due = self.remote_shard_meta.get(&tid).is_some_and(|m| {
                    m.dirty
                        && !m.hydrating
                        && now_ns.saturating_sub(m.last_checkpoint_ns) >= interval_ns
                });
                if due {
                    self.s3_puts_in_flight.insert(tid);
                    out.push(ClusterAction::RequestShardSnapshot {
                        target_core: core_idx,
                        tablet_id: tid,
                        epoch,
                        for_drain_epoch: None,
                    });
                }
            }
        }
    }

    fn translate_control_actions(
        &mut self,
        acts: Vec<ControlAction>,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        for act in acts {
            match act {
                ControlAction::SendControl(env) => match env.channel {
                    ControlChannel::Swim => out.push(ClusterAction::SendSwimUdp {
                        to: env.to_addr,
                        payload: env.payload,
                    }),
                    ControlChannel::Raft => out.push(ClusterAction::SendRaftUdp {
                        to: env.to_addr,
                        payload: env.payload,
                    }),
                    ControlChannel::Handoff => out.push(ClusterAction::SendHandoff {
                        to: env.to_addr,
                        payload: env.payload,
                    }),
                    ControlChannel::Admin | ControlChannel::AppData => {}
                },
                ControlAction::PersistRaftState { bytes } => {
                    out.push(ClusterAction::PersistRaftState { bytes });
                }
                ControlAction::TabletLifecycle(lc) => {
                    self.handle_tablet_lifecycle(lc, now_ns, out);
                }
                ControlAction::TopologyUpdated { .. }
                | ControlAction::MembershipEvent(_)
                | ControlAction::PolicyRejected { .. } => {}
            }
        }
    }

    fn handle_tablet_lifecycle(
        &mut self,
        lc: TabletLifecycleAction,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        match lc {
            TabletLifecycleAction::BeginDrain {
                tablet,
                drain_epoch,
                to_node,
                ..
            } => {
                let tid = tablet.as_u32();
                let dep = drain_epoch.as_u64();
                let core_idx = self.core_for_tablet(tid);
                let use_p2p = matches!(
                    self.policy().handoff.strategy,
                    HandoffStrategy::DirectPeerStream { .. } | HandoffStrategy::Hybrid { .. }
                );
                let use_s3 = self.config().s3_enabled()
                    && matches!(
                        self.policy().handoff.strategy,
                        HandoffStrategy::S3Checkpoint { .. }
                    );

                if self.is_tablet_hydrating(tid) {
                    // Fail closed: NEVER encode and upload/stream an unhydrated
                    // empty TabletStore during Phase 1 drain (which would
                    // overwrite authoritative prior S3 snapshots at a higher epoch!).
                    if self.config().s3_enabled()
                        && matches!(
                            self.policy().handoff.strategy,
                            HandoffStrategy::S3Checkpoint { .. } | HandoffStrategy::Hybrid { .. }
                        )
                    {
                        let follow = self.control.on_handoff_complete(
                            tid,
                            drain_epoch,
                            HandoffArtifact::Stateless,
                            now_ns,
                        );
                        self.translate_control_actions(follow, now_ns, out);
                    }
                    return;
                }

                if use_p2p {
                    if core_idx == 0 {
                        let (_lsn, bytes) = self.store.encode_tablet_snapshot(tid);
                        for env in self
                            .control
                            .build_direct_handoff_envelopes(tid, drain_epoch, to_node, &bytes)
                        {
                            out.push(ClusterAction::SendHandoff {
                                to: env.to_addr,
                                payload: env.payload,
                            });
                        }
                    } else {
                        self.pending_p2p_drains.insert(tid, (drain_epoch, to_node));
                        out.push(ClusterAction::RequestShardSnapshot {
                            target_core: core_idx,
                            tablet_id: tid,
                            epoch: dep,
                            for_drain_epoch: Some(dep),
                        });
                    }
                } else if use_s3 {
                    if !self.s3_puts_in_flight.contains(&tid) && !self.has_staged_write(tid) {
                        if core_idx == 0 {
                            let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
                            let key = tablet_snapshot_key(&self.config().cluster_name, tid, dep, lsn);
                            self.s3_puts_in_flight.insert(tid);
                            self.s3_put_meta.insert(tid, (dep, lsn));
                            out.push(ClusterAction::S3PutTabletSnapshot {
                                tablet_id: tid,
                                epoch: dep,
                                lsn,
                                key,
                                bytes,
                                for_drain_epoch: Some(dep),
                            });
                        } else {
                            self.s3_puts_in_flight.insert(tid);
                            out.push(ClusterAction::RequestShardSnapshot {
                                target_core: core_idx,
                                tablet_id: tid,
                                epoch: dep,
                                for_drain_epoch: Some(dep),
                            });
                        }
                    }
                } else {
                    let follow = self.control.on_handoff_complete(
                        tid,
                        drain_epoch,
                        HandoffArtifact::Stateless,
                        now_ns,
                    );
                    self.translate_control_actions(follow, now_ns, out);
                }
            }
            TabletLifecycleAction::Activate {
                tablet,
                epoch,
                source,
                ..
            } => {
                let tid = tablet.as_u32();
                let core_idx = self.core_for_tablet(tid);
                match source {
                    HandoffSource::DirectBytes(bytes) => {
                        let ep = epoch.as_u64();
                        if core_idx == 0 {
                            if let Ok(installed_lsn) = self
                                .store
                                .install_tablet_snapshot(tid, &bytes, None, None, now_ns)
                                && let Some(recs) = self.recovered_wal.get(&tid).cloned()
                            {
                                let _ = self.store.replay_wal_records(tid, &recs, ep, installed_lsn);
                                if let Some(rem) = self.recovered_wal.get_mut(&tid) {
                                    rem.retain(|r| r.epoch > ep);
                                    if rem.is_empty() {
                                        self.recovered_wal.remove(&tid);
                                    }
                                }
                            }
                        } else {
                            let m = self.remote_shard_meta.entry(tid).or_default();
                            m.hydrating = false;
                            m.last_checkpoint_ns = now_ns;
                            out.push(ClusterAction::InstallShardSnapshot {
                                target_core: core_idx,
                                tablet_id: tid,
                                raw_snapshot: Some(bytes),
                                s3_key: None,
                                s3_etag: None,
                            });
                        }
                    }
                    HandoffSource::S3Prefix(prefix) => {
                        let ep = epoch.as_u64();
                        self.pending_s3_hydrate_retries.remove(&tid);
                        self.pending_epoch_fences.remove(&tid);
                        let already_same_epoch = self
                            .s3_hydrates_in_flight
                            .get(&tid)
                            .is_some_and(|&(in_ep, _)| in_ep == ep);
                        if !already_same_epoch {
                            self.s3_hydrates_in_flight.insert(tid, (ep, prefix.clone()));
                            if core_idx == 0 {
                                self.store.mark_hydrating(tid);
                            } else {
                                self.remote_shard_meta.entry(tid).or_default().hydrating = true;
                            }
                            out.push(ClusterAction::S3HydrateTablet {
                                tablet_id: tid,
                                epoch: ep,
                                prefix,
                            });
                        }
                    }
                    HandoffSource::Stateless => {
                        let ep = epoch.as_u64();
                        if core_idx == 0 {
                            let min_lsn = self.store.get_tablet(tid).map_or(0, |t| t.lsn);
                            if let Some(recs) = self.recovered_wal.get(&tid).cloned() {
                                let _ = self.store.replay_wal_records(tid, &recs, ep, min_lsn);
                                if let Some(rem) = self.recovered_wal.get_mut(&tid) {
                                    rem.retain(|r| r.epoch > ep);
                                    if rem.is_empty() {
                                        self.recovered_wal.remove(&tid);
                                    }
                                }
                            }
                            self.store.tablet_mut(tid).hydrating = false;
                        } else {
                            let m = self.remote_shard_meta.entry(tid).or_default();
                            m.hydrating = false;
                            out.push(ClusterAction::InstallShardSnapshot {
                                target_core: core_idx,
                                tablet_id: tid,
                                raw_snapshot: None,
                                s3_key: None,
                                s3_etag: None,
                            });
                        }
                    }
                }
            }
            TabletLifecycleAction::DropLocal { tablet } => {
                let tid = tablet.as_u32();
                self.s3_hydrates_in_flight.remove(&tid);
                self.pending_s3_hydrate_retries.remove(&tid);
                self.pending_epoch_fences.remove(&tid);
                self.s3_puts_in_flight.remove(&tid);
                self.s3_put_meta.remove(&tid);
                self.pending_p2p_drains.remove(&tid);
                self.recovered_wal.remove(&tid);
                if let Some(staged) = self.staged_writes.remove(&tid)
                    && let Some(durable_write_id) = staged.durable_write_id
                {
                    out.push(ClusterAction::CompleteDurableS3Write(Box::new(
                        DurableS3Completion {
                            target_core: 0,
                            durable_write_id,
                            tablet_id: tid,
                            epoch: staged.epoch,
                            lsn: staged.lsn,
                            key: staged.s3_key.unwrap_or_default(),
                            etag: None,
                            wal_payload: staged.payload,
                            ok: false,
                            error: Some(String::from("tablet_dropped")),
                        },
                    )));
                }
                if let Some(pending) = self.pending_shard_durable_s3.remove(&tid) {
                    out.push(ClusterAction::CompleteDurableS3Write(Box::new(
                        DurableS3Completion {
                            target_core: pending.target_core,
                            durable_write_id: pending.durable_write_id,
                            tablet_id: tid,
                            epoch: pending.epoch,
                            lsn: pending.lsn,
                            key: pending.key,
                            etag: None,
                            wal_payload: pending.wal_payload,
                            ok: false,
                            error: Some(String::from("tablet_dropped")),
                        },
                    )));
                }
                out.push(ClusterAction::CompactTabletWal {
                    tablet_id: tid,
                    epoch: u64::MAX,
                    checkpointed_lsn: u64::MAX,
                });
                let core_idx = self.core_for_tablet(tid);
                if core_idx == 0 {
                    self.store.drop_tablet(tid);
                } else {
                    self.remote_shard_meta.remove(&tid);
                    out.push(ClusterAction::DropShardTablet {
                        target_core: core_idx,
                        tablet_id: tid,
                    });
                }
            }
            TabletLifecycleAction::PeriodicCheckpoint { .. } => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_s3_op(
        &mut self,
        now_ns: u64,
        op: &str,
        tablet_id: Option<u32>,
        key: String,
        bytes: u64,
        latency_ms: u64,
        ok: bool,
        etag: Option<String>,
        error: Option<String>,
    ) {
        let seq = self.next_s3_seq;
        self.next_s3_seq = self.next_s3_seq.saturating_add(1);
        if self.s3_ops.len() >= MAX_RECENT_S3_OPS {
            self.s3_ops.pop_front();
        }
        self.s3_ops.push_back(S3ActivityInspect {
            seq,
            uptime_ms: now_ns / 1_000_000,
            op: String::from(op),
            tablet_id,
            key,
            bytes,
            latency_ms,
            ok,
            etag,
            error,
        });
    }
}

impl ClusterEngine<KvPartition> {
    /// Convenience HTTP entrypoint for the built-in [`KvApp`] workload.
    pub fn handle_app_http(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        now_ns: u64,
    ) -> AppHttpResponse {
        let mut req = AppRequest::new(method, path, path, body);
        req.no_forward = true;
        let (outcome, actions) = self.dispatch_http(&mut KvApp, &req, now_ns);
        match outcome {
            AppOutcome::Respond(r) => AppHttpResponse {
                status: r.status,
                content_type: r.content_type,
                body: r.body,
                actions,
            },
            AppOutcome::PersistThenRespond {
                tablet_id,
                epoch,
                lsn,
                response,
            } => {
                let _ = self.commit_staged_write(tablet_id, epoch, lsn, now_ns);
                AppHttpResponse {
                    status: response.status,
                    content_type: response.content_type,
                    body: response.body,
                    actions,
                }
            }
            AppOutcome::DeferDurableS3 {
                tablet_id, lsn, ..
            } => {
                self.abort_staged_write(tablet_id, lsn, false);
                AppHttpResponse {
                    status: "503 Service Unavailable",
                    content_type: "application/json",
                    body: b"{\"error\":\"sync_helper_cannot_defer_s3\"}".to_vec(),
                    actions,
                }
            }
            AppOutcome::DeferAsync(_) => AppHttpResponse {
                status: "503 Service Unavailable",
                content_type: "application/json",
                body: b"{\"error\":\"sync_helper_cannot_defer_async\"}".to_vec(),
                actions,
            },
            AppOutcome::Forward { .. } | AppOutcome::ForwardLocalCore { .. } => AppHttpResponse {
                status: "409 Conflict",
                content_type: "application/json",
                body: b"{\"error\":\"not_owner\"}".to_vec(),
                actions,
            },
        }
    }
}
