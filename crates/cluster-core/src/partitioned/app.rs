//! Actor-agnostic partitioned application trait ([`PartitionedApp`], aliased as
//! [`MetalApp`]), routing context ([`AppContext`], [`KeyRoute`],
//! [`PartitionHandle`]), transparent cross-node forwarding ([`AppOutcome::Forward`]),
//! and the built-in [`KvApp`] workload.

use alloc::{string::String, vec::Vec};
use core::{
    fmt,
    net::{IpAddr, SocketAddr},
};

pub use http1_core::HttpResponse as AppResponse;

/// Maps an HTTP status code to its standard reason-phrase status line.
///
/// Fails closed to `"502 Bad Gateway"` for unrecognized status codes so peer
/// forwarders never accidentally forge `"200 OK"` on unexpected responses.
#[must_use]
pub const fn http_status_line(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        201 => "201 Created",
        204 => "204 No Content",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        412 => "412 Precondition Failed",
        413 => "413 Payload Too Large",
        422 => "422 Unprocessable Entity",
        429 => "429 Too Many Requests",
        500 => "500 Internal Server Error",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        504 => "504 Gateway Timeout",
        _ => "502 Bad Gateway",
    }
}
use serde::Serialize;
use tablet_topology::{NodeId, RouteRejection};

use crate::partitioned::{
    engine::{ClusterAction, ClusterEngine},
    shard::{LocalShardEngine, ShardEffect},
    tablet_store::{KvPartition, PartitionState},
};

/// Incoming application-plane HTTP request delivered to [`PartitionedApp::handle_http`].
#[derive(Clone, Copy, Debug)]
pub struct AppRequest<'a> {
    /// HTTP method (`"GET"`, `"PUT"`, `"POST"`, `"DELETE"`, etc.).
    pub method: &'a str,
    /// Path component before `?`.
    pub path: &'a str,
    /// Full request target including optional query string.
    pub raw_path: &'a str,
    /// Request body bytes.
    pub body: &'a [u8],
    /// `true` if this request was already forwarded by another cluster node.
    pub forwarded: bool,
    /// `true` if the caller opted out of transparent forwarding (`?no_forward=1`).
    pub no_forward: bool,
}

impl<'a> AppRequest<'a> {
    /// Constructs a local, directly-received request with forwarding enabled.
    #[must_use]
    pub fn new(method: &'a str, path: &'a str, raw_path: &'a str, body: &'a [u8]) -> Self {
        let no_forward = raw_path
            .split_once('?')
            .is_some_and(|(_, qs)| qs.split('&').any(|p| p == "no_forward=1" || p == "no_forward=true"));
        Self {
            method,
            path,
            raw_path,
            body,
            forwarded: false,
            no_forward,
        }
    }

    /// Constructs an [`AppRequest`] from parsed HTTP/1.1 head parts, extracting
    /// `x-glommio-forwarded` and `x-glommio-no-forward` headers as well as the
    /// `?no_forward=1` query flag.
    #[must_use]
    pub fn from_http_parts(
        method: &'a str,
        path: &'a str,
        raw_path: &'a str,
        headers_raw: &str,
        body: &'a [u8],
    ) -> Self {
        let mut req = Self::new(method, path, raw_path, body);
        if http1_core::has_header_truthy(headers_raw, "x-glommio-forwarded") {
            req.forwarded = true;
        }
        if http1_core::has_header_truthy(headers_raw, "x-glommio-no-forward") {
            req.no_forward = true;
        }
        req
    }
}

/// Encodes an HTTP/1.1 forwarded peer request head with `x-glommio-forwarded: 1`.
pub fn encode_forwarded_request_head(
    scheme: &str,
    owner_addr: SocketAddr,
    method: &str,
    raw_path: &str,
    body_len: usize,
) -> Result<Vec<u8>, String> {
    let url = alloc::format!("{scheme}://{owner_addr}{raw_path}");
    let parsed = http1_core::ParsedUrl::parse(&url).map_err(|e| alloc::format!("{e}"))?;
    let headers = alloc::vec![(String::from("x-glommio-forwarded"), String::from("1"))];
    http1_core::encode_request_head(method, &parsed, &headers, body_len)
        .map_err(|e| alloc::format!("{e}"))
}

/// Descriptor returned in [`AppOutcome::DeferAsync`] delegating asynchronous
/// I/O (e.g. external HTTP, S3, or PostgreSQL calls) off the Raft/SWIM
/// control loop onto the host runtime's concurrent async executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredAppTask {
    /// Application-defined operation discriminant (`0..=u16::MAX`).
    pub op_tag: u16,
    /// Routed virtual tablet ID (`u32::MAX` when unpartitioned).
    pub tablet_id: u32,
    /// Committed tablet ownership epoch at dispatch time (`0` when unpartitioned).
    pub epoch: u64,
    /// Opaque binary payload prepared by [`PartitionedApp::handle_http`].
    pub payload: Vec<u8>,
}

/// Outcome of handling one HTTP request inside [`PartitionedApp::handle_http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppOutcome {
    /// Reply directly from this node.
    Respond(AppResponse),
    /// Reply ONLY after the emitted [`ClusterAction::PersistTabletWal`] (or
    /// [`ShardEffect::PersistTabletWal`]) succeeds durably on disk/NVMe, then
    /// commit the staged mutation via `commit_staged_write`. On WAL error, the
    /// host MUST abort the staged write and return `503 Service Unavailable`.
    PersistThenRespond {
        /// Owning virtual tablet ID.
        tablet_id: u32,
        /// Committed ownership epoch at which this write was staged.
        epoch: u64,
        /// Staged monotonic tablet LSN.
        lsn: u64,
        /// Success response to send once WAL persistence and commit succeed.
        response: AppResponse,
    },
    /// Defer the HTTP connection asynchronously until the emitted synchronous
    /// `?durable=s3` S3 snapshot PUT and local WAL write succeed (`RPO = 0`
    /// across whole-node disk loss), without stalling Raft/SWIM heartbeats.
    DeferDurableS3 {
        /// Unique correlation ID matching [`ClusterAction::CompleteDurableS3Write`].
        durable_write_id: u64,
        /// Owning virtual tablet ID.
        tablet_id: u32,
        /// Committed ownership epoch at which this write was staged.
        epoch: u64,
        /// Staged monotonic tablet LSN.
        lsn: u64,
        /// Success response to send once S3 + local WAL commit succeed.
        response: AppResponse,
    },
    /// Defer the HTTP connection asynchronously while the host runtime executes
    /// arbitrary off-control-loop async I/O (e.g. PostgreSQL, S3, or external
    /// HTTP) and delivers the result back to [`PartitionedApp::on_async_complete`]
    /// without stalling Raft/SWIM heartbeats.
    DeferAsync(DeferredAppTask),
    /// Transparently forward the HTTP request to the tablet's owning node.
    Forward {
        /// Owning cluster node ID.
        owner_node: u32,
        /// Owning node's private cluster HTTP `ip:app_port`.
        owner_http_addr: SocketAddr,
        /// Routed virtual tablet ID.
        tablet_id: u32,
        /// Current ownership epoch.
        epoch: u64,
    },
    /// Transparently hand off the HTTP request lock-free to sibling RSS core `target_core`.
    ForwardLocalCore {
        /// Owning local core / RSS shard index (`0..num_shards`).
        target_core: usize,
        /// Routed virtual tablet ID.
        tablet_id: u32,
    },
}

enum PartitionBackend<'a, P: PartitionState> {
    Engine {
        engine: &'a mut ClusterEngine<P>,
        actions: &'a mut Vec<ClusterAction>,
    },
    Shard {
        shard: &'a mut LocalShardEngine<P>,
        effects: &'a mut Vec<ShardEffect>,
    },
}

/// Scoped mutable access to one locally owned virtual tablet's [`PartitionState`].
pub struct PartitionHandle<'a, P: PartitionState> {
    tablet_id: u32,
    epoch: u64,
    backend: PartitionBackend<'a, P>,
}

impl<P: PartitionState> fmt::Debug for PartitionHandle<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionHandle")
            .field("tablet_id", &self.tablet_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl<P: PartitionState> PartitionHandle<'_, P> {
    /// Virtual tablet ID (`0..num_tablets`).
    #[inline]
    #[must_use]
    pub const fn tablet_id(&self) -> u32 {
        self.tablet_id
    }

    /// Committed ownership epoch for this tablet.
    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current monotonic tablet LSN (`0` if never mutated).
    #[inline]
    #[must_use]
    pub fn lsn(&self) -> u64 {
        match &self.backend {
            PartitionBackend::Engine { engine, .. } => engine
                .store()
                .get_tablet(self.tablet_id)
                .map_or(0, |t| t.lsn),
            PartitionBackend::Shard { shard, .. } => shard
                .store()
                .get_tablet(self.tablet_id)
                .map_or(0, |t| t.lsn),
        }
    }

    /// Immutably borrows the hosted [`PartitionState`] (if initialized).
    #[inline]
    #[must_use]
    pub fn state(&self) -> Option<&P> {
        match &self.backend {
            PartitionBackend::Engine { engine, .. } => engine
                .store()
                .get_tablet(self.tablet_id)
                .map(|t| &t.state),
            PartitionBackend::Shard { shard, .. } => shard
                .store()
                .get_tablet(self.tablet_id)
                .map(|t| &t.state),
        }
    }

    /// Mutates this tablet's [`PartitionState`], bumps its monotonic `lsn`,
    /// marks it dirty for checkpointing, and optionally emits a durable WAL frame.
    ///
    /// Prefer [`Self::stage_wal_write`] / [`Self::stage_durable_s3_write`] for
    /// user-facing HTTP writes so failed disk/S3 persistence never mutates RAM
    /// or acknowledges `200 OK` fail-open.
    pub fn mutate<R>(&mut self, wal_payload: Option<Vec<u8>>, f: impl FnOnce(&mut P) -> R) -> (u64, R) {
        match &mut self.backend {
            PartitionBackend::Engine { engine, actions } => {
                let (lsn, res) = engine.store_mut().mutate(self.tablet_id, f);
                if let Some(payload) = wal_payload {
                    actions.push(ClusterAction::PersistTabletWal {
                        tablet_id: self.tablet_id,
                        epoch: self.epoch,
                        lsn,
                        payload,
                    });
                }
                (lsn, res)
            }
            PartitionBackend::Shard { shard, effects } => {
                let (lsn, res) = shard.store_mut().mutate(self.tablet_id, f);
                let item_count = shard
                    .store()
                    .get_tablet(self.tablet_id)
                    .map_or(0, |t| t.state.item_count());
                if let Some(payload) = wal_payload {
                    effects.push(ShardEffect::PersistTabletWal {
                        tablet_id: self.tablet_id,
                        epoch: self.epoch,
                        lsn,
                        payload,
                    });
                }
                effects.push(ShardEffect::ReportTabletMeta {
                    tablet_id: self.tablet_id,
                    lsn,
                    dirty: true,
                    item_count,
                });
                (lsn, res)
            }
        }
    }

    /// Stages a fail-closed WAL mutation without mutating in-memory
    /// [`PartitionState`] yet, emitting [`ClusterAction::PersistTabletWal`] /
    /// [`ShardEffect::PersistTabletWal`].
    ///
    /// Pair with [`AppOutcome::PersistThenRespond`] so the host commits the
    /// mutation into RAM and returns `200 OK` ONLY after durable WAL sync
    /// succeeds (or aborts cleanly with `503` on disk `EIO`).
    pub fn stage_wal_write(&mut self, wal_payload: Vec<u8>) -> Result<u64, &'static str> {
        match &mut self.backend {
            PartitionBackend::Engine { engine, actions } => {
                let lsn = engine.stage_wal_write(self.tablet_id, self.epoch, wal_payload.clone())?;
                actions.push(ClusterAction::PersistTabletWal {
                    tablet_id: self.tablet_id,
                    epoch: self.epoch,
                    lsn,
                    payload: wal_payload,
                });
                Ok(lsn)
            }
            PartitionBackend::Shard { shard, effects } => {
                let lsn = shard.stage_wal_write(self.tablet_id, self.epoch, wal_payload.clone())?;
                effects.push(ShardEffect::PersistTabletWal {
                    tablet_id: self.tablet_id,
                    epoch: self.epoch,
                    lsn,
                    payload: wal_payload,
                });
                Ok(lsn)
            }
        }
    }

    /// Stages a synchronous `?durable=s3` write-through mutation without
    /// mutating in-memory [`PartitionState`] yet, encoding a candidate CRC32C
    /// snapshot and emitting an S3 PUT job.
    ///
    /// Returns `(durable_write_id, lsn)`. Pair with [`AppOutcome::DeferDurableS3`].
    pub fn stage_durable_s3_write(
        &mut self,
        wal_payload: Vec<u8>,
    ) -> Result<(u64, u64), &'static str> {
        match &mut self.backend {
            PartitionBackend::Engine { engine, actions } => {
                let (durable_write_id, lsn, key, bytes) =
                    engine.stage_durable_s3_write(self.tablet_id, self.epoch, wal_payload)?;
                actions.push(ClusterAction::S3PutTabletSnapshot {
                    tablet_id: self.tablet_id,
                    epoch: self.epoch,
                    lsn,
                    key,
                    bytes,
                    for_drain_epoch: None,
                });
                Ok((durable_write_id, lsn))
            }
            PartitionBackend::Shard { shard, effects } => {
                let (durable_write_id, lsn, key, bytes) = shard.stage_durable_s3_write(
                    self.tablet_id,
                    self.epoch,
                    wal_payload.clone(),
                )?;
                effects.push(ShardEffect::DurableS3Put {
                    durable_write_id,
                    tablet_id: self.tablet_id,
                    epoch: self.epoch,
                    lsn,
                    key,
                    bytes,
                    wal_payload,
                });
                Ok((durable_write_id, lsn))
            }
        }
    }
}

/// Resolution of a logical routing key against the committed tablet table.
pub enum KeyRoute<'a, P: PartitionState> {
    /// This node and local core own the tablet and it is hydrated and ready.
    Local(PartitionHandle<'a, P>),
    /// This node owns the tablet, but sibling local RSS core `target_core` owns it.
    OtherCore {
        /// Owning local core / RSS shard index.
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
    },
    /// This node owns the tablet but is currently hydrating its snapshot.
    Hydrating {
        /// Virtual tablet ID currently hydrating.
        tablet_id: u32,
    },
    /// Another cluster node owns the tablet (or tablet is draining).
    Remote {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Current ownership epoch.
        epoch: u64,
        /// Owning peer node ID (if known).
        owner_node: Option<u32>,
        /// Owning peer's private HTTP address, if known.
        owner_http_addr: Option<SocketAddr>,
    },
    /// Cluster topology is not yet initialized.
    Unavailable,
}

impl<P: PartitionState> fmt::Debug for KeyRoute<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(h) => f.debug_tuple("Local").field(h).finish(),
            Self::OtherCore {
                target_core,
                tablet_id,
            } => f
                .debug_struct("OtherCore")
                .field("target_core", target_core)
                .field("tablet_id", tablet_id)
                .finish(),
            Self::Hydrating { tablet_id } => {
                f.debug_struct("Hydrating").field("tablet_id", tablet_id).finish()
            }
            Self::Remote {
                tablet_id,
                epoch,
                owner_node,
                owner_http_addr,
            } => f
                .debug_struct("Remote")
                .field("tablet_id", tablet_id)
                .field("epoch", epoch)
                .field("owner_node", owner_node)
                .field("owner_http_addr", owner_http_addr)
                .finish(),
            Self::Unavailable => f.write_str("Unavailable"),
        }
    }
}

enum AppContextBackend<'a, P: PartitionState> {
    Engine {
        engine: &'a mut ClusterEngine<P>,
        actions: Vec<ClusterAction>,
    },
    Shard {
        shard: &'a mut LocalShardEngine<P>,
        effects: Vec<ShardEffect>,
    },
}

/// Execution context passed to [`PartitionedApp::handle_http`] and [`PartitionedApp::on_tick`].
pub struct AppContext<'a, P: PartitionState> {
    backend: AppContextBackend<'a, P>,
    now_ns: u64,
}

impl<P: PartitionState> fmt::Debug for AppContext<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = match &self.backend {
            AppContextBackend::Engine { actions, .. } => actions.len(),
            AppContextBackend::Shard { effects, .. } => effects.len(),
        };
        f.debug_struct("AppContext")
            .field("node_id", &self.node_id())
            .field("local_core", &self.local_core())
            .field("pending_actions", &pending)
            .finish_non_exhaustive()
    }
}

impl<'a, P: PartitionState> AppContext<'a, P> {
    pub(crate) fn new(engine: &'a mut ClusterEngine<P>, now_ns: u64) -> Self {
        Self {
            backend: AppContextBackend::Engine {
                engine,
                actions: Vec::new(),
            },
            now_ns,
        }
    }

    pub(crate) fn new_shard(shard: &'a mut LocalShardEngine<P>, now_ns: u64) -> Self {
        Self {
            backend: AppContextBackend::Shard {
                shard,
                effects: Vec::new(),
            },
            now_ns,
        }
    }

    pub(crate) fn into_actions(self) -> Vec<ClusterAction> {
        match self.backend {
            AppContextBackend::Engine { actions, .. } => actions,
            AppContextBackend::Shard { .. } => Vec::new(),
        }
    }

    pub(crate) fn into_shard_effects(self) -> Vec<ShardEffect> {
        match self.backend {
            AppContextBackend::Shard { effects, .. } => effects,
            AppContextBackend::Engine { .. } => Vec::new(),
        }
    }

    /// 0-based local CPU core / RSS shard index handling this request.
    #[inline]
    #[must_use]
    pub fn local_core(&self) -> usize {
        match &self.backend {
            AppContextBackend::Engine { .. } => 0,
            AppContextBackend::Shard { shard, .. } => shard.shard_id(),
        }
    }

    /// Total number of active local RSS shards on this node (`>= 1`).
    #[inline]
    #[must_use]
    pub fn local_shards(&self) -> usize {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.local_shards(),
            AppContextBackend::Shard { shard, .. } => shard.num_shards(),
        }
    }

    /// Logical cluster name.
    #[inline]
    #[must_use]
    pub fn cluster_name(&self) -> &str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => &engine.config().cluster_name,
            AppContextBackend::Shard { shard, .. } => &shard.topology().cluster_name,
        }
    }

    /// Local cluster node ID.
    #[inline]
    #[must_use]
    pub fn node_id(&self) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.node_id(),
            AppContextBackend::Shard { shard, .. } => shard.topology().node_id,
        }
    }

    /// Local availability zone label.
    #[inline]
    #[must_use]
    pub fn az(&self) -> &str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => &engine.config().az,
            AppContextBackend::Shard { shard, .. } => &shard.topology().az,
        }
    }

    /// Local IP address (IPv4 or IPv6).
    #[inline]
    #[must_use]
    pub fn local_ip(&self) -> IpAddr {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.local_ip(),
            AppContextBackend::Shard { shard, .. } => shard.topology().local_ip,
        }
    }

    /// Current topology role string.
    #[inline]
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.raft_role_str(),
            AppContextBackend::Shard { shard, .. } => shard.topology().raft_role,
        }
    }

    /// `true` if this node is currently the leader.
    #[inline]
    #[must_use]
    pub fn is_leader(&self) -> bool {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.is_leader(),
            AppContextBackend::Shard { shard, .. } => shard.topology().is_leader,
        }
    }

    /// `true` if `RaftCp` quorum contact has expired or this node's boot epoch
    /// was quarantined, fencing local tablet reads and writes.
    #[inline]
    #[must_use]
    pub fn quorum_lost(&self) -> bool {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                !engine.control().has_quorum_lease(self.now_ns)
                    || engine.control().is_self_quarantined()
            }
            AppContextBackend::Shard { shard, .. } => shard.topology().is_quorum_lost(self.now_ns),
        }
    }

    /// Current committed topology epoch.
    #[inline]
    #[must_use]
    pub fn topology_epoch(&self) -> u64 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                engine.control().tablet_table().topology_epoch().as_u64()
            }
            AppContextBackend::Shard { shard, .. } => {
                shard.topology().table.topology_epoch().as_u64()
            }
        }
    }

    /// Total number of virtual tablets in the cluster.
    #[inline]
    #[must_use]
    pub fn num_tablets(&self) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                engine.control().tablet_table().num_tablets() as u32
            }
            AppContextBackend::Shard { shard, .. } => shard.topology().table.num_tablets() as u32,
        }
    }

    /// Returns `true` if S3 checkpointing and synchronous `?durable=s3` are enabled.
    #[inline]
    #[must_use]
    pub fn s3_enabled(&self) -> bool {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.config().s3_enabled(),
            AppContextBackend::Shard { shard, .. } => shard.topology().s3_enabled,
        }
    }

    /// Monotonic node timestamp in nanoseconds.
    #[inline]
    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Resolves `node_id`'s private HTTP `ip:app_port` address if known.
    #[inline]
    #[must_use]
    pub fn peer_http_addr(&self, node_id: u32) -> Option<SocketAddr> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.peer_http_addr(node_id),
            AppContextBackend::Shard { shard, .. } => shard.topology().peer_http_addr(node_id),
        }
    }

    /// Computes the virtual tablet ID for logical routing `key`.
    #[inline]
    #[must_use]
    pub fn tablet_for_key(&self, key: &str) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                engine.control().tablet_table().tablet_for_key(key).as_u32()
            }
            AppContextBackend::Shard { shard, .. } => {
                shard.topology().table.tablet_for_key(key).as_u32()
            }
        }
    }

    /// Routes `key` through the committed tablet ownership table and local shard map.
    pub fn route_key(&mut self, key: &str) -> KeyRoute<'_, P> {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                if !engine.control().has_quorum_lease(self.now_ns) {
                    return KeyRoute::Unavailable;
                }
                let local_node = NodeId(engine.node_id());
                let (tid, owner_epoch, rejection, self_quarantined) = {
                    let ctrl = engine.control();
                    let tid = ctrl.tablet_table().tablet_for_key(key);
                    let Some(owner) = ctrl.tablet_owner(tid.as_u32()) else {
                        return KeyRoute::Unavailable;
                    };
                    let rej = ctrl
                        .validate_ownership(tid, owner.epoch, local_node, None)
                        .err();
                    (
                        tid.as_u32(),
                        owner.epoch.as_u64(),
                        rej,
                        ctrl.is_self_quarantined(),
                    )
                };

                if let Some(rej) = rejection {
                    let owner_node = match rej {
                        RouteRejection::NotOwner {
                            owner_hint: Some(h),
                            ..
                        } => Some(h.node.as_u32()),
                        _ => None,
                    };
                    let owner_http_addr = owner_node.and_then(|n| engine.peer_http_addr(n));
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node,
                        owner_http_addr,
                    };
                }

                if self_quarantined {
                    return KeyRoute::Unavailable;
                }

                if engine.is_tablet_hydrating(tid) {
                    return KeyRoute::Hydrating { tablet_id: tid };
                }

                let target_core = engine.core_for_tablet(tid);
                if target_core != 0 {
                    return KeyRoute::OtherCore {
                        target_core,
                        tablet_id: tid,
                    };
                }

                KeyRoute::Local(PartitionHandle {
                    tablet_id: tid,
                    epoch: owner_epoch,
                    backend: PartitionBackend::Engine { engine, actions },
                })
            }
            AppContextBackend::Shard { shard, effects } => {
                if shard.topology().is_quorum_lost(self.now_ns) {
                    return KeyRoute::Unavailable;
                }
                let local_node = NodeId(shard.topology().node_id);
                let tid = shard.topology().table.tablet_for_key(key).as_u32();
                let Some(owner) = shard.topology().owner(tid) else {
                    return KeyRoute::Unavailable;
                };
                let owner_epoch = owner.epoch.as_u64();
                if owner.node != local_node {
                    let owner_http_addr = shard.topology().peer_http_addr(owner.node.as_u32());
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node: Some(owner.node.as_u32()),
                        owner_http_addr,
                    };
                }
                if shard.topology().is_draining(tid) {
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node: None,
                        owner_http_addr: None,
                    };
                }
                if shard.topology().is_hydrating(tid)
                    || shard.store().get_tablet(tid).is_some_and(|t| t.hydrating)
                {
                    return KeyRoute::Hydrating { tablet_id: tid };
                }
                let target_core = shard.core_for_tablet(tid);
                if target_core != shard.shard_id() {
                    return KeyRoute::OtherCore {
                        target_core,
                        tablet_id: tid,
                    };
                }
                KeyRoute::Local(PartitionHandle {
                    tablet_id: tid,
                    epoch: owner_epoch,
                    backend: PartitionBackend::Shard { shard, effects },
                })
            }
        }
    }

    /// Returns either [`AppOutcome::Forward`] or a `409 Conflict` JSON owner hint.
    #[must_use]
    pub fn forward_or_conflict(
        &self,
        req: &AppRequest<'_>,
        tablet_id: u32,
        epoch: u64,
        owner_node: Option<u32>,
        owner_http_addr: Option<SocketAddr>,
    ) -> AppOutcome {
        if !req.forwarded
            && !req.no_forward
            && let (Some(node), Some(addr)) = (owner_node, owner_http_addr)
            && node != self.node_id()
        {
            return AppOutcome::Forward {
                owner_node: node,
                owner_http_addr: addr,
                tablet_id,
                epoch,
            };
        }
        #[derive(Serialize)]
        struct NotOwnerBody {
            error: &'static str,
            tablet: u32,
            owner_node: Option<u32>,
            epoch: u64,
        }
        let body = serde_json::to_vec(&NotOwnerBody {
            error: "not_owner",
            tablet: tablet_id,
            owner_node,
            epoch,
        })
        .unwrap_or_else(|_| b"{\"error\":\"not_owner\"}".to_vec());
        AppOutcome::Respond(AppResponse::json("409 Conflict", body))
    }

    /// Returns all `(tablet_id, epoch)` pairs currently owned and ready on this core.
    #[must_use]
    pub fn owned_active_tablets(&self) -> Vec<(u32, u64)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                let ctrl = engine.control();
                if !ctrl.has_quorum_lease(self.now_ns) || ctrl.is_self_quarantined() {
                    return Vec::new();
                }
                let local_node = NodeId(engine.node_id());
                let mut out = Vec::new();
                for (idx, owner) in ctrl.tablet_table().owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && engine.core_for_tablet(tid) == 0
                        && !ctrl.is_draining(tid)
                        && !engine.is_tablet_hydrating(tid)
                    {
                        out.push((tid, owner.epoch.as_u64()));
                    }
                }
                out
            }
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                if topo.is_quorum_lost(self.now_ns) {
                    return Vec::new();
                }
                let local_node = NodeId(topo.node_id);
                let mut out = Vec::new();
                for (idx, owner) in topo.table.owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && shard.owns_tablet_slot(tid)
                        && !topo.is_draining(tid)
                        && !topo.is_hydrating(tid)
                        && !shard.store().get_tablet(tid).is_some_and(|t| t.hydrating)
                    {
                        out.push((tid, owner.epoch.as_u64()));
                    }
                }
                out
            }
        }
    }

    /// Immutably inspects all active `(tablet_id, epoch, &P)` partitions owned by this core.
    #[must_use]
    pub fn local_partitions(&self) -> Vec<(u32, u64, &P)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                let ctrl = engine.control();
                if !ctrl.has_quorum_lease(self.now_ns) || ctrl.is_self_quarantined() {
                    return Vec::new();
                }
                let local_node = NodeId(engine.node_id());
                let mut out = Vec::new();
                for (idx, owner) in ctrl.tablet_table().owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && engine.core_for_tablet(tid) == 0
                        && let Some(t) = engine.store().get_tablet(tid)
                        && !t.hydrating
                    {
                        out.push((tid, owner.epoch.as_u64(), &t.state));
                    }
                }
                out
            }
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                if topo.is_quorum_lost(self.now_ns) {
                    return Vec::new();
                }
                let local_node = NodeId(topo.node_id);
                let mut out = Vec::new();
                for (idx, owner) in topo.table.owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && shard.owns_tablet_slot(tid)
                        && !topo.is_hydrating(tid)
                        && let Some(t) = shard.store().get_tablet(tid)
                        && !t.hydrating
                    {
                        out.push((tid, owner.epoch.as_u64(), &t.state));
                    }
                }
                out
            }
        }
    }

    /// Opens mutable access to locally owned active `tablet_id` on this core.
    pub fn local_tablet_mut(&mut self, tablet_id: u32) -> Option<PartitionHandle<'_, P>> {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                if engine.core_for_tablet(tablet_id) != 0 {
                    return None;
                }
                let local_node = NodeId(engine.node_id());
                let epoch = {
                    let ctrl = engine.control();
                    if !ctrl.has_quorum_lease(self.now_ns) || ctrl.is_self_quarantined() {
                        return None;
                    }
                    let owner = ctrl.tablet_owner(tablet_id)?;
                    if owner.node != local_node || ctrl.is_draining(tablet_id) {
                        return None;
                    }
                    owner.epoch.as_u64()
                };
                if engine.is_tablet_hydrating(tablet_id) {
                    return None;
                }
                Some(PartitionHandle {
                    tablet_id,
                    epoch,
                    backend: PartitionBackend::Engine { engine, actions },
                })
            }
            AppContextBackend::Shard { shard, effects } => {
                if !shard.owns_tablet_slot(tablet_id) || shard.topology().is_quorum_lost(self.now_ns)
                {
                    return None;
                }
                let epoch = {
                    let topo = shard.topology();
                    let owner = topo.owner(tablet_id)?;
                    if owner.node != NodeId(topo.node_id)
                        || topo.is_draining(tablet_id)
                        || topo.is_hydrating(tablet_id)
                    {
                        return None;
                    }
                    owner.epoch.as_u64()
                };
                if shard
                    .store()
                    .get_tablet(tablet_id)
                    .is_some_and(|t| t.hydrating)
                {
                    return None;
                }
                Some(PartitionHandle {
                    tablet_id,
                    epoch,
                    backend: PartitionBackend::Shard { shard, effects },
                })
            }
        }
    }

    /// Returns `(tablet_id, owner_node, owner_http_addr)` for every virtual tablet.
    #[must_use]
    pub fn all_tablet_owners(&self) -> Vec<(u32, u32, Option<SocketAddr>)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine
                .control()
                .tablet_table()
                .owners()
                .iter()
                .enumerate()
                .map(|(idx, o)| {
                    (
                        idx as u32,
                        o.node.as_u32(),
                        engine.peer_http_addr(o.node.as_u32()),
                    )
                })
                .collect(),
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                topo.table
                    .owners()
                    .iter()
                    .enumerate()
                    .map(|(idx, o)| {
                        (
                            idx as u32,
                            o.node.as_u32(),
                            topo.peer_http_addr(o.node.as_u32()),
                        )
                    })
                    .collect()
            }
        }
    }

    /// Triggers immediate checkpoints for all dirty local tablets across all local cores.
    pub fn trigger_checkpoints(&mut self) -> usize {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                let before = actions.len();
                if engine.config().s3_enabled() {
                    engine.force_s3_checkpoints(self.now_ns, actions);
                }
                actions.len().saturating_sub(before)
            }
            AppContextBackend::Shard { shard, effects } => {
                if !shard.topology().s3_enabled {
                    return 0;
                }
                effects.push(ShardEffect::TriggerAllCheckpoints);
                let local_dirty = shard
                    .store()
                    .iter()
                    .filter(|(_, d)| d.dirty && !d.hydrating)
                    .count();
                local_dirty.max(1)
            }
        }
    }
}

/// Pure `#![no_std]` partitioned application trait hosted unchanged on Tokio,
/// Linux `io_uring` Glommio, Bare-Metal UEFI, and [`crate::partitioned::SimAppCluster`].
pub trait PartitionedApp: Default + fmt::Debug + 'static {
    /// Per-tablet durable state snapshotted to S3 or streamed P2P on failover.
    type Partition: PartitionState;

    /// Short service label reported in telemetry and `GET /` responses.
    fn service_name(&self) -> &'static str {
        "cluster-partitioned-app"
    }

    /// Handles an incoming application-plane HTTP request.
    fn handle_http(
        &mut self,
        req: &AppRequest<'_>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome;

    /// Handles completion of an asynchronous off-control-loop I/O task returned
    /// via [`AppOutcome::DeferAsync`].
    ///
    /// Runs back on the owning shard/engine with fresh [`AppContext`] so the
    /// application can either synthesize an immediate [`AppOutcome::Respond`]
    /// or perform an epoch-fenced follow-up mutation (`PersistThenRespond` /
    /// `DeferDurableS3`) after verifying ownership did not change mid-I/O.
    fn on_async_complete(
        &mut self,
        task: &DeferredAppTask,
        async_result: Result<Vec<u8>, String>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome {
        let _ = (task, ctx);
        match async_result {
            Ok(body) => AppOutcome::Respond(AppResponse::ok_json(body)),
            Err(err) => AppOutcome::Respond(AppResponse::error_json("502 Bad Gateway", &err)),
        }
    }

    /// Optional periodic timer hook invoked on Core 0 (~50 Hz / every 20 ms).
    fn on_tick(&mut self, _now_ms: u64, _ctx: &mut AppContext<'_, Self::Partition>) {}
}

/// Compatibility alias preserving the `MetalApp` name across bare-metal crates.
pub use PartitionedApp as MetalApp;

fn query_param<'a>(raw_path: &'a str, name: &str) -> Option<&'a str> {
    let (_, qs) = raw_path.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v);
        }
    }
    None
}

fn parse_durable_s3(raw_path: &str) -> Result<bool, &'static str> {
    match query_param(raw_path, "durable") {
        None | Some("local") => Ok(false),
        Some("s3") => Ok(true),
        Some(_) => Err("invalid durable mode (expected 'local' or 's3')"),
    }
}

/// Built-in partitioned key-value [`PartitionedApp`] (`GET /`, `GET/PUT/DELETE /kv/<key>`,
/// atomic CAS `PUT /kv/<key>?cas=<expected>`, synchronous S3 write-through `?durable=s3`,
/// set-append `POST /append/<key>`, `POST /checkpoint`) with transparent cross-node forwarding.
#[derive(Clone, Debug, Default)]
pub struct KvApp;

impl PartitionedApp for KvApp {
    type Partition = KvPartition;

    fn service_name(&self) -> &'static str {
        "glommio-metal-cluster"
    }

    fn handle_http(
        &mut self,
        req: &AppRequest<'_>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome {
        if req.method == "GET" && req.path == "/" {
            #[derive(Serialize)]
            struct Endpoints {
                kv: &'static str,
                append: &'static str,
                checkpoint: &'static str,
            }
            #[derive(Serialize)]
            struct KvInfo<'a> {
                service: &'static str,
                cluster: &'a str,
                node_id: u32,
                az: &'a str,
                raft_role: &'static str,
                topology_epoch: u64,
                num_tablets: u32,
                endpoints: Endpoints,
            }
            let body = serde_json::to_vec(&KvInfo {
                service: self.service_name(),
                cluster: ctx.cluster_name(),
                node_id: ctx.node_id(),
                az: ctx.az(),
                raft_role: ctx.raft_role_str(),
                topology_epoch: ctx.topology_epoch(),
                num_tablets: ctx.num_tablets(),
                endpoints: Endpoints {
                    kv: "GET/PUT /kv/<key>[?cas=<expected|__absent__>]",
                    append: "POST /append/<key>",
                    checkpoint: "POST /checkpoint",
                },
            })
            .unwrap_or_else(|_| b"{}".to_vec());
            return AppOutcome::Respond(AppResponse::ok_json(body));
        }

        if req.method == "POST" && req.path == "/checkpoint" {
            #[derive(Serialize)]
            struct CheckpointResp {
                triggered_checkpoints: usize,
            }
            let count = ctx.trigger_checkpoints();
            let body = serde_json::to_vec(&CheckpointResp {
                triggered_checkpoints: count,
            })
            .unwrap_or_else(|_| b"{}".to_vec());
            return AppOutcome::Respond(AppResponse::ok_json(body));
        }

        if let Some(key) = req.path.strip_prefix("/append/") {
            if req.method != "POST" {
                return AppOutcome::Respond(AppResponse::method_not_allowed());
            }
            if key.is_empty() || key.len() > 256 {
                return AppOutcome::Respond(AppResponse::bad_request("invalid key"));
            }
            let Ok(elem) = core::str::from_utf8(req.body) else {
                return AppOutcome::Respond(AppResponse::bad_request("non-utf8 element"));
            };
            if elem.is_empty() || elem.contains(',') || elem.contains('\n') || elem.contains('\r') {
                return AppOutcome::Respond(AppResponse::bad_request("invalid element"));
            }
            let node_id = ctx.node_id();
            return match ctx.route_key(key) {
                KeyRoute::Unavailable => {
                    if ctx.quorum_lost() {
                        AppOutcome::Respond(AppResponse::json(
                            "503 Service Unavailable",
                            b"{\"error\":\"quorum_lost\"}".to_vec(),
                        ))
                    } else {
                        AppOutcome::Respond(AppResponse::service_unavailable(
                            "topology unavailable",
                        ))
                    }
                }
                KeyRoute::Hydrating { tablet_id } => {
                    #[derive(Serialize)]
                    struct HydratingBody {
                        error: &'static str,
                        tablet: u32,
                    }
                    let body = serde_json::to_vec(&HydratingBody {
                        error: "hydrating",
                        tablet: tablet_id,
                    })
                    .unwrap_or_else(|_| b"{\"error\":\"hydrating\"}".to_vec());
                    AppOutcome::Respond(AppResponse::json("503 Service Unavailable", body))
                }
                KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => AppOutcome::ForwardLocalCore {
                    target_core,
                    tablet_id,
                },
                KeyRoute::Remote {
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                } => ctx.forward_or_conflict(
                    req,
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                ),
                KeyRoute::Local(mut part) => {
                    let durable_s3 = match parse_durable_s3(req.raw_path) {
                        Ok(v) => v,
                        Err(msg) => return AppOutcome::Respond(AppResponse::bad_request(msg)),
                    };
                    let tid = part.tablet_id();
                    let epoch = part.epoch();
                    let next_val = match part.state().and_then(|kv| kv.get(key)) {
                        Some(prev) if !prev.is_empty() => {
                            let mut v = Vec::with_capacity(prev.len() + 1 + req.body.len());
                            v.extend_from_slice(prev);
                            v.push(b',');
                            v.extend_from_slice(req.body);
                            v
                        }
                        _ => req.body.to_vec(),
                    };
                    let count = next_val.iter().filter(|&&b| b == b',').count() + 1;
                    let wal_payload = KvPartition::encode_wal_put(key, &next_val);
                    #[derive(Serialize)]
                    struct AppendResp {
                        ok: bool,
                        count: usize,
                        node: u32,
                        tablet: u32,
                        epoch: u64,
                        lsn: u64,
                    }
                    if durable_s3 {
                        match part.stage_durable_s3_write(wal_payload) {
                            Ok((durable_write_id, lsn)) => {
                                let body = serde_json::to_vec(&AppendResp {
                                    ok: true,
                                    count,
                                    node: node_id,
                                    tablet: tid,
                                    epoch,
                                    lsn,
                                })
                                .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    tablet_id: tid,
                                    epoch,
                                    lsn,
                                    response: AppResponse::ok_json(body),
                                }
                            }
                            Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                "503 Service Unavailable",
                                err,
                            )),
                        }
                    } else {
                        match part.stage_wal_write(wal_payload) {
                            Ok(lsn) => {
                                let body = serde_json::to_vec(&AppendResp {
                                    ok: true,
                                    count,
                                    node: node_id,
                                    tablet: tid,
                                    epoch,
                                    lsn,
                                })
                                .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                AppOutcome::PersistThenRespond {
                                    tablet_id: tid,
                                    epoch,
                                    lsn,
                                    response: AppResponse::ok_json(body),
                                }
                            }
                            Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                "503 Service Unavailable",
                                err,
                            )),
                        }
                    }
                }
            };
        }

        if let Some(key) = req.path.strip_prefix("/kv/") {
            if key.is_empty() || key.len() > 256 {
                return AppOutcome::Respond(AppResponse::bad_request("invalid key"));
            }
            let node_id = ctx.node_id();
            match ctx.route_key(key) {
                KeyRoute::Unavailable => {
                    if ctx.quorum_lost() {
                        return AppOutcome::Respond(AppResponse::json(
                            "503 Service Unavailable",
                            b"{\"error\":\"quorum_lost\"}".to_vec(),
                        ));
                    }
                    return AppOutcome::Respond(AppResponse::service_unavailable(
                        "topology unavailable",
                    ));
                }
                KeyRoute::Hydrating { tablet_id } => {
                    #[derive(Serialize)]
                    struct HydratingBody {
                        error: &'static str,
                        tablet: u32,
                    }
                    let body = serde_json::to_vec(&HydratingBody {
                        error: "hydrating",
                        tablet: tablet_id,
                    })
                    .unwrap_or_else(|_| b"{\"error\":\"hydrating\"}".to_vec());
                    return AppOutcome::Respond(AppResponse::json("503 Service Unavailable", body));
                }
                KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => {
                    return AppOutcome::ForwardLocalCore {
                        target_core,
                        tablet_id,
                    };
                }
                KeyRoute::Remote {
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                } => {
                    return ctx.forward_or_conflict(
                        req,
                        tablet_id,
                        epoch,
                        owner_node,
                        owner_http_addr,
                    );
                }
                KeyRoute::Local(mut part) => {
                    let tid = part.tablet_id();
                    let epoch = part.epoch();
                    return match req.method {
                        "GET" => match part.state().and_then(|kv| kv.get(key)) {
                            Some(val) => AppOutcome::Respond(AppResponse::ok_bytes(val.to_vec())),
                            None => {
                                #[derive(Serialize)]
                                struct MissingBody {
                                    error: &'static str,
                                    tablet: u32,
                                    node: u32,
                                }
                                let body = serde_json::to_vec(&MissingBody {
                                    error: "not_found",
                                    tablet: tid,
                                    node: node_id,
                                })
                                .unwrap_or_else(|_| b"{\"error\":\"not_found\"}".to_vec());
                                AppOutcome::Respond(AppResponse::json("404 Not Found", body))
                            }
                        },
                        "PUT" | "POST" => {
                            let durable_s3 = match parse_durable_s3(req.raw_path) {
                                Ok(v) => v,
                                Err(msg) => {
                                    return AppOutcome::Respond(AppResponse::bad_request(msg));
                                }
                            };
                            if let Some(expected_param) = query_param(req.raw_path, "cas") {
                                let expected: Option<&[u8]> = if expected_param == "__absent__" {
                                    None
                                } else {
                                    Some(expected_param.as_bytes())
                                };
                                let current = part.state().and_then(|kv| kv.get(key));
                                if current != expected {
                                    #[derive(Serialize)]
                                    struct CasMismatchResp {
                                        ok: bool,
                                        error: &'static str,
                                        node: u32,
                                        tablet: u32,
                                        epoch: u64,
                                    }
                                    let body = serde_json::to_vec(&CasMismatchResp {
                                        ok: false,
                                        error: "cas_mismatch",
                                        node: node_id,
                                        tablet: tid,
                                        epoch,
                                    })
                                    .unwrap_or_else(|_| {
                                        b"{\"ok\":false,\"error\":\"cas_mismatch\"}".to_vec()
                                    });
                                    return AppOutcome::Respond(AppResponse::json(
                                        "412 Precondition Failed",
                                        body,
                                    ));
                                }
                            }
                            let wal_payload = KvPartition::encode_wal_put(key, req.body);
                            #[derive(Serialize)]
                            struct PutResp {
                                ok: bool,
                                node: u32,
                                tablet: u32,
                                epoch: u64,
                                lsn: u64,
                            }
                            if durable_s3 {
                                match part.stage_durable_s3_write(wal_payload) {
                                    Ok((durable_write_id, lsn)) => {
                                        let body = serde_json::to_vec(&PutResp {
                                            ok: true,
                                            node: node_id,
                                            tablet: tid,
                                            epoch,
                                            lsn,
                                        })
                                        .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                        AppOutcome::DeferDurableS3 {
                                            durable_write_id,
                                            tablet_id: tid,
                                            epoch,
                                            lsn,
                                            response: AppResponse::ok_json(body),
                                        }
                                    }
                                    Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                        "503 Service Unavailable",
                                        err,
                                    )),
                                }
                            } else {
                                match part.stage_wal_write(wal_payload) {
                                    Ok(lsn) => {
                                        let body = serde_json::to_vec(&PutResp {
                                            ok: true,
                                            node: node_id,
                                            tablet: tid,
                                            epoch,
                                            lsn,
                                        })
                                        .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                        AppOutcome::PersistThenRespond {
                                            tablet_id: tid,
                                            epoch,
                                            lsn,
                                            response: AppResponse::ok_json(body),
                                        }
                                    }
                                    Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                        "503 Service Unavailable",
                                        err,
                                    )),
                                }
                            }
                        }
                        "DELETE" => {
                            let durable_s3 = match parse_durable_s3(req.raw_path) {
                                Ok(v) => v,
                                Err(msg) => {
                                    return AppOutcome::Respond(AppResponse::bad_request(msg));
                                }
                            };
                            let wal_payload = KvPartition::encode_wal_remove(key);
                            #[derive(Serialize)]
                            struct DelResp {
                                ok: bool,
                                deleted: bool,
                                node: u32,
                                tablet: u32,
                                epoch: u64,
                                lsn: u64,
                            }
                            let existed = part.state().and_then(|kv| kv.get(key)).is_some();
                            if durable_s3 {
                                match part.stage_durable_s3_write(wal_payload) {
                                    Ok((durable_write_id, lsn)) => {
                                        let body = serde_json::to_vec(&DelResp {
                                            ok: true,
                                            deleted: existed,
                                            node: node_id,
                                            tablet: tid,
                                            epoch,
                                            lsn,
                                        })
                                        .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                        AppOutcome::DeferDurableS3 {
                                            durable_write_id,
                                            tablet_id: tid,
                                            epoch,
                                            lsn,
                                            response: AppResponse::ok_json(body),
                                        }
                                    }
                                    Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                        "503 Service Unavailable",
                                        err,
                                    )),
                                }
                            } else {
                                match part.stage_wal_write(wal_payload) {
                                    Ok(lsn) => {
                                        let body = serde_json::to_vec(&DelResp {
                                            ok: true,
                                            deleted: existed,
                                            node: node_id,
                                            tablet: tid,
                                            epoch,
                                            lsn,
                                        })
                                        .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
                                        AppOutcome::PersistThenRespond {
                                            tablet_id: tid,
                                            epoch,
                                            lsn,
                                            response: AppResponse::ok_json(body),
                                        }
                                    }
                                    Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                        "503 Service Unavailable",
                                        err,
                                    )),
                                }
                            }
                        }
                        _ => AppOutcome::Respond(AppResponse::method_not_allowed()),
                    };
                }
            }
        }

        AppOutcome::Respond(AppResponse::not_found("not_found"))
    }
}
