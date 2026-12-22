//! Pluggable tablet state handoff ([`TabletLifecycleAction`], [`HandoffArtifact`])
//! and durable Raft state persistence ([`RaftStatePersistence`], [`InMemoryRaftPersistence`]).

use alloc::{boxed::Box, string::String, vec::Vec};
use core::{fmt, future::Future, net::SocketAddr, pin::Pin};

use spin::Mutex;

use crate::peer::{NodeId, RouteEpoch, ShardId, TabletId};

/// Abstract tablet-ownership lifecycle action emitted by [`crate::control::ClusterControlPlane`]
/// and handled by either `actor-core::cluster` (`ClusteredShardRegion`) or
/// `cluster-core::partitioned` (`TabletStore`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabletLifecycleAction {
    /// Phase 1 migration drain started: outgoing owner must fence writes and
    /// flush/stream tablet state according to [`crate::policy::HandoffPolicy`],
    /// then report completion via `on_handoff_complete`.
    BeginDrain {
        /// Virtual tablet being drained.
        tablet: TabletId,
        /// Exact Phase 1 fencing epoch.
        drain_epoch: RouteEpoch,
        /// Destination owner node.
        to_node: NodeId,
        /// Destination local shard on `to_node`.
        to_shard: ShardId,
        /// Resolved destination peer address (when known, used by P2P direct streaming).
        to_addr: Option<SocketAddr>,
    },
    /// Tablet ownership committed onto this node: activate locally after
    /// hydrating state from `source` (if needed by the active handoff policy).
    Activate {
        /// Virtual tablet newly owned by this node.
        tablet: TabletId,
        /// Committed ownership epoch.
        epoch: RouteEpoch,
        /// Local shard hosting this tablet.
        shard: ShardId,
        /// Optional hydration artifact (S3 prefix or already-received P2P snapshot bytes).
        source: HandoffSource,
    },
    /// Tablet migration completed onto another node: drop local in-memory state.
    DropLocal {
        /// Virtual tablet no longer owned by this node.
        tablet: TabletId,
    },
    /// Periodic durability checkpoint requested for a locally owned tablet
    /// (emitted under `S3Checkpoint` or `Hybrid` handoff policies).
    PeriodicCheckpoint {
        /// Virtual tablet to checkpoint.
        tablet: TabletId,
        /// Current committed ownership epoch.
        epoch: RouteEpoch,
    },
}

/// Source hint telling the incoming owner how to hydrate a newly activated tablet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffSource {
    /// Hydrate from the latest checkpoint under an S3/object-store key prefix.
    S3Prefix(String),
    /// State was already streamed directly peer-to-peer and reassembled.
    DirectBytes(Vec<u8>),
    /// Stateless / external DB handoff: activate immediately with no snapshot load.
    Stateless,
}

/// Proof returned to [`crate::control::ClusterControlPlane::on_handoff_complete`]
/// after a Phase 1 drain finishes flushing or streaming tablet state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffArtifact {
    /// S3 snapshot object key written before drain completion.
    S3Key(String),
    /// Direct peer-to-peer transfer completed (with total bytes & CRC32C).
    DirectStreamed {
        /// Total snapshot bytes transferred.
        bytes: u64,
        /// CRC32C checksum verified by the receiver.
        crc32c: u32,
    },
    /// Stateless drain completed immediately.
    Stateless,
}

impl HandoffArtifact {
    /// Returns the compact string token carried inside `DrainComplete` wire messages.
    #[must_use]
    pub fn as_wire_token(&self) -> String {
        match self {
            Self::S3Key(k) => k.clone(),
            Self::DirectStreamed { bytes, crc32c } => {
                alloc::format!("p2p:{bytes}:{crc32c:08x}")
            }
            Self::Stateless => String::from("stateless"),
        }
    }
}

/// Error returned by [`RaftStatePersistence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistenceError(pub String);

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "raft persistence error: {}", self.0)
    }
}

impl core::error::Error for PersistenceError {}

/// Boxed `!Send` future returned by [`RaftStatePersistence::load`].
pub type LoadStateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, PersistenceError>> + 'a>>;

/// Boxed `!Send` future returned by [`RaftStatePersistence::persist`].
pub type PersistStateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), PersistenceError>> + 'a>>;

/// Pluggable durable storage seam for serialized CRC32C Raft `PersistentState`
/// (`current_term`, `voted_for`, log entries, and compacted snapshots).
///
/// Futures are `!Send` so Linux `io_uring`, Tokio `LocalSet`, and bare-metal
/// NVMe WAL drivers can implement this trait with zero overhead.
pub trait RaftStatePersistence: fmt::Debug {
    /// Returns `true` if writes are backed by durable non-volatile storage
    /// (checked against [`crate::policy::HandoffPolicy::require_durable_raft_wal`]).
    fn is_durable(&self) -> bool;

    /// Loads the latest persisted CRC32C Raft state bytes, returning `Ok(None)` on fresh boot.
    fn load<'a>(&'a self) -> LoadStateFuture<'a>;

    /// Atomically persists encoded Raft state bytes BEFORE subsequent Raft RPCs are sent.
    fn persist<'a>(&'a self, bytes: Vec<u8>) -> PersistStateFuture<'a>;
}

/// Ephemeral in-memory [`RaftStatePersistence`] for tests and non-durable dev clusters.
#[derive(Default)]
pub struct InMemoryRaftPersistence {
    state: Mutex<Option<Vec<u8>>>,
}

impl fmt::Debug for InMemoryRaftPersistence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self.state.lock().as_ref().map_or(0, Vec::len);
        f.debug_struct("InMemoryRaftPersistence")
            .field("bytes", &len)
            .finish()
    }
}

impl InMemoryRaftPersistence {
    /// Creates an empty in-memory persistence store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }

    /// Returns a cloned snapshot of the currently stored bytes.
    #[must_use]
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        self.state.lock().clone()
    }
}

impl RaftStatePersistence for InMemoryRaftPersistence {
    fn is_durable(&self) -> bool {
        false
    }

    fn load<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, PersistenceError>> + 'a>> {
        let bytes = self.state.lock().clone();
        Box::pin(async move { Ok(bytes) })
    }

    fn persist<'a>(
        &'a self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), PersistenceError>> + 'a>> {
        *self.state.lock() = Some(bytes);
        Box::pin(async move { Ok(()) })
    }
}
