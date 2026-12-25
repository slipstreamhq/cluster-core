//! Actor-free partitioned application layer (`feature = "partitioned"`) built
//! directly on top of [`crate::control::ClusterControlPlane`].
//!
//! Provides [`PartitionState`], [`PartitionedApp`] (aliased as [`MetalApp`] for
//! seamless bare-metal compatibility), [`TabletStore`], lock-free multi-core
//! [`LocalShardEngine`], [`ClusterEngine`], and the deterministic in-memory
//! simulator [`SimAppCluster`].

pub mod app;
pub mod engine;
#[cfg(feature = "std")]
pub mod host_wal;
pub mod linearizability;
pub mod shard;
pub mod sim;
pub mod tablet_store;

#[cfg(feature = "std")]
pub use self::host_wal::{LocalWalStore, RecoveredLocalWal};
pub use self::{
    app::{
        AppContext, AppOutcome, AppRequest, AppResponse, DeferredAppTask, KeyRoute, KvApp,
        MetalApp, PartitionHandle, PartitionedApp, encode_forwarded_request_head, http_status_line,
    },
    engine::{AppHttpResponse, ClusterAction, ClusterEngine, DurableS3Completion},
    linearizability::{
        ClusterSafetyViolation, KvOp, KvOpKind, KvOutcome, LinearizabilityError,
        LinearizabilityHistory, SetHistory, SetOp, SetOpKind, SetOutcome,
    },
    shard::{LocalShardEngine, RemoteShardTabletMeta, ShardEffect, ShardTopologySnapshot},
    sim::{SimAppCluster, SimFaultConfig},
    tablet_store::{
        KvPartition, PartitionState, TabletData, TabletStore, TabletWalRecord,
        decode_tablet_wal_body, encode_tablet_wal_body, parse_snapshot_key_epoch,
        tablet_snapshot_key, tablet_snapshot_prefix,
    },
};
