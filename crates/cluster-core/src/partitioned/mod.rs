//! Actor-free partitioned application layer (`feature = "partitioned"`) built
//! directly on top of [`crate::control::ClusterControlPlane`].
//!
//! Provides [`PartitionState`], [`PartitionedApp`] (aliased as [`MetalApp`] for
//! seamless bare-metal compatibility), [`TabletStore`], lock-free multi-core
//! [`LocalShardEngine`], [`ClusterEngine`], and the deterministic in-memory
//! simulator [`SimAppCluster`].

pub mod app;
pub mod engine;
pub mod linearizability;
pub mod shard;
pub mod sim;
pub mod tablet_store;

pub use self::{
    app::{
        AppContext, AppOutcome, AppRequest, AppResponse, KeyRoute, KvApp, MetalApp,
        PartitionHandle, PartitionedApp,
    },
    engine::{AppHttpResponse, ClusterAction, ClusterEngine},
    linearizability::{
        ClusterSafetyViolation, KvOp, KvOpKind, KvOutcome, LinearizabilityError,
        LinearizabilityHistory, SetHistory, SetOp, SetOpKind, SetOutcome,
    },
    shard::{LocalShardEngine, RemoteShardTabletMeta, ShardEffect, ShardTopologySnapshot},
    sim::{SimAppCluster, SimFaultConfig},
    tablet_store::{
        KvPartition, PartitionState, TabletData, TabletStore, parse_snapshot_key_epoch,
        tablet_snapshot_key, tablet_snapshot_prefix,
    },
};
