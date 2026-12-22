//! Actor-free partitioned application layer (`feature = "partitioned"`) built
//! directly on top of [`crate::control::ClusterControlPlane`].
//!
//! Provides [`PartitionState`], [`PartitionedApp`] (aliased as [`MetalApp`] for
//! seamless bare-metal compatibility), [`TabletStore`], lock-free multi-core
//! [`LocalShardEngine`], [`ClusterEngine`], and the deterministic in-memory
//! simulator [`SimAppCluster`].

pub mod app;
pub mod engine;
pub mod shard;
pub mod sim;
pub mod tablet_store;

pub use self::{
    app::{
        AppContext, AppOutcome, AppRequest, AppResponse, KeyRoute, KvApp, MetalApp,
        PartitionHandle, PartitionedApp,
    },
    engine::{AppHttpResponse, ClusterAction, ClusterEngine},
    shard::{LocalShardEngine, RemoteShardTabletMeta, ShardEffect, ShardTopologySnapshot},
    sim::SimAppCluster,
    tablet_store::{
        KvPartition, PartitionState, TabletData, TabletStore, tablet_snapshot_key,
        tablet_snapshot_prefix,
    },
};
