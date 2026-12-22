//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` composable
//! cluster control plane, Ops policy framework, transport-agnostic SWIM/Raft/SBR
//! and migration orchestration, 1-port priority mux framing, pluggable state
//! handoff, and optional actor-free partitioned application engine (`partitioned`).
//!
//! Designed so **both** `actor-core::cluster` (actor systems) and actor-free
//! partitioned services (`PartitionedApp` / `MetalApp`) run over the exact same
//! consensus, membership, handoff, observability, and Ops-selected transports
//! across Tokio, Linux `io_uring` Glommio, and Bare-Metal UEFI.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod async_driver;
pub mod control;
pub mod discovery;
pub mod handoff;
#[cfg(feature = "partitioned")]
pub mod partitioned;
pub mod peer;
pub mod policy;
pub mod state_machine;
pub mod transport;
pub mod wire;

pub use crate::{
    async_driver::{ControlPlaneDriver, DriverError, SharedTopologyHandle},
    control::{ClusterControlPlane, ControlAction, ControlError, NodeRuntimeInfo},
    discovery::{
        ClusterBootConfig, DEFAULT_APP_PORT, DEFAULT_MUX_PORT, DEFAULT_NUM_TABLETS,
        DEFAULT_RAFT_PORT, DEFAULT_SEED_DISCOVERY_INTERVAL, DEFAULT_SWIM_PORT, DiscoveryError,
        MAX_DISCOVERED_SEEDS, SeedDirectory, SeedDiscovery, SeedPeer, SharedSeedDiscovery,
        StaticSeedDiscovery, parse_seed_peer, resolve_advertise_addr,
    },
    handoff::{
        HandoffArtifact, HandoffSource, InMemoryRaftPersistence, PersistenceError,
        RaftStatePersistence, TabletLifecycleAction,
    },
    peer::{
        EndpointRole, MAX_PEER_ENDPOINTS, MAX_PEER_LABEL_BYTES, MAX_PEER_LABELS,
        MAX_PEER_ZONE_BYTES, NodeEpoch, NodeId, PeerCapabilities, PeerDescriptor, PeerMeta,
        RouteEpoch, RouteRejection, ShardId, TabletId, TabletOwner, TabletTable,
    },
    policy::{
        AdminPolicy, ClusterPolicy, ClusterProfile, HandoffPolicy, HandoffStrategy, IpCidr,
        IpFamilyPolicy, PlacementPolicy, PolicyHook, PolicyViolation, SbrPolicy, SecurityPolicy,
        SharedPolicyHook, TopologyMode, TopologyPolicy, TransportPolicy,
    },
    state_machine::TopologyRaftSm,
    transport::{
        ControlChannel, ControlEnvelope, ControlTransport, DataForwardTransport, InboundControl,
        TransportCapabilities, TransportError,
    },
    wire::{
        HandoffWireMsg, MAX_HANDOFF_CHUNK_BYTES, MUX_FLAG_CRC32C, MUX_FLAG_PRIORITY,
        MUX_HEADER_LEN, MUX_MAGIC, MuxDecodeError, MuxFrame, MuxFrameDecoder, MuxOutboundQueue,
        RaftWireMsg, SwimWireMsg, decode_handoff_msg, decode_persistent_state, decode_raft_msg,
        decode_swim_msg, encode_handoff_msg, encode_mux_frame, encode_persistent_state,
        encode_raft_msg, encode_swim_msg, encode_swim_msg_v2,
    },
};
pub use glommio_cluster_inspect;

#[cfg(feature = "partitioned")]
pub use crate::partitioned::{
    AppContext, AppHttpResponse, AppOutcome, AppRequest, AppResponse, ClusterAction, ClusterEngine,
    KeyRoute, KvApp, KvPartition, LocalShardEngine, MetalApp, PartitionHandle, PartitionState,
    PartitionedApp, RemoteShardTabletMeta, ShardEffect, ShardTopologySnapshot, SimAppCluster,
    TabletData, TabletStore, tablet_snapshot_key, tablet_snapshot_prefix,
};
