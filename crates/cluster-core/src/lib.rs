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
#[cfg(feature = "quic")]
pub mod quic_mux;
pub mod state_machine;
#[cfg(feature = "tls")]
pub mod tls_config;
pub mod transport;
pub mod wire;

pub use crate::{
    async_driver::{ControlPlaneDriver, DriverError, SharedTopologyHandle},
    control::{ClusterControlPlane, ControlAction, ControlError, NodeRuntimeInfo},
    discovery::{
        BootTransportMode, BootstrapStepOutcome, ClusterBootConfig, DEFAULT_APP_PORT,
        DEFAULT_MEMBERSHIP_TTL, DEFAULT_MUX_PORT, DEFAULT_NUM_TABLETS, DEFAULT_RAFT_PORT,
        DEFAULT_S3_SNAPSHOT_RETENTION, DEFAULT_SEED_DISCOVERY_INTERVAL, DEFAULT_SWIM_PORT,
        DiscoveryError, DiscoveryObject, DiscoveryObjectStore, DiscoveryStoreError,
        MAX_DISCOVERED_SEEDS, MAX_TLS_MATERIAL_BYTES, MembershipManifestEntry, S3DiscoveryConfig,
        S3DiscoveryOrchestrator, SeedDirectory, SeedDiscovery, SeedPeer, SharedSeedDiscovery,
        StaticSeedDiscovery, TlsBootMaterial, bootstrap_lock_key, decode_base64_bounded,
        decode_bootstrap_record, decode_membership_entry, encode_bootstrap_record,
        encode_membership_entry, filter_live_seed_peers, gc_obsolete_snapshots,
        hydrate_latest_snapshot, membership_object_key, membership_prefix, parse_seed_peer,
        resolve_advertise_addr, select_bootstrap_voters, select_obsolete_snapshot_keys,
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
        IpFamilyPolicy, PeerAddrFilter, PlacementPolicy, PolicyHook, PolicyViolation, SbrPolicy,
        SecurityPolicy, SharedPolicyHook, TopologyMode, TopologyPolicy, TransportPolicy,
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
pub use dst_sim;

#[cfg(feature = "partitioned")]
pub use crate::partitioned::{
    AppContext, AppHttpResponse, AppOutcome, AppRequest, AppResponse, ClusterAction, ClusterEngine,
    ClusterSafetyViolation, DeferredAppTask, DurableS3Completion, KeyRoute, KvApp, KvOp, KvOpKind, KvOutcome, KvPartition,
    LinearizabilityError, LinearizabilityHistory, LocalShardEngine, MetalApp, PartitionHandle,
    PartitionState, PartitionedApp, RemoteShardTabletMeta, SetHistory, SetOp, SetOpKind,
    SetOutcome, ShardEffect, ShardTopologySnapshot, SimAppCluster, SimFaultConfig, TabletData,
    TabletStore, TabletWalRecord, decode_tablet_wal_body, encode_forwarded_request_head,
    encode_tablet_wal_body, http_status_line, parse_snapshot_key_epoch, tablet_snapshot_key,
    tablet_snapshot_prefix,
};
#[cfg(all(feature = "std", feature = "partitioned"))]
pub use crate::partitioned::{LocalWalStore, RecoveredLocalWal};
#[cfg(feature = "quic")]
pub use crate::quic_mux::{ClusterQuicConfig, QuicMuxEngine, default_quic_transport_config};
#[cfg(feature = "tls")]
pub use crate::tls_config::{ClusterTlsConfig, DEFAULT_CLUSTER_MUX_ALPN, parse_pem_certs};
