//! Declarative, fail-closed Ops policies ([`ClusterPolicy`], [`ClusterProfile`],
//! [`TransportPolicy`], [`SecurityPolicy`], [`TopologyPolicy`], [`HandoffPolicy`],
//! [`AdminPolicy`]) plus the extensible [`PolicyHook`] trait so platform and Ops
//! teams can enforce firewall, encryption, CIDR, quorum, placement, and handoff
//! rules without modifying application or consensus code.

use alloc::{collections::BTreeSet, format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::AdminConfig;
use serde::{Deserialize, Serialize};

use crate::{
    peer::{NodeId, PeerDescriptor},
    transport::TransportCapabilities,
};

/// IPv4 or IPv6 CIDR prefix used by [`SecurityPolicy::allowed_peer_cidrs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpCidr {
    /// Network base address.
    pub network: IpAddr,
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

impl IpCidr {
    /// Creates an IPv4 CIDR block, returning `None` if `prefix_len > 32`.
    #[must_use]
    pub const fn v4(network: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        Some(Self {
            network: IpAddr::V4(network),
            prefix_len,
        })
    }

    /// Creates an IPv6 CIDR block, returning `None` if `prefix_len > 128`.
    #[must_use]
    pub const fn v6(network: Ipv6Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        Some(Self {
            network: IpAddr::V6(network),
            prefix_len,
        })
    }

    /// Parses `"10.0.0.0/16"` or `"fd00::/48"`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (addr_str, len_str) = s.trim().split_once('/')?;
        let prefix_len = len_str.trim().parse::<u8>().ok()?;
        let network = addr_str.trim().parse::<IpAddr>().ok()?;
        match network {
            IpAddr::V4(v4) => Self::v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::v6(v6, prefix_len),
        }
    }

    /// Returns `true` if `ip` belongs to this CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 32u32.saturating_sub(u32::from(self.prefix_len));
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 128u32.saturating_sub(u32::from(self.prefix_len));
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Permitted IP address family policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpFamilyPolicy {
    /// Permit both IPv4 and IPv6 peers.
    #[default]
    DualStack,
    /// Permit IPv4 peers only.
    Ipv4Only,
    /// Permit IPv6 peers only.
    Ipv6Only,
}

impl IpFamilyPolicy {
    /// Returns `true` if `ip` satisfies this address family policy.
    #[inline]
    #[must_use]
    pub const fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::DualStack => true,
            Self::Ipv4Only => ip.is_ipv4(),
            Self::Ipv6Only => ip.is_ipv6(),
        }
    }
}

/// Ops transport and firewall policy validated fail-closed at node startup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportPolicy {
    /// Allow UDP control datagrams (`false` for TCP/mTLS-only firewalls).
    pub allow_udp: bool,
    /// Allow unencrypted TCP/HTTP cluster links (`false` for zero-trust networks).
    pub allow_plaintext: bool,
    /// Require a single multiplexed listening port carrying control + data.
    pub require_single_port: bool,
    /// Permitted IP address family.
    pub ip_family: IpFamilyPolicy,
    /// Hard anti-OOM ceiling on any single inbound/outbound wire frame (bytes).
    pub max_frame_bytes: usize,
    /// Percentage of outbound mux queue capacity reserved strictly for
    /// SWIM/Raft control frames so bulk transfers never starve heartbeats.
    pub control_priority_reserved_pct: u8,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self {
            allow_udp: true,
            allow_plaintext: true,
            require_single_port: false,
            ip_family: IpFamilyPolicy::DualStack,
            max_frame_bytes: 4 * 1024 * 1024,
            control_priority_reserved_pct: 25,
        }
    }
}

/// Ops security, peer admission, and integrity policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicy {
    /// Reject any unencrypted transport at startup.
    pub require_encryption: bool,
    /// Require mutual TLS (mTLS) client certificate verification.
    pub require_mutual_tls: bool,
    /// When non-empty, fail-closed CIDR allowlist for inbound peer traffic.
    pub allowed_peer_cidrs: Vec<IpCidr>,
    /// Require CRC32C frame integrity checks on wire codecs.
    pub require_crc32c: bool,
    /// Optional expected peer label `(key, value)` required for peer admission
    /// (for example `("env", "prod")` or `("tenant", "payments")`).
    pub required_peer_label: Option<(String, String)>,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            require_encryption: false,
            require_mutual_tls: false,
            allowed_peer_cidrs: Vec::new(),
            require_crc32c: true,
            required_peer_label: None,
        }
    }
}

/// Autonomous Split-Brain Resolver (SBR) policy evaluated by the Raft leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SbrPolicy {
    /// Manual control only: operators trigger quarantine/register/rebalance explicitly.
    Disabled,
    /// Quorum-backed Split-Brain Resolver: the elected Raft majority leader
    /// autonomously quarantines peers unreachable for `stable_after`, and
    /// optionally auto-registers newly discovered `Alive` peers and rebalances.
    QuorumKeepMajority {
        /// Minimum continuous duration a peer must remain unreachable before quarantine.
        stable_after: Duration,
        /// Automatically run two-phase migrations when placement is imbalanced.
        auto_rebalance: bool,
        /// Automatically propose `RegisterNode` for newly discovered `Alive` peers.
        auto_register_members: bool,
    },
    /// Static minimum-quorum SBR: only auto-quarantine when at least `min_quorum`
    /// peers remain stably `Alive` in the leader's partition.
    StaticQuorum {
        /// Minimum alive peers (including self) required to fence unreachable nodes.
        min_quorum: usize,
        /// Minimum continuous duration a peer must remain unreachable before quarantine.
        stable_after: Duration,
        /// Automatically run two-phase migrations when placement is imbalanced.
        auto_rebalance: bool,
    },
}

impl Default for SbrPolicy {
    fn default() -> Self {
        Self::QuorumKeepMajority {
            stable_after: Duration::from_millis(2_500),
            auto_rebalance: true,
            auto_register_members: true,
        }
    }
}

/// Cluster topology consensus paradigm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyMode {
    /// Strong single-writer CP consensus via symmetric Raft + `TopologyRaftSm`.
    RaftCp {
        /// Autonomous Split-Brain Resolver policy.
        sbr: SbrPolicy,
    },
    /// Consensus-free AP consistent-hash gossip ring reacting directly to SWIM.
    GossipAp,
    /// Fixed standalone or static table with zero distributed consensus traffic.
    StaticStandalone,
}

impl Default for TopologyMode {
    fn default() -> Self {
        Self::RaftCp {
            sbr: SbrPolicy::default(),
        }
    }
}

/// Failure-domain / rack / availability-zone tablet placement policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlacementPolicy {
    /// Balance tablets evenly across all active `(node, shard)` slots.
    #[default]
    Balanced,
    /// Spread tablets evenly across distinct availability zones (`PeerDescriptor::zone`)
    /// first, then balance slots within each zone.
    ZoneSpread,
    /// Pin all tablet ownership strictly to nodes inside the listed zones.
    PinZones(Vec<String>),
}

/// Topology consensus, placement, and migration blast-radius policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyPolicy {
    /// Consensus mode (`RaftCp`, `GossipAp`, or `StaticStandalone`).
    pub mode: TopologyMode,
    /// Tablet placement / failure-domain spreading strategy.
    pub placement: PlacementPolicy,
    /// Maximum simultaneous Phase 1 tablet migrations in flight across the cluster.
    pub max_concurrent_migrations: usize,
    /// Grace window before unreachable nodes are quarantined (used when SBR enabled).
    pub quarantine_grace: Duration,
    /// Raft log compaction threshold (number of applied entries before snapshot).
    pub raft_compact_threshold: usize,
    /// Retry interval for stalled Phase 1 drain completion.
    pub drain_retry_interval: Duration,
}

impl Default for TopologyPolicy {
    fn default() -> Self {
        Self {
            mode: TopologyMode::default(),
            placement: PlacementPolicy::Balanced,
            max_concurrent_migrations: 2,
            quarantine_grace: Duration::from_millis(2_500),
            raft_compact_threshold: 24,
            drain_retry_interval: Duration::from_millis(1_500),
        }
    }
}

/// Tablet state handoff and durability strategy during failover and rebalancing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandoffStrategy {
    /// Disaggregated object-store (S3/R2/MinIO) periodic checkpoints + cold hydration.
    S3Checkpoint {
        /// Periodic checkpoint interval for dirty tablets.
        checkpoint_interval: Duration,
    },
    /// Direct peer-to-peer chunked CRC32C tablet streaming over `ControlChannel::Handoff`
    /// (zero object store required, ideal for air-gapped or on-prem deployments).
    DirectPeerStream {
        /// Maximum payload bytes per handoff chunk frame.
        max_chunk_bytes: usize,
    },
    /// Stateless epoch-fenced handoff (state lives in an external store such as
    /// PostgreSQL or is ephemeral; Phase 1 drain completes immediately).
    StatelessFence,
    /// Hybrid handoff: stream directly peer-to-peer during planned rebalance,
    /// falling back to S3 cold hydration when an owner crashes unexpectedly.
    Hybrid {
        /// Periodic S3 checkpoint interval for crash durability.
        checkpoint_interval: Duration,
        /// Maximum payload bytes per direct handoff chunk frame.
        max_chunk_bytes: usize,
    },
}

impl Default for HandoffStrategy {
    fn default() -> Self {
        Self::S3Checkpoint {
            checkpoint_interval: Duration::from_secs(4),
        }
    }
}

/// Durability and state-handoff policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPolicy {
    /// Active state-handoff strategy.
    pub strategy: HandoffStrategy,
    /// Fail closed at startup if durable Raft persistence is missing in `RaftCp` mode.
    pub require_durable_raft_wal: bool,
}

/// Admin HTTP endpoint and mutation safety policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicy {
    /// Admin endpoint mode, port, and route prefix (`glommio-cluster-inspect`).
    pub config: AdminConfig,
    /// When `false`, admin routes are strictly read-only (`GET` inspect/metrics/health);
    /// mutating admin endpoints (`POST /rebalance`, `/checkpoint`, `/shutdown`) return `403`.
    pub allow_mutations: bool,
}

impl Default for AdminPolicy {
    fn default() -> Self {
        Self {
            config: AdminConfig::default(),
            allow_mutations: true,
        }
    }
}

/// Complete, declarative Ops policy governing a cluster node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPolicy {
    /// Human-readable profile / policy label surfaced in inspection logs.
    pub profile_name: String,
    /// Transport & firewall policy.
    pub transport: TransportPolicy,
    /// Encryption, mTLS, and CIDR admission policy.
    pub security: SecurityPolicy,
    /// Topology consensus, SBR, and AZ placement policy.
    pub topology: TopologyPolicy,
    /// Tablet state handoff and WAL durability policy.
    pub handoff: HandoffPolicy,
    /// Admin inspection & mutation policy.
    pub admin: AdminPolicy,
}

/// Built-in 1-line Ops presets covering common deployment environments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusterProfile {
    /// Single-node local/dev profile with static topology and stateless handoff.
    Standalone,
    /// Private VPC / AWS Nitro bare-metal profile (UDP `GMC2`/`GMC3` control,
    /// HTTP data forwarding, Raft CP + quorum SBR, S3 checkpoints).
    PrivateVpcUdp,
    /// Strict enterprise zero-trust profile (mTLS required, encryption required,
    /// 1-port multiplexed TCP only, UDP disallowed, read-only dedicated admin,
    /// ZoneSpread placement, durable Raft WAL required).
    ZeroTrustMtls,
    /// Encrypted 1-port QUIC mesh profile (QUIC/TLS 1.3, 1-port mux, Raft CP +
    /// ZoneSpread placement, Hybrid P2P + S3 handoff).
    QuicMesh,
    /// Air-gapped / on-prem profile (no S3 bucket required: direct peer-to-peer
    /// tablet streaming over 1-port encrypted or TCP mux, Raft CP + quorum SBR).
    AirGappedOnPrem,
    /// Consensus-free AP profile (SWIM consistent-hash ring, stateless fence
    /// handoff, zero Raft quorum overhead).
    ApStateless,
}

impl ClusterProfile {
    /// Materializes the [`ClusterPolicy`] corresponding to this preset.
    #[must_use]
    pub fn into_policy(self) -> ClusterPolicy {
        match self {
            Self::Standalone => ClusterPolicy {
                profile_name: String::from("standalone"),
                transport: TransportPolicy::default(),
                security: SecurityPolicy::default(),
                topology: TopologyPolicy {
                    mode: TopologyMode::StaticStandalone,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::StatelessFence,
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy::default(),
            },
            Self::PrivateVpcUdp => ClusterPolicy {
                profile_name: String::from("private-vpc-udp"),
                transport: TransportPolicy {
                    allow_udp: true,
                    allow_plaintext: true,
                    require_single_port: false,
                    ..TransportPolicy::default()
                },
                security: SecurityPolicy {
                    require_encryption: false,
                    require_mutual_tls: false,
                    require_crc32c: true,
                    ..SecurityPolicy::default()
                },
                topology: TopologyPolicy {
                    mode: TopologyMode::RaftCp {
                        sbr: SbrPolicy::default(),
                    },
                    placement: PlacementPolicy::ZoneSpread,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::S3Checkpoint {
                        checkpoint_interval: Duration::from_secs(4),
                    },
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy::default(),
            },
            Self::ZeroTrustMtls => ClusterPolicy {
                profile_name: String::from("zero-trust-mtls"),
                transport: TransportPolicy {
                    allow_udp: false,
                    allow_plaintext: false,
                    require_single_port: true,
                    ..TransportPolicy::default()
                },
                security: SecurityPolicy {
                    require_encryption: true,
                    require_mutual_tls: true,
                    require_crc32c: true,
                    ..SecurityPolicy::default()
                },
                topology: TopologyPolicy {
                    mode: TopologyMode::RaftCp {
                        sbr: SbrPolicy::default(),
                    },
                    placement: PlacementPolicy::ZoneSpread,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::DirectPeerStream {
                        max_chunk_bytes: 64 * 1024,
                    },
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy {
                    config: AdminConfig::default(),
                    allow_mutations: false,
                },
            },
            Self::QuicMesh => ClusterPolicy {
                profile_name: String::from("quic-mesh"),
                transport: TransportPolicy {
                    allow_udp: true,
                    allow_plaintext: false,
                    require_single_port: true,
                    ..TransportPolicy::default()
                },
                security: SecurityPolicy {
                    require_encryption: true,
                    require_mutual_tls: false,
                    require_crc32c: true,
                    ..SecurityPolicy::default()
                },
                topology: TopologyPolicy {
                    mode: TopologyMode::RaftCp {
                        sbr: SbrPolicy::default(),
                    },
                    placement: PlacementPolicy::ZoneSpread,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::Hybrid {
                        checkpoint_interval: Duration::from_secs(4),
                        max_chunk_bytes: 64 * 1024,
                    },
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy::default(),
            },
            Self::AirGappedOnPrem => ClusterPolicy {
                profile_name: String::from("air-gapped-on-prem"),
                transport: TransportPolicy {
                    allow_udp: false,
                    allow_plaintext: true,
                    require_single_port: true,
                    ..TransportPolicy::default()
                },
                security: SecurityPolicy::default(),
                topology: TopologyPolicy {
                    mode: TopologyMode::RaftCp {
                        sbr: SbrPolicy::default(),
                    },
                    placement: PlacementPolicy::ZoneSpread,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::DirectPeerStream {
                        max_chunk_bytes: 64 * 1024,
                    },
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy::default(),
            },
            Self::ApStateless => ClusterPolicy {
                profile_name: String::from("ap-stateless"),
                transport: TransportPolicy::default(),
                security: SecurityPolicy::default(),
                topology: TopologyPolicy {
                    mode: TopologyMode::GossipAp,
                    placement: PlacementPolicy::Balanced,
                    ..TopologyPolicy::default()
                },
                handoff: HandoffPolicy {
                    strategy: HandoffStrategy::StatelessFence,
                    require_durable_raft_wal: false,
                },
                admin: AdminPolicy::default(),
            },
        }
    }

    /// Parses a profile name from config / IMDSv2 `user_data` (`policy_profile=...`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "standalone" => Some(Self::Standalone),
            "private-vpc-udp" | "vpc-udp" | "udp" => Some(Self::PrivateVpcUdp),
            "zero-trust-mtls" | "mtls" | "zero-trust" => Some(Self::ZeroTrustMtls),
            "quic-mesh" | "quic" => Some(Self::QuicMesh),
            "air-gapped-on-prem" | "air-gapped" | "on-prem" => Some(Self::AirGappedOnPrem),
            "ap-stateless" | "ap" | "gossip" => Some(Self::ApStateless),
            _ => None,
        }
    }
}

/// Fail-closed policy violation raised at boot or during peer admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Transport uses UDP when `transport.allow_udp == false`.
    UdpDisallowedByPolicy {
        /// Rejected transport name.
        transport: &'static str,
    },
    /// Transport is unencrypted when policy forbids plaintext or mandates encryption.
    UnencryptedTransportRejected {
        /// Rejected transport name.
        transport: &'static str,
    },
    /// Transport does not enforce mTLS when `security.require_mutual_tls == true`.
    MutualTlsRequired {
        /// Rejected transport name.
        transport: &'static str,
    },
    /// Transport does not support single-port muxing when `transport.require_single_port == true`.
    SinglePortMuxRequired {
        /// Rejected transport name.
        transport: &'static str,
    },
    /// Transport does not support the required IP address family.
    IpFamilyUnsupported {
        /// Rejected transport name.
        transport: &'static str,
        /// Required policy.
        policy: IpFamilyPolicy,
    },
    /// Durable Raft persistence is required by policy but unavailable.
    DurableRaftWalRequired,
    /// Inbound peer address is outside `security.allowed_peer_cidrs` or violates `ip_family`.
    PeerAddressRejected {
        /// Rejected source address.
        addr: SocketAddr,
    },
    /// Peer metadata is missing a required Ops label.
    RequiredPeerLabelMissing {
        /// Required label key.
        key: String,
    },
    /// Custom [`PolicyHook`] rejected a transport, peer, or migration.
    CustomHookRejected {
        /// Human-readable reason supplied by the custom hook.
        reason: String,
    },
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UdpDisallowedByPolicy { transport } => {
                write!(f, "policy rejects UDP transport '{transport}'")
            }
            Self::UnencryptedTransportRejected { transport } => {
                write!(f, "policy requires encryption; rejected '{transport}'")
            }
            Self::MutualTlsRequired { transport } => {
                write!(f, "policy requires mutual TLS; rejected '{transport}'")
            }
            Self::SinglePortMuxRequired { transport } => {
                write!(
                    f,
                    "policy requires single-port multiplexed transport; rejected '{transport}'"
                )
            }
            Self::IpFamilyUnsupported { transport, policy } => {
                write!(
                    f,
                    "transport '{transport}' does not support IP family policy {policy:?}"
                )
            }
            Self::DurableRaftWalRequired => {
                write!(f, "policy requires durable Raft WAL persistence")
            }
            Self::PeerAddressRejected { addr } => {
                write!(f, "policy rejected peer address {addr}")
            }
            Self::RequiredPeerLabelMissing { key } => {
                write!(f, "peer missing required policy label '{key}'")
            }
            Self::CustomHookRejected { reason } => write!(f, "custom policy rejected: {reason}"),
        }
    }
}

impl core::error::Error for PolicyViolation {}

/// Extension trait allowing operators to attach arbitrary custom validation,
/// admission, or migration-gating policies without modifying `cluster-core`.
pub trait PolicyHook: fmt::Debug + Send + Sync + 'static {
    /// Validates a transport at node startup.
    fn validate_transport(&self, _caps: &TransportCapabilities) -> Result<(), String> {
        Ok(())
    }

    /// Evaluates whether inbound control traffic from `addr` may be processed.
    fn admit_source_addr(&self, _addr: SocketAddr) -> Result<(), String> {
        Ok(())
    }

    /// Evaluates whether a peer advertising `descriptor` may join the cluster.
    fn admit_peer(
        &self,
        _node_id: NodeId,
        _addr: SocketAddr,
        _descriptor: &PeerDescriptor,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Evaluates whether migrating `tablet_id` from `from_node` to `to_node` is permitted.
    fn allow_migration(
        &self,
        _tablet_id: u32,
        _from_node: NodeId,
        _to_node: NodeId,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Shared handle to an optional custom [`PolicyHook`].
pub type SharedPolicyHook = Arc<dyn PolicyHook>;

impl ClusterPolicy {
    /// Creates a policy from a named [`ClusterProfile`] preset.
    #[must_use]
    pub fn from_profile(profile: ClusterProfile) -> Self {
        profile.into_policy()
    }

    /// Validates `caps` fail-closed against transport, security, IP family, and
    /// optional custom hook rules.
    pub fn validate_transport(
        &self,
        caps: &TransportCapabilities,
        hook: Option<&dyn PolicyHook>,
    ) -> Result<(), PolicyViolation> {
        if !self.transport.allow_udp && caps.uses_udp {
            return Err(PolicyViolation::UdpDisallowedByPolicy {
                transport: caps.name,
            });
        }
        if (self.security.require_encryption || !self.transport.allow_plaintext) && !caps.encrypted {
            return Err(PolicyViolation::UnencryptedTransportRejected {
                transport: caps.name,
            });
        }
        if self.security.require_mutual_tls && !caps.mutual_tls {
            return Err(PolicyViolation::MutualTlsRequired {
                transport: caps.name,
            });
        }
        if self.transport.require_single_port && !caps.single_port_mux {
            return Err(PolicyViolation::SinglePortMuxRequired {
                transport: caps.name,
            });
        }
        match self.transport.ip_family {
            IpFamilyPolicy::Ipv4Only if !caps.supports_ipv4 => {
                return Err(PolicyViolation::IpFamilyUnsupported {
                    transport: caps.name,
                    policy: self.transport.ip_family,
                });
            }
            IpFamilyPolicy::Ipv6Only if !caps.supports_ipv6 => {
                return Err(PolicyViolation::IpFamilyUnsupported {
                    transport: caps.name,
                    policy: self.transport.ip_family,
                });
            }
            _ => {}
        }
        if let Some(h) = hook
            && let Err(reason) = h.validate_transport(caps)
        {
            return Err(PolicyViolation::CustomHookRejected { reason });
        }
        Ok(())
    }

    /// Validates that Raft persistence satisfies [`HandoffPolicy::require_durable_raft_wal`].
    pub fn validate_raft_persistence(&self, is_durable: bool) -> Result<(), PolicyViolation> {
        if self.handoff.require_durable_raft_wal
            && matches!(self.topology.mode, TopologyMode::RaftCp { .. })
            && !is_durable
        {
            return Err(PolicyViolation::DurableRaftWalRequired);
        }
        Ok(())
    }

    /// Checks whether an inbound packet from `addr` passes IP family, CIDR
    /// allowlist, and custom hook checks before decoding.
    pub fn admit_source_addr(
        &self,
        addr: SocketAddr,
        hook: Option<&dyn PolicyHook>,
    ) -> Result<(), PolicyViolation> {
        if !self.transport.ip_family.allows(addr.ip()) {
            return Err(PolicyViolation::PeerAddressRejected { addr });
        }
        if !self.security.allowed_peer_cidrs.is_empty()
            && !self
                .security
                .allowed_peer_cidrs
                .iter()
                .any(|cidr| cidr.contains(addr.ip()))
        {
            return Err(PolicyViolation::PeerAddressRejected { addr });
        }
        if let Some(h) = hook
            && let Err(reason) = h.admit_source_addr(addr)
        {
            return Err(PolicyViolation::CustomHookRejected { reason });
        }
        Ok(())
    }

    /// Checks whether a peer advertising `descriptor` passes address, required
    /// label, and custom hook checks.
    pub fn admit_peer(
        &self,
        node_id: NodeId,
        addr: SocketAddr,
        descriptor: &PeerDescriptor,
        hook: Option<&dyn PolicyHook>,
    ) -> Result<(), PolicyViolation> {
        self.admit_source_addr(addr, hook)?;
        if let Some((ref req_k, ref req_v)) = self.security.required_peer_label
            && descriptor.label(req_k) != Some(req_v.as_str())
        {
            return Err(PolicyViolation::RequiredPeerLabelMissing {
                key: format!("{req_k}={req_v}"),
            });
        }
        if let Some(h) = hook
            && let Err(reason) = h.admit_peer(node_id, addr, descriptor)
        {
            return Err(PolicyViolation::CustomHookRejected { reason });
        }
        Ok(())
    }

    /// Returns the allowed zone set if [`PlacementPolicy::PinZones`] is active.
    #[must_use]
    pub fn pinned_zones(&self) -> Option<BTreeSet<String>> {
        match &self.topology.placement {
            PlacementPolicy::PinZones(zs) if !zs.is_empty() => Some(zs.iter().cloned().collect()),
            _ => None,
        }
    }
}

/// Reusable IP-family and CIDR allowlist filter derived from [`ClusterPolicy`].
///
/// Transport drivers can evaluate this fail-closed filter before parsing wire
/// frames or completing handshakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAddrFilter {
    /// Allowed IP address family policy.
    pub ip_family: IpFamilyPolicy,
    /// Allowed peer CIDRs (empty permits any IP matching `ip_family`).
    pub allowed_cidrs: Vec<IpCidr>,
}

impl PeerAddrFilter {
    /// Builds a filter enforcing `policy`'s IP family and CIDR allowlist.
    #[must_use]
    pub fn from_policy(policy: &ClusterPolicy) -> Self {
        Self {
            ip_family: policy.transport.ip_family,
            allowed_cidrs: policy.security.allowed_peer_cidrs.clone(),
        }
    }

    /// Builds a filter from an optional policy, defaulting to dual-stack
    /// allow-all when `policy` is `None`.
    #[must_use]
    pub fn from_optional_policy(policy: Option<&ClusterPolicy>) -> Self {
        match policy {
            Some(p) => Self::from_policy(p),
            None => Self {
                ip_family: IpFamilyPolicy::DualStack,
                allowed_cidrs: Vec::new(),
            },
        }
    }

    /// Returns `true` if `addr` satisfies both `ip_family` and `allowed_cidrs`.
    #[inline]
    #[must_use]
    pub fn allows(&self, addr: SocketAddr) -> bool {
        if !self.ip_family.allows(addr.ip()) {
            return false;
        }
        if !self.allowed_cidrs.is_empty()
            && !self.allowed_cidrs.iter().any(|c| c.contains(addr.ip()))
        {
            return false;
        }
        true
    }
}
