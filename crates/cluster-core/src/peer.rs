//! Canonical cluster identity types (re-exported from `tablet-topology`) and
//! extensible multi-endpoint [`PeerDescriptor`] carried inside SWIM gossip and
//! join handshakes.

use alloc::{string::String, vec::Vec};
use core::fmt;

pub use tablet_topology::{
    NodeEpoch, NodeId, RouteEpoch, RouteRejection, ShardId, TabletId, TabletOwner, TabletTable,
};

/// Maximum UTF-8 byte length of [`PeerDescriptor::zone`].
pub const MAX_PEER_ZONE_BYTES: usize = 64;
/// Maximum number of advertised endpoints in [`PeerDescriptor::endpoints`].
pub const MAX_PEER_ENDPOINTS: usize = 16;
/// Maximum number of custom Ops metadata labels in [`PeerDescriptor::labels`].
pub const MAX_PEER_LABELS: usize = 8;
/// Maximum UTF-8 byte length of a single label key or value.
pub const MAX_PEER_LABEL_BYTES: usize = 64;

/// Named service role advertised in [`PeerDescriptor::endpoints`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointRole {
    /// SWIM gossip UDP or control port (`:7946`).
    Swim,
    /// Raft consensus and migration control port (`:7947`).
    Raft,
    /// Application HTTP / data-plane forwarding port (`:8080`).
    AppHttp,
    /// Dedicated admin / inspection HTTP port (`:9644`).
    Admin,
    /// Multiplexed actor session port (TCP / TLS / QUIC).
    ActorSession,
    /// Single-port multiplexed control + data port (`MuxCodec`).
    Mux,
    /// Direct peer-to-peer tablet handoff transfer port.
    Handoff,
    /// Extension role tag for custom workloads or transports.
    Custom(u8),
}

impl EndpointRole {
    /// Encodes the role into a stable 1-byte wire discriminant.
    #[inline]
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Swim => 1,
            Self::Raft => 2,
            Self::AppHttp => 3,
            Self::Admin => 4,
            Self::ActorSession => 5,
            Self::Mux => 6,
            Self::Handoff => 7,
            Self::Custom(v) => v | 0x80,
        }
    }

    /// Decodes a 1-byte wire discriminant into an [`EndpointRole`].
    #[inline]
    #[must_use]
    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Swim),
            2 => Some(Self::Raft),
            3 => Some(Self::AppHttp),
            4 => Some(Self::Admin),
            5 => Some(Self::ActorSession),
            6 => Some(Self::Mux),
            7 => Some(Self::Handoff),
            x if (x & 0x80) != 0 => Some(Self::Custom(x & 0x7F)),
            _ => None,
        }
    }
}

/// Bitflags advertising transport and handoff capabilities supported by a peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeerCapabilities(pub u32);

impl PeerCapabilities {
    /// Peer supports UDP control datagrams (`GMC2`/`GMC3`).
    pub const UDP_CONTROL: u32 = 1 << 0;
    /// Peer supports 1-port multiplexed TCP/TLS framing (`MuxCodec`).
    pub const SINGLE_PORT_MUX: u32 = 1 << 1;
    /// Peer supports TLS 1.3 encryption.
    pub const TLS: u32 = 1 << 2;
    /// Peer supports mutual TLS (mTLS) client authentication.
    pub const MTLS: u32 = 1 << 3;
    /// Peer supports QUIC transport.
    pub const QUIC: u32 = 1 << 4;
    /// Peer supports HTTP/2 transport.
    pub const HTTP2: u32 = 1 << 5;
    /// Peer supports S3 snapshot checkpointing/hydration.
    pub const S3_HANDOFF: u32 = 1 << 6;
    /// Peer supports direct peer-to-peer chunked tablet handoff.
    pub const P2P_HANDOFF: u32 = 1 << 7;
    /// Peer supports IPv6 addressing.
    pub const IPV6: u32 = 1 << 8;

    /// Returns `true` if all bits in `mask` are set.
    #[inline]
    #[must_use]
    pub const fn has(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    /// Returns a new capability set with `mask` enabled.
    #[inline]
    #[must_use]
    pub const fn with(self, mask: u32) -> Self {
        Self(self.0 | mask)
    }
}

/// Compact legacy 4-port metadata projection carried in `GMC1` and `GMC2`
/// frames for seamless wire compatibility.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeerMeta {
    /// Local compute shard count advertised by this node.
    pub num_shards: u16,
    /// Raft/migration port (`0` if multiplexed or unset).
    pub raft_port: u16,
    /// Effective admin HTTP port (`0` when disabled).
    pub admin_port: u16,
    /// Application HTTP port (`0` when disabled).
    pub app_port: u16,
}

/// Extensible peer advertisement carried inside SWIM gossip records and join
/// requests.
///
/// Works equally well for single-port mTLS/QUIC nodes (one [`EndpointRole::Mux`]
/// or [`EndpointRole::ActorSession`] port) and split bare-metal nodes (separate
/// `Swim`, `Raft`, `AppHttp`, and `Admin` ports), plus availability-zone labels
/// for failure-domain placement and custom key/value metadata for Ops policy hooks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerDescriptor {
    /// Local compute shard count advertised to `tablet-topology` (`>= 1`).
    pub num_shards: u16,
    /// Optional availability zone / failure-domain / rack identifier.
    pub zone: Option<String>,
    /// Bounded list of `(role, port)` endpoints served by this node.
    pub endpoints: Vec<(EndpointRole, u16)>,
    /// Advertised peer transport and handoff capability bitflags.
    pub capabilities: PeerCapabilities,
    /// Bounded custom key/value labels inspected by Ops policy hooks.
    pub labels: Vec<(String, String)>,
}

impl Default for PeerDescriptor {
    fn default() -> Self {
        Self {
            num_shards: 1,
            zone: None,
            endpoints: Vec::new(),
            capabilities: PeerCapabilities::default(),
            labels: Vec::new(),
        }
    }
}

impl PeerDescriptor {
    /// Creates a descriptor with `num_shards` compute shards (clamped to `>= 1`).
    #[must_use]
    pub fn new(num_shards: u16) -> Self {
        Self {
            num_shards: num_shards.max(1),
            ..Self::default()
        }
    }

    /// Sets the availability zone / failure domain (clamped to [`MAX_PEER_ZONE_BYTES`]
    /// on UTF-8 char boundaries).
    #[must_use]
    pub fn with_zone(mut self, zone: impl Into<String>) -> Self {
        let z = truncate_utf8(&zone.into(), MAX_PEER_ZONE_BYTES);
        if !z.is_empty() {
            self.zone = Some(z);
        }
        self
    }

    /// Advertises or updates a port for `role`.
    #[must_use]
    pub fn with_endpoint(mut self, role: EndpointRole, port: u16) -> Self {
        self.set_endpoint(role, port);
        self
    }

    /// Advertises or updates a port for `role` in place.
    pub fn set_endpoint(&mut self, role: EndpointRole, port: u16) {
        if port == 0 {
            self.endpoints.retain(|(r, _)| *r != role);
            return;
        }
        if let Some((_, existing)) = self.endpoints.iter_mut().find(|(r, _)| *r == role) {
            *existing = port;
        } else if self.endpoints.len() < MAX_PEER_ENDPOINTS {
            self.endpoints.push((role, port));
        }
    }

    /// Sets the capability bitflags.
    #[must_use]
    pub const fn with_capabilities(mut self, caps: PeerCapabilities) -> Self {
        self.capabilities = caps;
        self
    }

    /// Attaches a bounded custom Ops label `(key, value)`.
    #[must_use]
    pub fn with_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = truncate_utf8(&key.into(), MAX_PEER_LABEL_BYTES);
        let v = truncate_utf8(&value.into(), MAX_PEER_LABEL_BYTES);
        if !k.is_empty() {
            if let Some((_, existing)) = self.labels.iter_mut().find(|(ek, _)| *ek == k) {
                *existing = v;
            } else if self.labels.len() < MAX_PEER_LABELS {
                self.labels.push((k, v));
            }
        }
        self
    }

    /// Looks up the advertised port for `role`, falling back to [`EndpointRole::Mux`]
    /// for control/session roles when running in single-port multiplexed mode.
    #[must_use]
    pub fn port_for(&self, role: EndpointRole) -> Option<u16> {
        if let Some((_, p)) = self.endpoints.iter().find(|(r, _)| *r == role) {
            return Some(*p);
        }
        if matches!(
            role,
            EndpointRole::Swim
                | EndpointRole::Raft
                | EndpointRole::ActorSession
                | EndpointRole::Handoff
        ) {
            return self
                .endpoints
                .iter()
                .find(|(r, _)| *r == EndpointRole::Mux)
                .map(|(_, p)| *p);
        }
        None
    }

    /// Looks up a custom Ops label by key.
    #[must_use]
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Returns the effective Raft control port (`0` if unset).
    #[inline]
    #[must_use]
    pub fn raft_port(&self) -> u16 {
        self.port_for(EndpointRole::Raft).unwrap_or(0)
    }

    /// Returns the effective application HTTP port (`0` if unset).
    #[inline]
    #[must_use]
    pub fn app_port(&self) -> u16 {
        self.port_for(EndpointRole::AppHttp).unwrap_or(0)
    }

    /// Returns the effective admin HTTP port (`0` if disabled).
    #[inline]
    #[must_use]
    pub fn admin_port(&self) -> u16 {
        self.port_for(EndpointRole::Admin).unwrap_or(0)
    }

    /// Projects this descriptor onto the compact legacy [`PeerMeta`] struct.
    #[must_use]
    pub fn to_peer_meta(&self) -> PeerMeta {
        PeerMeta {
            num_shards: self.num_shards.max(1),
            raft_port: self.raft_port(),
            admin_port: self.admin_port(),
            app_port: self.app_port(),
        }
    }

    /// Constructs a [`PeerDescriptor`] from a legacy [`PeerMeta`].
    #[must_use]
    pub fn from_peer_meta(meta: PeerMeta) -> Self {
        let mut desc = Self::new(meta.num_shards);
        if meta.raft_port > 0 {
            desc.set_endpoint(EndpointRole::Raft, meta.raft_port);
        }
        if meta.admin_port > 0 {
            desc.set_endpoint(EndpointRole::Admin, meta.admin_port);
        }
        if meta.app_port > 0 {
            desc.set_endpoint(EndpointRole::AppHttp, meta.app_port);
        }
        desc
    }
}

impl From<PeerMeta> for PeerDescriptor {
    #[inline]
    fn from(meta: PeerMeta) -> Self {
        Self::from_peer_meta(meta)
    }
}

impl fmt::Display for EndpointRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Swim => write!(f, "swim"),
            Self::Raft => write!(f, "raft"),
            Self::AppHttp => write!(f, "app-http"),
            Self::Admin => write!(f, "admin"),
            Self::ActorSession => write!(f, "actor-session"),
            Self::Mux => write!(f, "mux"),
            Self::Handoff => write!(f, "handoff"),
            Self::Custom(v) => write!(f, "custom-{v}"),
        }
    }
}

/// Safely truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
#[must_use]
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return String::from(s);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}
