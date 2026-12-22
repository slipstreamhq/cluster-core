//! Transport-agnostic cluster control & data transport traits
//! ([`ControlTransport`], [`DataForwardTransport`], [`TransportCapabilities`]).
//!
//! All async methods return `!Send` local futures so Linux `io_uring` Glommio,
//! Tokio `LocalSet`/`LocalRuntime`, bare-metal UEFI, and deterministic simulators
//! implement them cleanly without `Send` bounds.

use alloc::{boxed::Box, string::String, vec::Vec};
use core::{fmt, future::Future, net::SocketAddr, pin::Pin};

use crate::peer::NodeId;

/// Logical lane multiplexed inside [`crate::wire::MuxFrame`] and routed over
/// [`ControlTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ControlChannel {
    /// SWIM liveness probes and gossip digests (high priority).
    Swim = 1,
    /// Raft consensus RPCs and join/drain notifications (high priority).
    Raft = 2,
    /// Direct peer-to-peer chunked tablet state handoff frames.
    Handoff = 3,
    /// Cluster admin / inspection control frames.
    Admin = 4,
    /// Application data-plane frames (actor envelopes or proxied requests).
    AppData = 5,
}

impl ControlChannel {
    /// Decodes a 1-byte wire channel tag.
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Swim),
            2 => Some(Self::Raft),
            3 => Some(Self::Handoff),
            4 => Some(Self::Admin),
            5 => Some(Self::AppData),
            _ => None,
        }
    }

    /// Returns `true` for high-priority consensus/membership channels that must
    /// never be starved behind bulk handoff or application traffic.
    #[inline]
    #[must_use]
    pub const fn is_priority(self) -> bool {
        matches!(self, Self::Swim | Self::Raft)
    }
}

/// Runtime capabilities declared by a concrete transport implementation and
/// validated fail-closed against [`crate::policy::ClusterPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportCapabilities {
    /// Human-readable transport identifier (for example `"tokio-mtls-mux"`).
    pub name: &'static str,
    /// `true` if wire traffic is encrypted (TLS 1.3, mTLS, QUIC).
    pub encrypted: bool,
    /// `true` if peer identities are authenticated via mutual TLS certificates.
    pub mutual_tls: bool,
    /// `true` if this transport sends UDP datagrams.
    pub uses_udp: bool,
    /// `true` if control and data traffic share one listening socket via `MuxCodec`.
    pub single_port_mux: bool,
    /// `true` if IPv4 sockets are supported.
    pub supports_ipv4: bool,
    /// `true` if IPv6 sockets are supported.
    pub supports_ipv6: bool,
    /// `true` if ordered reliable streams are supported.
    pub supports_streams: bool,
}

impl TransportCapabilities {
    /// Capability preset for raw UDP (`GMC2`/`GMC3`) datagram transports.
    pub const fn udp(name: &'static str) -> Self {
        Self {
            name,
            encrypted: false,
            mutual_tls: false,
            uses_udp: true,
            single_port_mux: false,
            supports_ipv4: true,
            supports_ipv6: true,
            supports_streams: false,
        }
    }

    /// Capability preset for 1-port plaintext TCP multiplexed transports.
    pub const fn tcp_mux(name: &'static str) -> Self {
        Self {
            name,
            encrypted: false,
            mutual_tls: false,
            uses_udp: false,
            single_port_mux: true,
            supports_ipv4: true,
            supports_ipv6: true,
            supports_streams: true,
        }
    }

    /// Capability preset for 1-port TLS 1.3 / mTLS multiplexed TCP transports.
    pub const fn mtls_mux(name: &'static str) -> Self {
        Self {
            name,
            encrypted: true,
            mutual_tls: true,
            uses_udp: false,
            single_port_mux: true,
            supports_ipv4: true,
            supports_ipv6: true,
            supports_streams: true,
        }
    }

    /// Capability preset for 1-port QUIC encrypted multiplexed transports.
    pub const fn quic_mux(name: &'static str, mutual_tls: bool) -> Self {
        Self {
            name,
            encrypted: true,
            mutual_tls,
            uses_udp: true,
            single_port_mux: true,
            supports_ipv4: true,
            supports_ipv6: true,
            supports_streams: true,
        }
    }

    /// Capability preset for in-memory simulation transports.
    pub const fn sim(name: &'static str, encrypted: bool, mutual_tls: bool) -> Self {
        Self {
            name,
            encrypted,
            mutual_tls,
            uses_udp: false,
            single_port_mux: true,
            supports_ipv4: true,
            supports_ipv6: true,
            supports_streams: true,
        }
    }
}

/// Outbound control-plane envelope emitted by [`crate::control::ClusterControlPlane`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlEnvelope {
    /// Destination cluster node ID when known (`None` for initial seed pings).
    pub to_node: Option<NodeId>,
    /// Resolved peer socket address for [`Self::channel`].
    pub to_addr: SocketAddr,
    /// Logical control lane (`Swim`, `Raft`, `Handoff`, `Admin`, `AppData`).
    pub channel: ControlChannel,
    /// Encoded payload bytes.
    pub payload: Vec<u8>,
}

/// Inbound control-plane envelope delivered to [`crate::control::ClusterControlPlane`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundControl {
    /// Remote peer socket address.
    pub from_addr: SocketAddr,
    /// Logical control lane.
    pub channel: ControlChannel,
    /// Decoded payload bytes.
    pub payload: Vec<u8>,
}

/// Transport error returned by [`ControlTransport`] or [`DataForwardTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Underlying socket / stream / TLS I/O error.
    Io(String),
    /// Frame exceeded `TransportPolicy::max_frame_bytes` or was malformed.
    Framing(String),
    /// Peer address was unreachable or connection refused.
    Unreachable(SocketAddr),
    /// Transport has been shut down cleanly.
    Closed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "transport io error: {msg}"),
            Self::Framing(msg) => write!(f, "transport framing error: {msg}"),
            Self::Unreachable(addr) => write!(f, "peer unreachable: {addr}"),
            Self::Closed => write!(f, "transport closed"),
        }
    }
}

impl core::error::Error for TransportError {}

/// Transport-agnostic asynchronous control-plane message carrier.
///
/// Implemented once per host runtime and transport technology (UDP, TCP Mux,
/// mTLS Mux, QUIC Mux, HTTP/2, or in-memory simulation). Both `actor-core::cluster`
/// and actor-free partitioned apps run over any [`ControlTransport`] unchanged.
pub trait ControlTransport {
    /// Declares this transport's security, framing, and IP capabilities for
    /// fail-closed startup validation against [`crate::policy::ClusterPolicy`].
    fn capabilities(&self) -> TransportCapabilities;

    /// Primary bound local socket address for this transport.
    fn local_addr(&self) -> SocketAddr;

    /// Transmits one [`ControlEnvelope`] to its destination peer.
    fn send_control<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>>;

    /// Receives the next [`InboundControl`] packet/frame from any peer.
    fn recv_control<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<InboundControl, TransportError>> + 'a>>;
}

/// Boxed `!Send` future returned by [`DataForwardTransport::forward_request`].
pub type ForwardResponseFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(u16, String, Vec<u8>), TransportError>> + 'a>>;

/// Optional data-plane request forwarding transport (HTTP/1.1, HTTPS/mTLS,
/// HTTP/2, or `MuxCodec` RPC) for actor-free partitioned services.
pub trait DataForwardTransport {
    /// Forwards an application request to `owner_addr` and returns `(status_code, content_type, body)`.
    fn forward_request<'a>(
        &'a self,
        owner_addr: SocketAddr,
        method: &'a str,
        raw_path: &'a str,
        body: &'a [u8],
    ) -> ForwardResponseFuture<'a>;
}
