//! Pure `#![no_std]` CRC32C-verified binary wire codecs:
//! - [`MuxFrame`] / [`MuxFrameDecoder`] / [`MuxOutboundQueue`]: 1-port priority
//!   multiplexed framing separating `Swim` / `Raft` (priority) from `Handoff` /
//!   `Admin` / `AppData` over TCP, mTLS, QUIC, or HTTP/2 streams.
//! - `GMC3` / `GMC2` / `GMC1` control datagram codecs for [`SwimWireMsg`],
//!   [`RaftWireMsg`], and [`HandoffWireMsg`] (direct peer-to-peer chunked tablet
//!   streaming without S3).
//! - Durable CRC32C Raft `PersistentState` codec ([`encode_persistent_state`] /
//!   [`decode_persistent_state`]).

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use journal_core::crc32c;
use raft_fsm::{EntryPayload, LogEntry, PersistentState, RaftSnapshot};
use swim_gossip::{MemberRecord, MemberStatus};
use tablet_topology::{
    NodeId, NodeSlotInfo, RouteEpoch, TabletId, TabletMigration, TabletOwner, TabletTable,
    TopologyCommand, TopologySnapshot,
};

use crate::{
    peer::{
        EndpointRole, MAX_PEER_ENDPOINTS, MAX_PEER_LABEL_BYTES, MAX_PEER_LABELS,
        MAX_PEER_ZONE_BYTES, PeerCapabilities, PeerDescriptor, PeerMeta,
    },
    transport::ControlChannel,
};

const WIRE_MAGIC_V1: [u8; 4] = *b"GMC1";
const WIRE_MAGIC_V2: [u8; 4] = *b"GMC2";
const WIRE_MAGIC_V3: [u8; 4] = *b"GMC3";

/// 2-byte magic header prefixing every 1-port [`MuxFrame`].
pub const MUX_MAGIC: [u8; 2] = *b"CM";
/// Fixed header length of a [`MuxFrame`] (`magic[2] + channel[1] + flags[1] + len[4]`).
pub const MUX_HEADER_LEN: usize = 8;
/// Flag bit marking high-priority SWIM/Raft control frames.
pub const MUX_FLAG_PRIORITY: u8 = 1 << 0;
/// Flag bit indicating a trailing 4-byte little-endian Castagnoli CRC32C.
pub const MUX_FLAG_CRC32C: u8 = 1 << 1;

const MAX_WIRE_STRING_BYTES: usize = 512;
const MAX_WIRE_ITEMS: usize = 2048;
/// Maximum payload bytes accepted inside one P2P [`HandoffWireMsg::Chunk`].
pub const MAX_HANDOFF_CHUNK_BYTES: usize = 256 * 1024;

/// Framing error returned by [`MuxFrameDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxDecodeError {
    /// Invalid 2-byte magic header.
    InvalidMagic,
    /// Unknown [`ControlChannel`] byte.
    UnknownChannel(u8),
    /// Frame payload exceeds configured `max_frame_bytes`.
    FrameTooLarge {
        /// Declared payload length.
        len: usize,
        /// Configured hard cap.
        max: usize,
    },
    /// Trailing Castagnoli CRC32C mismatch.
    CrcMismatch,
}

impl fmt::Display for MuxDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid mux frame magic"),
            Self::UnknownChannel(c) => write!(f, "unknown mux channel {c}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "mux frame {len} bytes exceeds max {max}")
            }
            Self::CrcMismatch => write!(f, "mux frame CRC32C mismatch"),
        }
    }
}

impl core::error::Error for MuxDecodeError {}

/// Single multiplexed frame carried over a 1-port TCP, mTLS, QUIC, or HTTP/2 stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrame {
    /// Logical channel (`Swim`, `Raft`, `Handoff`, `Admin`, `AppData`).
    pub channel: ControlChannel,
    /// `true` if flagged high-priority (`Swim`/`Raft`).
    pub priority: bool,
    /// Raw frame payload bytes.
    pub payload: Vec<u8>,
}

/// Encodes one [`MuxFrame`] with optional CRC32C trailer.
#[must_use]
pub fn encode_mux_frame(channel: ControlChannel, payload: &[u8], with_crc: bool) -> Vec<u8> {
    let mut flags = 0u8;
    if channel.is_priority() {
        flags |= MUX_FLAG_PRIORITY;
    }
    if with_crc {
        flags |= MUX_FLAG_CRC32C;
    }
    let extra = if with_crc { 4 } else { 0 };
    let mut out = Vec::with_capacity(MUX_HEADER_LEN + payload.len() + extra);
    out.extend_from_slice(&MUX_MAGIC);
    out.push(channel as u8);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    if with_crc {
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    out
}

/// Streaming incremental decoder for [`MuxFrame`] over arbitrary chunked byte streams.
///
/// Strictly enforces `max_frame_bytes` before buffering or allocating payloads so
/// hostile peers cannot trigger unbounded memory growth.
#[derive(Debug)]
pub struct MuxFrameDecoder {
    buf: Vec<u8>,
    max_frame_bytes: usize,
    require_crc: bool,
}

impl MuxFrameDecoder {
    /// Creates a decoder capped at `max_frame_bytes`.
    #[must_use]
    pub fn new(max_frame_bytes: usize, require_crc: bool) -> Self {
        Self {
            buf: Vec::new(),
            max_frame_bytes: max_frame_bytes.max(1024),
            require_crc,
        }
    }

    /// Appends incoming stream bytes into the internal staging buffer.
    pub fn push_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Attempts to decode the next complete [`MuxFrame`], returning `Ok(None)`
    /// if more bytes are needed.
    pub fn try_decode(&mut self) -> Result<Option<MuxFrame>, MuxDecodeError> {
        if self.buf.len() < MUX_HEADER_LEN {
            return Ok(None);
        }
        if self.buf[0..2] != MUX_MAGIC {
            return Err(MuxDecodeError::InvalidMagic);
        }
        let chan_byte = self.buf[2];
        let channel =
            ControlChannel::from_u8(chan_byte).ok_or(MuxDecodeError::UnknownChannel(chan_byte))?;
        let flags = self.buf[3];
        let payload_len = u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]])
            as usize;
        if payload_len > self.max_frame_bytes {
            return Err(MuxDecodeError::FrameTooLarge {
                len: payload_len,
                max: self.max_frame_bytes,
            });
        }
        let has_crc = (flags & MUX_FLAG_CRC32C) != 0;
        if self.require_crc && !has_crc {
            return Err(MuxDecodeError::CrcMismatch);
        }
        let crc_len = if has_crc { 4 } else { 0 };
        let Some(total_len) = MUX_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(crc_len))
        else {
            return Err(MuxDecodeError::FrameTooLarge {
                len: payload_len,
                max: self.max_frame_bytes,
            });
        };
        if self.buf.len() < total_len {
            return Ok(None);
        }
        if has_crc {
            let body_end = MUX_HEADER_LEN + payload_len;
            let expected = u32::from_le_bytes([
                self.buf[body_end],
                self.buf[body_end + 1],
                self.buf[body_end + 2],
                self.buf[body_end + 3],
            ]);
            if crc32c(&self.buf[..body_end]) != expected {
                return Err(MuxDecodeError::CrcMismatch);
            }
        }
        let payload = self.buf[MUX_HEADER_LEN..MUX_HEADER_LEN + payload_len].to_vec();
        self.buf.drain(..total_len);
        Ok(Some(MuxFrame {
            channel,
            priority: (flags & MUX_FLAG_PRIORITY) != 0 || channel.is_priority(),
            payload,
        }))
    }
}

/// Bounded dual-lane outbound queue ensuring high-priority `Swim`/`Raft` control
/// frames are ALWAYS dequeued ahead of bulk `Handoff`/`AppData` frames and have
/// dedicated reserved capacity.
#[derive(Debug)]
pub struct MuxOutboundQueue {
    priority_q: VecDeque<MuxFrame>,
    bulk_q: VecDeque<MuxFrame>,
    max_priority: usize,
    max_bulk: usize,
}

impl MuxOutboundQueue {
    /// Creates a bounded priority queue with `total_cap` slots and
    /// `control_priority_reserved_pct` reserved for SWIM/Raft frames.
    #[must_use]
    pub fn new(total_cap: usize, control_priority_reserved_pct: u8) -> Self {
        let total = total_cap.max(8);
        let pct = usize::from(control_priority_reserved_pct.clamp(10, 80));
        let max_priority = ((total * pct) / 100).max(4);
        let max_bulk = total.saturating_sub(max_priority).max(4);
        Self {
            priority_q: VecDeque::with_capacity(max_priority.min(64)),
            bulk_q: VecDeque::with_capacity(max_bulk.min(64)),
            max_priority,
            max_bulk,
        }
    }

    /// Enqueues `frame` into its priority or bulk lane, returning `false` if full.
    pub fn push(&mut self, frame: MuxFrame) -> bool {
        if frame.priority || frame.channel.is_priority() {
            if self.priority_q.len() >= self.max_priority {
                return false;
            }
            self.priority_q.push_back(frame);
            true
        } else {
            if self.bulk_q.len() >= self.max_bulk {
                return false;
            }
            self.bulk_q.push_back(frame);
            true
        }
    }

    /// Pops the next frame, strictly favoring SWIM/Raft priority frames first.
    #[inline]
    pub fn pop(&mut self) -> Option<MuxFrame> {
        self.priority_q.pop_front().or_else(|| self.bulk_q.pop_front())
    }

    /// Total queued frames across both lanes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.priority_q.len() + self.bulk_q.len()
    }

    /// Returns `true` if both lanes are empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.priority_q.is_empty() && self.bulk_q.is_empty()
    }
}

/// SWIM gossip wire message exchanged over [`ControlChannel::Swim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwimWireMsg {
    /// Direct SWIM liveness probe carrying a bounded gossip digest.
    Ping {
        /// Probe sequence number.
        seq: u64,
        /// Sender's own [`MemberRecord`].
        sender: MemberRecord<u32, PeerDescriptor>,
        /// Piggybacked membership digest.
        digest: Vec<MemberRecord<u32, PeerDescriptor>>,
    },
    /// Direct reply to [`Self::Ping`].
    Ack {
        /// Matching probe sequence number.
        seq: u64,
        /// Responder's own [`MemberRecord`].
        sender: MemberRecord<u32, PeerDescriptor>,
        /// Piggybacked membership digest.
        digest: Vec<MemberRecord<u32, PeerDescriptor>>,
    },
    /// Indirect probe request asking a proxy peer to ping `target`.
    PingReq {
        /// Probe sequence number.
        seq: u64,
        /// Original requester node ID.
        requester_id: u32,
        /// Original requester SWIM address.
        requester_addr: SocketAddr,
        /// Suspected target node ID.
        target_id: u32,
        /// Suspected target SWIM address.
        target_addr: SocketAddr,
    },
    /// Indirect probe result returned from proxy back to requester.
    PingReqAck {
        /// Matching probe sequence number.
        seq: u64,
        /// Probed target node ID.
        target_id: u32,
        /// Observed boot epoch of `target_id`.
        target_epoch: u64,
        /// `true` if the target responded alive.
        ok: bool,
    },
}

/// Raft consensus and tablet-handoff control message exchanged over [`ControlChannel::Raft`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaftWireMsg {
    /// Raft `RequestVote` RPC.
    RequestVote {
        /// Candidate's current term.
        term: u64,
        /// Candidate node ID.
        candidate_id: u32,
        /// Candidate's last log index.
        last_log_index: u64,
        /// Candidate's last log term.
        last_log_term: u64,
    },
    /// Raft `RequestVote` reply.
    RequestVoteResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if vote was granted.
        vote_granted: bool,
    },
    /// Raft `AppendEntries` heartbeat or replication batch.
    AppendEntries {
        /// Leader's current term.
        term: u64,
        /// Leader node ID.
        leader_id: u32,
        /// Index immediately preceding `entries`.
        prev_log_index: u64,
        /// Term at `prev_log_index`.
        prev_log_term: u64,
        /// Replicated log entries.
        entries: Vec<LogEntry<TopologyCommand<u32>, u32>>,
        /// Leader's committed log index.
        leader_commit: u64,
    },
    /// Raft `AppendEntries` reply.
    AppendEntriesResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if log prefix matched.
        success: bool,
        /// Highest matched index (or backtrack hint).
        match_index: u64,
    },
    /// Raft `InstallSnapshot` RPC carrying a full committed [`TopologySnapshot`].
    InstallSnapshot {
        /// Leader's current term.
        term: u64,
        /// Leader node ID.
        leader_id: u32,
        /// Complete committed Raft topology snapshot.
        snapshot: RaftSnapshot<TopologySnapshot<u32>, u32>,
    },
    /// Raft `InstallSnapshot` reply.
    InstallSnapshotResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if snapshot was installed or already superseded.
        success: bool,
        /// Follower's resulting matched log index.
        match_index: u64,
    },
    /// Sent by a newly booted learner requesting admission and tablet placement.
    JoinRequest {
        /// Joining node ID.
        node_id: u32,
        /// Joining node's monotonic boot epoch.
        node_epoch: u64,
        /// Joining node's primary SWIM/control socket address.
        swim_addr: SocketAddr,
        /// Joining node's advertised descriptor (zone, endpoints, shards, labels).
        descriptor: PeerDescriptor,
    },
    /// Sent by an outgoing tablet owner after finishing Phase 1 drain (S3, P2P, or stateless).
    DrainComplete {
        /// Outgoing owner node ID.
        from: u32,
        /// Drained virtual tablet ID.
        tablet_id: u32,
        /// Exact Phase 1 `drain_epoch` completed.
        drain_epoch: u64,
        /// Artifact token (S3 snapshot key, `"p2p:..."`, or `"stateless"`).
        artifact_token: String,
    },
}

/// Direct peer-to-peer chunked tablet snapshot streaming wire messages exchanged
/// over [`ControlChannel::Handoff`] when `DirectPeerStream` or `Hybrid` handoff is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffWireMsg {
    /// One chunk of a CRC32C-verified tablet snapshot streamed from outgoing owner
    /// to incoming owner during Phase 1 drain.
    Chunk {
        /// Sender (outgoing owner) node ID.
        from: NodeId,
        /// Virtual tablet being transferred.
        tablet_id: u32,
        /// Exact Phase 1 fencing `drain_epoch`.
        drain_epoch: u64,
        /// 0-based chunk index (`0..total_chunks`).
        chunk_idx: u16,
        /// Total chunks comprising the full snapshot (`>= 1`).
        total_chunks: u16,
        /// Full reassembled snapshot byte length.
        total_bytes: u32,
        /// Castagnoli CRC32C over the complete reassembled snapshot bytes.
        full_crc32c: u32,
        /// Chunk payload slice.
        data: Vec<u8>,
    },
    /// Receiver acknowledgment once all chunks are reassembled and CRC32C-verified.
    ChunkAck {
        /// Receiver (incoming owner) node ID.
        from: NodeId,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Exact Phase 1 fencing `drain_epoch`.
        drain_epoch: u64,
        /// `true` if full snapshot reassembled and passed CRC32C verification.
        ok: bool,
        /// Verified CRC32C checksum.
        full_crc32c: u32,
    },
}

struct Writer(Vec<u8>);

impl Writer {
    fn new_v3(cap: usize) -> Self {
        let mut v = Vec::with_capacity(cap + 8);
        v.extend_from_slice(&WIRE_MAGIC_V3);
        Self(v)
    }

    fn new_v2(cap: usize) -> Self {
        let mut v = Vec::with_capacity(cap + 8);
        v.extend_from_slice(&WIRE_MAGIC_V2);
        Self(v)
    }

    fn new_v1(cap: usize) -> Self {
        let mut v = Vec::with_capacity(cap + 8);
        v.extend_from_slice(&WIRE_MAGIC_V1);
        Self(v)
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn str(&mut self, s: &str, max_bytes: usize) {
        let bytes = s.as_bytes();
        let mut len = bytes.len().min(max_bytes);
        while len > 0 && !s.is_char_boundary(len) {
            len -= 1;
        }
        self.u16(len as u16);
        self.0.extend_from_slice(&bytes[..len]);
    }

    fn sock_addr(&mut self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(v4) => {
                self.u8(4);
                self.0.extend_from_slice(&v4.ip().octets());
                self.u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                self.u8(6);
                self.0.extend_from_slice(&v6.ip().octets());
                self.u16(v6.port());
            }
        }
    }

    fn peer_descriptor_v3(&mut self, d: &PeerDescriptor) {
        self.u16(d.num_shards.max(1));
        self.u32(d.capabilities.0);
        match &d.zone {
            Some(z) if !z.is_empty() => {
                self.u8(1);
                self.str(z, MAX_PEER_ZONE_BYTES);
            }
            _ => self.u8(0),
        }
        let n_ep = d.endpoints.len().min(MAX_PEER_ENDPOINTS) as u8;
        self.u8(n_ep);
        for &(role, port) in d.endpoints.iter().take(usize::from(n_ep)) {
            self.u8(role.to_wire());
            self.u16(port);
        }
        let n_lbl = d.labels.len().min(MAX_PEER_LABELS) as u8;
        self.u8(n_lbl);
        for (k, v) in d.labels.iter().take(usize::from(n_lbl)) {
            self.str(k, MAX_PEER_LABEL_BYTES);
            self.str(v, MAX_PEER_LABEL_BYTES);
        }
    }

    fn peer_meta_legacy(&mut self, m: PeerMeta) {
        self.u16(m.num_shards);
        self.u16(m.raft_port);
        self.u16(m.admin_port);
        self.u16(m.app_port);
    }

    fn member_v3(&mut self, rec: &MemberRecord<u32, PeerDescriptor>) {
        self.u32(rec.node_id);
        self.u64(rec.node_epoch);
        self.sock_addr(rec.addr);
        self.peer_descriptor_v3(&rec.meta);
        self.u8(rec.status as u8);
        self.u64(rec.incarnation);
    }

    fn member_v2(&mut self, rec: &MemberRecord<u32, PeerDescriptor>) {
        self.u32(rec.node_id);
        self.u64(rec.node_epoch);
        self.sock_addr(rec.addr);
        self.peer_meta_legacy(rec.meta.to_peer_meta());
        self.u8(rec.status as u8);
        self.u64(rec.incarnation);
    }

    fn topology_cmd(&mut self, cmd: &TopologyCommand<u32>) {
        match *cmd {
            TopologyCommand::Noop => self.u8(0),
            TopologyCommand::RegisterNode {
                node_id,
                num_shards,
            } => {
                self.u8(1);
                self.u32(node_id);
                self.u16(num_shards);
            }
            TopologyCommand::QuarantineNode {
                node_id,
                node_epoch,
            } => {
                self.u8(2);
                self.u32(node_id);
                self.u64(node_epoch);
            }
            TopologyCommand::BeginMigration {
                tablet,
                to_node,
                to_shard,
            } => {
                self.u8(3);
                self.u32(tablet.as_u32());
                self.u32(to_node);
                self.u16(to_shard);
            }
            TopologyCommand::CommitMigration {
                tablet,
                drain_epoch,
            } => {
                self.u8(4);
                self.u32(tablet.as_u32());
                self.u64(drain_epoch.as_u64());
            }
            TopologyCommand::AbortMigration {
                tablet,
                drain_epoch,
            } => {
                self.u8(5);
                self.u32(tablet.as_u32());
                self.u64(drain_epoch.as_u64());
            }
        }
    }

    fn log_entry(&mut self, e: &LogEntry<TopologyCommand<u32>, u32>) {
        self.u64(e.term);
        self.u64(e.index);
        match &e.payload {
            EntryPayload::Noop => self.u8(0),
            EntryPayload::Command(cmd) => {
                self.u8(1);
                self.topology_cmd(cmd);
            }
            EntryPayload::AddVoter(n) => {
                self.u8(2);
                self.u32(*n);
            }
            EntryPayload::RemoveVoter(n) => {
                self.u8(3);
                self.u32(*n);
            }
        }
    }

    fn topology_snapshot(&mut self, snap: &TopologySnapshot<u32>) {
        self.u64(snap.table.topology_epoch().as_u64());
        let owners = snap.table.owners();
        self.u16(owners.len() as u16);
        for o in owners {
            self.u32(o.node);
            self.u16(o.shard);
            self.u64(o.epoch.as_u64());
        }
        self.u16(snap.draining.len() as u16);
        for m in &snap.draining {
            self.u32(m.tablet.as_u32());
            self.u32(m.from_node);
            self.u16(m.from_shard);
            self.u32(m.to_node);
            self.u16(m.to_shard);
            self.u64(m.drain_epoch.as_u64());
            self.u64(m.target_epoch.as_u64());
        }
        self.u16(snap.nodes.len() as u16);
        for n in &snap.nodes {
            self.u32(n.node_id);
            self.u16(n.num_shards);
            self.u8(u8::from(n.active));
            match n.quarantined_epoch {
                Some(ep) => {
                    self.u8(1);
                    self.u64(ep);
                }
                None => self.u8(0),
            }
        }
        self.u64(snap.next_epoch);
    }

    fn raft_snapshot(&mut self, snap: &RaftSnapshot<TopologySnapshot<u32>, u32>) {
        self.u64(snap.last_included_index);
        self.u64(snap.last_included_term);
        self.u16(snap.voters.len() as u16);
        for &v in &snap.voters {
            self.u32(v);
        }
        self.topology_snapshot(&snap.data);
    }

    fn finish(mut self) -> Vec<u8> {
        let crc = crc32c(&self.0);
        self.0.extend_from_slice(&crc.to_le_bytes());
        self.0
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    version: u8,
}

impl<'a> Reader<'a> {
    fn verify_frame(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 9 {
            return None;
        }
        let version = if raw[..4] == WIRE_MAGIC_V3 {
            3
        } else if raw[..4] == WIRE_MAGIC_V2 {
            2
        } else if raw[..4] == WIRE_MAGIC_V1 {
            1
        } else {
            return None;
        };
        let body_len = raw.len() - 4;
        let expected_crc = u32::from_le_bytes(raw[body_len..].try_into().ok()?);
        if crc32c(&raw[..body_len]) != expected_crc {
            return None;
        }
        Some(Self {
            buf: &raw[..body_len],
            pos: 4,
            version,
        })
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn str(&mut self, max_bytes: usize) -> Option<String> {
        let len = usize::from(self.u16()?);
        if len > max_bytes {
            return None;
        }
        let bytes = self.take(len)?;
        Some(String::from(core::str::from_utf8(bytes).ok()?))
    }

    fn sock_addr(&mut self) -> Option<SocketAddr> {
        if self.version == 1 {
            let ip = self.take(4)?;
            let port = self.u16()?;
            return Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                port,
            )));
        }
        match self.u8()? {
            4 => {
                let ip = self.take(4)?;
                let port = self.u16()?;
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                    port,
                )))
            }
            6 => {
                let ip = self.take(16)?;
                let octets: [u8; 16] = ip.try_into().ok()?;
                let port = self.u16()?;
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                )))
            }
            _ => None,
        }
    }

    fn peer_descriptor(&mut self) -> Option<PeerDescriptor> {
        if self.version < 3 {
            let meta = PeerMeta {
                num_shards: self.u16()?,
                raft_port: self.u16()?,
                admin_port: self.u16()?,
                app_port: self.u16()?,
            };
            return Some(PeerDescriptor::from_peer_meta(meta));
        }
        let num_shards = self.u16()?.max(1);
        let caps = PeerCapabilities(self.u32()?);
        let zone = match self.u8()? {
            0 => None,
            1 => Some(self.str(MAX_PEER_ZONE_BYTES)?),
            _ => return None,
        };
        let n_ep = usize::from(self.u8()?);
        if n_ep > MAX_PEER_ENDPOINTS {
            return None;
        }
        let mut endpoints = Vec::with_capacity(n_ep);
        for _ in 0..n_ep {
            let role = EndpointRole::from_wire(self.u8()?)?;
            let port = self.u16()?;
            endpoints.push((role, port));
        }
        let n_lbl = usize::from(self.u8()?);
        if n_lbl > MAX_PEER_LABELS {
            return None;
        }
        let mut labels = Vec::with_capacity(n_lbl);
        for _ in 0..n_lbl {
            let k = self.str(MAX_PEER_LABEL_BYTES)?;
            let v = self.str(MAX_PEER_LABEL_BYTES)?;
            labels.push((k, v));
        }
        Some(PeerDescriptor {
            num_shards,
            zone,
            endpoints,
            capabilities: caps,
            labels,
        })
    }

    fn member(&mut self) -> Option<MemberRecord<u32, PeerDescriptor>> {
        let node_id = self.u32()?;
        let node_epoch = self.u64()?;
        let addr = self.sock_addr()?;
        let meta = self.peer_descriptor()?;
        let status = MemberStatus::from_u8(self.u8()?)?;
        let incarnation = self.u64()?;
        Some(MemberRecord {
            node_id,
            node_epoch,
            addr,
            meta,
            status,
            incarnation,
        })
    }

    fn topology_cmd(&mut self) -> Option<TopologyCommand<u32>> {
        match self.u8()? {
            0 => Some(TopologyCommand::Noop),
            1 => Some(TopologyCommand::RegisterNode {
                node_id: self.u32()?,
                num_shards: self.u16()?,
            }),
            2 => Some(TopologyCommand::QuarantineNode {
                node_id: self.u32()?,
                node_epoch: self.u64()?,
            }),
            3 => Some(TopologyCommand::BeginMigration {
                tablet: TabletId(self.u32()?),
                to_node: self.u32()?,
                to_shard: self.u16()?,
            }),
            4 => Some(TopologyCommand::CommitMigration {
                tablet: TabletId(self.u32()?),
                drain_epoch: RouteEpoch(self.u64()?),
            }),
            5 => Some(TopologyCommand::AbortMigration {
                tablet: TabletId(self.u32()?),
                drain_epoch: RouteEpoch(self.u64()?),
            }),
            _ => None,
        }
    }

    fn log_entry(&mut self) -> Option<LogEntry<TopologyCommand<u32>, u32>> {
        let term = self.u64()?;
        let index = self.u64()?;
        let payload = match self.u8()? {
            0 => EntryPayload::Noop,
            1 => EntryPayload::Command(self.topology_cmd()?),
            2 => EntryPayload::AddVoter(self.u32()?),
            3 => EntryPayload::RemoveVoter(self.u32()?),
            _ => return None,
        };
        Some(LogEntry {
            term,
            index,
            payload,
        })
    }

    fn topology_snapshot(&mut self) -> Option<TopologySnapshot<u32>> {
        let topo_epoch = RouteEpoch(self.u64()?);
        let num_owners = usize::from(self.u16()?);
        if num_owners == 0 || num_owners > MAX_WIRE_ITEMS {
            return None;
        }
        let mut owners = Vec::with_capacity(num_owners);
        for _ in 0..num_owners {
            owners.push(TabletOwner {
                node: self.u32()?,
                shard: self.u16()?,
                epoch: RouteEpoch(self.u64()?),
            });
        }
        let table = TabletTable::try_new(topo_epoch, owners).ok()?;

        let num_draining = usize::from(self.u16()?);
        if num_draining > MAX_WIRE_ITEMS {
            return None;
        }
        let mut draining = Vec::with_capacity(num_draining);
        for _ in 0..num_draining {
            draining.push(TabletMigration {
                tablet: TabletId(self.u32()?),
                from_node: self.u32()?,
                from_shard: self.u16()?,
                to_node: self.u32()?,
                to_shard: self.u16()?,
                drain_epoch: RouteEpoch(self.u64()?),
                target_epoch: RouteEpoch(self.u64()?),
            });
        }

        let num_nodes = usize::from(self.u16()?);
        if num_nodes > MAX_WIRE_ITEMS {
            return None;
        }
        let mut nodes = Vec::with_capacity(num_nodes);
        for _ in 0..num_nodes {
            let node_id = self.u32()?;
            let num_shards = self.u16()?;
            let active = self.u8()? != 0;
            let quarantined_epoch = match self.u8()? {
                0 => None,
                1 => Some(self.u64()?),
                _ => return None,
            };
            nodes.push(NodeSlotInfo {
                node_id,
                num_shards,
                active,
                quarantined_epoch,
            });
        }
        let next_epoch = self.u64()?;
        Some(TopologySnapshot {
            table,
            draining,
            nodes,
            next_epoch,
        })
    }

    fn raft_snapshot(&mut self) -> Option<RaftSnapshot<TopologySnapshot<u32>, u32>> {
        let last_included_index = self.u64()?;
        let last_included_term = self.u64()?;
        let n_voters = usize::from(self.u16()?);
        if n_voters > MAX_WIRE_ITEMS {
            return None;
        }
        let mut voters = Vec::with_capacity(n_voters);
        for _ in 0..n_voters {
            voters.push(self.u32()?);
        }
        let data = self.topology_snapshot()?;
        Some(RaftSnapshot {
            last_included_index,
            last_included_term,
            voters,
            data,
        })
    }
}

/// Encodes a [`SwimWireMsg`] in `GMC3` format (carrying full [`PeerDescriptor`]
/// with zone, multi-endpoints, capabilities, and custom Ops labels).
#[must_use]
pub fn encode_swim_msg(msg: &SwimWireMsg) -> Vec<u8> {
    let mut w = Writer::new_v3(256);
    match msg {
        SwimWireMsg::Ping {
            seq,
            sender,
            digest,
        } => {
            w.u8(1);
            w.u64(*seq);
            w.member_v3(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member_v3(rec);
            }
        }
        SwimWireMsg::Ack {
            seq,
            sender,
            digest,
        } => {
            w.u8(2);
            w.u64(*seq);
            w.member_v3(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member_v3(rec);
            }
        }
        SwimWireMsg::PingReq {
            seq,
            requester_id,
            requester_addr,
            target_id,
            target_addr,
        } => {
            w.u8(3);
            w.u64(*seq);
            w.u32(*requester_id);
            w.sock_addr(*requester_addr);
            w.u32(*target_id);
            w.sock_addr(*target_addr);
        }
        SwimWireMsg::PingReqAck {
            seq,
            target_id,
            target_epoch,
            ok,
        } => {
            w.u8(4);
            w.u64(*seq);
            w.u32(*target_id);
            w.u64(*target_epoch);
            w.u8(u8::from(*ok));
        }
    }
    w.finish()
}

/// Encodes a [`SwimWireMsg`] in legacy `GMC2` format (for backward-compat interop tests).
#[must_use]
pub fn encode_swim_msg_v2(msg: &SwimWireMsg) -> Vec<u8> {
    let mut w = Writer::new_v2(256);
    match msg {
        SwimWireMsg::Ping {
            seq,
            sender,
            digest,
        } => {
            w.u8(1);
            w.u64(*seq);
            w.member_v2(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member_v2(rec);
            }
        }
        SwimWireMsg::Ack {
            seq,
            sender,
            digest,
        } => {
            w.u8(2);
            w.u64(*seq);
            w.member_v2(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member_v2(rec);
            }
        }
        SwimWireMsg::PingReq {
            seq,
            requester_id,
            requester_addr,
            target_id,
            target_addr,
        } => {
            w.u8(3);
            w.u64(*seq);
            w.u32(*requester_id);
            w.sock_addr(*requester_addr);
            w.u32(*target_id);
            w.sock_addr(*target_addr);
        }
        SwimWireMsg::PingReqAck {
            seq,
            target_id,
            target_epoch,
            ok,
        } => {
            w.u8(4);
            w.u64(*seq);
            w.u32(*target_id);
            w.u64(*target_epoch);
            w.u8(u8::from(*ok));
        }
    }
    w.finish()
}

/// Decodes and CRC32C-verifies a `GMC3`, `GMC2`, or legacy `GMC1` [`SwimWireMsg`].
#[must_use]
pub fn decode_swim_msg(raw: &[u8]) -> Option<SwimWireMsg> {
    let mut r = Reader::verify_frame(raw)?;
    match r.u8()? {
        1 => {
            let seq = r.u64()?;
            let sender = r.member()?;
            let n = usize::from(r.u16()?);
            if n > 64 {
                return None;
            }
            let mut digest = Vec::with_capacity(n);
            for _ in 0..n {
                digest.push(r.member()?);
            }
            Some(SwimWireMsg::Ping {
                seq,
                sender,
                digest,
            })
        }
        2 => {
            let seq = r.u64()?;
            let sender = r.member()?;
            let n = usize::from(r.u16()?);
            if n > 64 {
                return None;
            }
            let mut digest = Vec::with_capacity(n);
            for _ in 0..n {
                digest.push(r.member()?);
            }
            Some(SwimWireMsg::Ack {
                seq,
                sender,
                digest,
            })
        }
        3 => Some(SwimWireMsg::PingReq {
            seq: r.u64()?,
            requester_id: r.u32()?,
            requester_addr: r.sock_addr()?,
            target_id: r.u32()?,
            target_addr: r.sock_addr()?,
        }),
        4 => Some(SwimWireMsg::PingReqAck {
            seq: r.u64()?,
            target_id: r.u32()?,
            target_epoch: r.u64()?,
            ok: r.u8()? != 0,
        }),
        _ => None,
    }
}

/// Encodes a [`RaftWireMsg`] in `GMC3` format.
#[must_use]
pub fn encode_raft_msg(msg: &RaftWireMsg) -> Vec<u8> {
    let mut w = Writer::new_v3(256);
    match msg {
        RaftWireMsg::RequestVote {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            w.u8(10);
            w.u64(*term);
            w.u32(*candidate_id);
            w.u64(*last_log_index);
            w.u64(*last_log_term);
        }
        RaftWireMsg::RequestVoteResp {
            from,
            term,
            vote_granted,
        } => {
            w.u8(11);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*vote_granted));
        }
        RaftWireMsg::AppendEntries {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
        } => {
            w.u8(12);
            w.u64(*term);
            w.u32(*leader_id);
            w.u64(*prev_log_index);
            w.u64(*prev_log_term);
            let n = entries.len().min(32) as u16;
            w.u16(n);
            for e in entries.iter().take(usize::from(n)) {
                w.log_entry(e);
            }
            w.u64(*leader_commit);
        }
        RaftWireMsg::AppendEntriesResp {
            from,
            term,
            success,
            match_index,
        } => {
            w.u8(13);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*success));
            w.u64(*match_index);
        }
        RaftWireMsg::InstallSnapshot {
            term,
            leader_id,
            snapshot,
        } => {
            w.u8(14);
            w.u64(*term);
            w.u32(*leader_id);
            w.raft_snapshot(snapshot);
        }
        RaftWireMsg::InstallSnapshotResp {
            from,
            term,
            success,
            match_index,
        } => {
            w.u8(15);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*success));
            w.u64(*match_index);
        }
        RaftWireMsg::JoinRequest {
            node_id,
            node_epoch,
            swim_addr,
            descriptor,
        } => {
            w.u8(16);
            w.u32(*node_id);
            w.u64(*node_epoch);
            w.sock_addr(*swim_addr);
            w.peer_descriptor_v3(descriptor);
        }
        RaftWireMsg::DrainComplete {
            from,
            tablet_id,
            drain_epoch,
            artifact_token,
        } => {
            w.u8(17);
            w.u32(*from);
            w.u32(*tablet_id);
            w.u64(*drain_epoch);
            w.str(artifact_token, MAX_WIRE_STRING_BYTES);
        }
    }
    w.finish()
}

/// Decodes and CRC32C-verifies a `GMC3`, `GMC2`, or legacy `GMC1` [`RaftWireMsg`].
#[must_use]
pub fn decode_raft_msg(raw: &[u8]) -> Option<RaftWireMsg> {
    let mut r = Reader::verify_frame(raw)?;
    match r.u8()? {
        10 => Some(RaftWireMsg::RequestVote {
            term: r.u64()?,
            candidate_id: r.u32()?,
            last_log_index: r.u64()?,
            last_log_term: r.u64()?,
        }),
        11 => Some(RaftWireMsg::RequestVoteResp {
            from: r.u32()?,
            term: r.u64()?,
            vote_granted: r.u8()? != 0,
        }),
        12 => {
            let term = r.u64()?;
            let leader_id = r.u32()?;
            let prev_log_index = r.u64()?;
            let prev_log_term = r.u64()?;
            let n = usize::from(r.u16()?);
            if n > 256 {
                return None;
            }
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                entries.push(r.log_entry()?);
            }
            let leader_commit = r.u64()?;
            Some(RaftWireMsg::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            })
        }
        13 => Some(RaftWireMsg::AppendEntriesResp {
            from: r.u32()?,
            term: r.u64()?,
            success: r.u8()? != 0,
            match_index: r.u64()?,
        }),
        14 => Some(RaftWireMsg::InstallSnapshot {
            term: r.u64()?,
            leader_id: r.u32()?,
            snapshot: r.raft_snapshot()?,
        }),
        15 => Some(RaftWireMsg::InstallSnapshotResp {
            from: r.u32()?,
            term: r.u64()?,
            success: r.u8()? != 0,
            match_index: r.u64()?,
        }),
        16 => Some(RaftWireMsg::JoinRequest {
            node_id: r.u32()?,
            node_epoch: r.u64()?,
            swim_addr: r.sock_addr()?,
            descriptor: r.peer_descriptor()?,
        }),
        17 => Some(RaftWireMsg::DrainComplete {
            from: r.u32()?,
            tablet_id: r.u32()?,
            drain_epoch: r.u64()?,
            artifact_token: r.str(MAX_WIRE_STRING_BYTES)?,
        }),
        _ => None,
    }
}

/// Encodes a [`HandoffWireMsg`] in `GMC3` CRC32C format.
#[must_use]
pub fn encode_handoff_msg(msg: &HandoffWireMsg) -> Vec<u8> {
    let cap = match msg {
        HandoffWireMsg::Chunk { data, .. } => 48 + data.len(),
        HandoffWireMsg::ChunkAck { .. } => 32,
    };
    let mut w = Writer::new_v3(cap);
    match msg {
        HandoffWireMsg::Chunk {
            from,
            tablet_id,
            drain_epoch,
            chunk_idx,
            total_chunks,
            total_bytes,
            full_crc32c,
            data,
        } => {
            w.u8(20);
            w.u32(from.as_u32());
            w.u32(*tablet_id);
            w.u64(*drain_epoch);
            w.u16(*chunk_idx);
            w.u16(*total_chunks);
            w.u32(*total_bytes);
            w.u32(*full_crc32c);
            let len = data.len().min(MAX_HANDOFF_CHUNK_BYTES);
            w.u32(len as u32);
            w.0.extend_from_slice(&data[..len]);
        }
        HandoffWireMsg::ChunkAck {
            from,
            tablet_id,
            drain_epoch,
            ok,
            full_crc32c,
        } => {
            w.u8(21);
            w.u32(from.as_u32());
            w.u32(*tablet_id);
            w.u64(*drain_epoch);
            w.u8(u8::from(*ok));
            w.u32(*full_crc32c);
        }
    }
    w.finish()
}

/// Decodes and CRC32C-verifies a [`HandoffWireMsg`].
#[must_use]
pub fn decode_handoff_msg(raw: &[u8]) -> Option<HandoffWireMsg> {
    let mut r = Reader::verify_frame(raw)?;
    match r.u8()? {
        20 => {
            let from = NodeId(r.u32()?);
            let tablet_id = r.u32()?;
            let drain_epoch = r.u64()?;
            let chunk_idx = r.u16()?;
            let total_chunks = r.u16()?;
            if total_chunks == 0 || chunk_idx >= total_chunks {
                return None;
            }
            let total_bytes = r.u32()?;
            let full_crc32c = r.u32()?;
            let len = r.u32()? as usize;
            if len > MAX_HANDOFF_CHUNK_BYTES {
                return None;
            }
            let data = r.take(len)?.to_vec();
            Some(HandoffWireMsg::Chunk {
                from,
                tablet_id,
                drain_epoch,
                chunk_idx,
                total_chunks,
                total_bytes,
                full_crc32c,
                data,
            })
        }
        21 => Some(HandoffWireMsg::ChunkAck {
            from: NodeId(r.u32()?),
            tablet_id: r.u32()?,
            drain_epoch: r.u64()?,
            ok: r.u8()? != 0,
            full_crc32c: r.u32()?,
        }),
        _ => None,
    }
}

/// Encodes durable Raft `PersistentState` for atomic WAL / NVMe / file storage.
#[must_use]
pub fn encode_persistent_state(
    st: &PersistentState<TopologyCommand<u32>, TopologySnapshot<u32>, u32>,
) -> Vec<u8> {
    let mut w = Writer::new_v1(512);
    w.u8(30);
    w.u64(st.current_term);
    match st.voted_for {
        Some(v) => {
            w.u8(1);
            w.u32(v);
        }
        None => w.u8(0),
    }
    let n_log = st.log.len().min(MAX_WIRE_ITEMS) as u16;
    w.u16(n_log);
    for e in st.log.iter().take(usize::from(n_log)) {
        w.log_entry(e);
    }
    match &st.snapshot {
        Some(s) => {
            w.u8(1);
            w.raft_snapshot(s);
        }
        None => w.u8(0),
    }
    w.finish()
}

/// Decodes and CRC32C-verifies persisted Raft `PersistentState`.
#[must_use]
pub fn decode_persistent_state(
    raw: &[u8],
) -> Option<PersistentState<TopologyCommand<u32>, TopologySnapshot<u32>, u32>> {
    let mut r = Reader::verify_frame(raw)?;
    if r.u8()? != 30 {
        return None;
    }
    let current_term = r.u64()?;
    let voted_for = match r.u8()? {
        0 => None,
        1 => Some(r.u32()?),
        _ => return None,
    };
    let n_log = usize::from(r.u16()?);
    if n_log > MAX_WIRE_ITEMS {
        return None;
    }
    let mut log = Vec::with_capacity(n_log);
    for _ in 0..n_log {
        log.push(r.log_entry()?);
    }
    let snapshot = match r.u8()? {
        0 => None,
        1 => Some(r.raft_snapshot()?),
        _ => return None,
    };
    Some(PersistentState {
        current_term,
        voted_for,
        log,
        snapshot,
    })
}
