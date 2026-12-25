//! Pure `#![no_std]` generic virtual-tablet state store ([`PartitionState`],
//! [`TabletData`], [`TabletStore`]) with `journal-core` CRC32C snapshot
//! encoding/decoding for S3 checkpointing, direct P2P streaming, and cold-node
//! hydration, plus the built-in [`KvPartition`] key-value partition.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::fmt;

use journal_core::{decode_snapshot, encode_snapshot};

const TABLET_SNAP_MAGIC: [u8; 4] = *b"TSN1";
const TABLET_WAL_RECORD_MAGIC: [u8; 4] = *b"TWR1";
const TABLET_WAL_HEADER_LEN: usize = 24;
const KV_WAL_OP_PUT: u8 = 1;
const KV_WAL_OP_REMOVE: u8 = 2;
const MAX_TABLET_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLET_WAL_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_TABLET_KEYS: usize = 4096;
const MAX_KEY_BYTES: usize = 256;
const MAX_VAL_BYTES: usize = 16 * 1024;

/// One durable virtual-tablet WAL mutation record persisted via `journal-core`
/// CRC32C framing across Tokio, Linux `io_uring`, Bare-Metal NVMe, and DST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabletWalRecord {
    /// Virtual tablet ID (`0..num_tablets`).
    pub tablet_id: u32,
    /// Committed ownership epoch at which this mutation was accepted.
    pub epoch: u64,
    /// Monotonic per-tablet mutation LSN (`>= 1`).
    pub lsn: u64,
    /// Application-defined WAL mutation payload (passed to [`PartitionState::apply_wal_record`]).
    pub payload: Vec<u8>,
}

/// Encodes a [`TabletWalRecord`] body (`TWR1` magic + `tablet_id` + `epoch` +
/// `lsn` + raw app payload) suitable for storing inside a CRC32C `journal-core`
/// WAL event frame.
#[must_use]
pub fn encode_tablet_wal_body(
    tablet_id: u32,
    epoch: u64,
    lsn: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TABLET_WAL_HEADER_LEN + payload.len());
    out.extend_from_slice(&TABLET_WAL_RECORD_MAGIC);
    out.extend_from_slice(&tablet_id.to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes a [`TabletWalRecord`] previously produced by [`encode_tablet_wal_body`].
pub fn decode_tablet_wal_body(raw: &[u8]) -> Result<TabletWalRecord, &'static str> {
    if raw.len() < TABLET_WAL_HEADER_LEN || raw[..4] != TABLET_WAL_RECORD_MAGIC {
        return Err("invalid tablet WAL record header");
    }
    let payload_len = raw.len() - TABLET_WAL_HEADER_LEN;
    if payload_len > MAX_TABLET_WAL_PAYLOAD_BYTES {
        return Err("tablet WAL payload exceeds max size");
    }
    let tablet_id = u32::from_le_bytes(raw[4..8].try_into().map_err(|_| "tablet_id")?);
    let epoch = u64::from_le_bytes(raw[8..16].try_into().map_err(|_| "epoch")?);
    let lsn = u64::from_le_bytes(raw[16..24].try_into().map_err(|_| "lsn")?);
    Ok(TabletWalRecord {
        tablet_id,
        epoch,
        lsn,
        payload: raw[TABLET_WAL_HEADER_LEN..].to_vec(),
    })
}

/// User-defined per-virtual-tablet partition state that can be durably
/// snapshotted via `journal-core` CRC32C framing (to S3 or direct P2P streams),
/// replayed from local CRC32C WAL records on crash recovery (`RPO = 0`), and
/// hydrated onto cold or replacement cluster nodes.
pub trait PartitionState: Default + fmt::Debug + 'static {
    /// Encodes this partition's durable state into `out`.
    fn encode_snapshot(&self, out: &mut Vec<u8>);

    /// Decodes a previously encoded snapshot payload.
    fn decode_snapshot(bytes: &[u8]) -> Result<Self, &'static str>;

    /// Applies one durable WAL mutation record payload during crash recovery
    /// or staged Persist-Before-ACK commit.
    ///
    /// Fails closed by default so applications emitting WAL payloads cannot
    /// silently drop mutations on crash recovery.
    fn apply_wal_record(&mut self, _payload: &[u8]) -> Result<(), &'static str> {
        Err("wal replay not implemented for partition state")
    }

    /// Number of logical keys or entities currently held in this partition.
    fn item_count(&self) -> u64 {
        0
    }
}

/// Built-in key-value partition state (`BTreeMap<String, Vec<u8>>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KvPartition {
    /// Stored key-value entries belonging to this virtual tablet.
    pub entries: BTreeMap<String, Vec<u8>>,
}

impl KvPartition {
    /// Inserts or updates `(key, value)`.
    pub fn put(&mut self, key: String, value: Vec<u8>) {
        self.entries.insert(key, value);
    }

    /// Reads `key` if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// Removes `key` if present.
    pub fn remove(&mut self, key: &str) -> Option<Vec<u8>> {
        self.entries.remove(key)
    }

    /// Encodes a binary-safe length-prefixed `PUT(key, value)` WAL record.
    #[must_use]
    pub fn encode_wal_put(key: &str, value: &[u8]) -> Vec<u8> {
        let kb = key.as_bytes();
        let mut out = Vec::with_capacity(1 + 2 + kb.len() + 4 + value.len());
        out.push(KV_WAL_OP_PUT);
        out.extend_from_slice(&(kb.len().min(u16::MAX as usize) as u16).to_le_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(value.len().min(u32::MAX as usize) as u32).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    /// Encodes a binary-safe length-prefixed `REMOVE(key)` WAL record.
    #[must_use]
    pub fn encode_wal_remove(key: &str) -> Vec<u8> {
        let kb = key.as_bytes();
        let mut out = Vec::with_capacity(1 + 2 + kb.len());
        out.push(KV_WAL_OP_REMOVE);
        out.extend_from_slice(&(kb.len().min(u16::MAX as usize) as u16).to_le_bytes());
        out.extend_from_slice(kb);
        out
    }
}

impl PartitionState for KvPartition {
    fn encode_snapshot(&self, out: &mut Vec<u8>) {
        encode_entries_payload(&self.entries, out);
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self, &'static str> {
        Ok(Self {
            entries: decode_entries_payload(bytes)?,
        })
    }

    fn apply_wal_record(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        if payload.len() < 3 {
            return Err("truncated kv WAL record");
        }
        let op = payload[0];
        let klen = usize::from(u16::from_le_bytes([payload[1], payload[2]]));
        if klen == 0 || klen > MAX_KEY_BYTES || 3 + klen > payload.len() {
            return Err("invalid kv WAL key slice");
        }
        let key = core::str::from_utf8(&payload[3..3 + klen]).map_err(|_| "non-UTF-8 kv WAL key")?;
        let pos = 3 + klen;
        match op {
            KV_WAL_OP_PUT => {
                if pos + 4 > payload.len() {
                    return Err("truncated kv WAL value length");
                }
                let vlen = u32::from_le_bytes(
                    payload[pos..pos + 4].try_into().map_err(|_| "vlen")?,
                ) as usize;
                let vstart = pos + 4;
                if vlen > MAX_VAL_BYTES || vstart + vlen != payload.len() {
                    return Err("invalid kv WAL value slice");
                }
                if !self.entries.contains_key(key) && self.entries.len() >= MAX_TABLET_KEYS {
                    return Err("kv tablet exceeds max key limit");
                }
                self.entries
                    .insert(String::from(key), payload[vstart..].to_vec());
                Ok(())
            }
            KV_WAL_OP_REMOVE => {
                if pos != payload.len() {
                    return Err("trailing bytes in kv WAL remove record");
                }
                self.entries.remove(key);
                Ok(())
            }
            _ => Err("unknown kv WAL record op"),
        }
    }

    fn item_count(&self) -> u64 {
        self.entries.len() as u64
    }
}

/// Local in-memory state of one hosted virtual tablet (`0..num_tablets`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabletData<P: PartitionState = KvPartition> {
    /// Application-defined partition state for this virtual tablet.
    pub state: P,
    /// Monotonic mutation sequence number for this tablet.
    pub lsn: u64,
    /// Monotonic LSN reservation floor so WAL-written LSNs are never reused even
    /// if a post-WAL commit is aborted due to quorum loss.
    pub next_lsn_floor: u64,
    /// `true` if mutated since the last successful checkpoint.
    pub dirty: bool,
    /// `true` while a newly assigned owner is hydrating this tablet.
    pub hydrating: bool,
    /// Monotonic uptime (ns) of the last checkpoint attempt or completion.
    pub last_checkpoint_ns: u64,
    /// Latest S3 snapshot object key written or loaded for this tablet.
    pub last_s3_key: Option<String>,
    /// Normalized ETag of [`Self::last_s3_key`].
    pub last_s3_etag: Option<String>,
}

/// Collection of locally hosted virtual tablets keyed by `tablet_id`.
#[derive(Clone, Debug)]
pub struct TabletStore<P: PartitionState = KvPartition> {
    tablets: BTreeMap<u32, TabletData<P>>,
}

impl<P: PartitionState> Default for TabletStore<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: PartitionState> TabletStore<P> {
    /// Creates an empty [`TabletStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tablets: BTreeMap::new(),
        }
    }

    /// Borrows the state for `tablet_id`, if hosted locally.
    #[inline]
    #[must_use]
    pub fn get_tablet(&self, tablet_id: u32) -> Option<&TabletData<P>> {
        self.tablets.get(&tablet_id)
    }

    /// Mutably borrows or initializes local state for `tablet_id`.
    #[inline]
    pub fn tablet_mut(&mut self, tablet_id: u32) -> &mut TabletData<P> {
        self.tablets.entry(tablet_id).or_default()
    }

    /// Returns the next monotonic LSN to allocate for `tablet_id`.
    #[inline]
    #[must_use]
    pub fn next_lsn(&self, tablet_id: u32) -> u64 {
        self.tablets
            .get(&tablet_id)
            .map_or(1, |t| t.lsn.max(t.next_lsn_floor).saturating_add(1))
    }

    /// Advances `next_lsn_floor` for `tablet_id` so an LSN that already reached
    /// durable storage is never reused by a later write.
    #[inline]
    pub fn bump_lsn_floor(&mut self, tablet_id: u32, lsn: u64) {
        let t = self.tablet_mut(tablet_id);
        t.next_lsn_floor = t.next_lsn_floor.max(lsn);
    }

    /// Mutates `tablet_id`'s partition state, advancing its `lsn` and marking
    /// it dirty for the next checkpoint.
    pub fn mutate<R>(&mut self, tablet_id: u32, f: impl FnOnce(&mut P) -> R) -> (u64, R) {
        let t = self.tablet_mut(tablet_id);
        let res = f(&mut t.state);
        t.lsn = t.lsn.max(t.next_lsn_floor).saturating_add(1);
        t.next_lsn_floor = t.lsn;
        t.dirty = true;
        (t.lsn, res)
    }

    /// Applies one committed WAL mutation record into `tablet_id`, advancing
    /// `lsn` and marking the tablet dirty for S3 checkpointing.
    pub fn apply_committed_wal(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        payload: &[u8],
    ) -> Result<u64, &'static str> {
        let t = self.tablet_mut(tablet_id);
        t.state.apply_wal_record(payload)?;
        t.lsn = t.lsn.max(lsn);
        t.next_lsn_floor = t.next_lsn_floor.max(lsn);
        t.dirty = true;
        Ok(t.state.item_count())
    }

    /// Encodes a CRC32C-authenticated candidate snapshot of `tablet_id` with
    /// `wal_payload` tentatively applied at `candidate_lsn`, WITHOUT mutating
    /// live in-memory state (used by synchronous `?durable=s3` write-through).
    pub fn encode_candidate_snapshot(
        &self,
        tablet_id: u32,
        candidate_lsn: u64,
        wal_payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let mut cur_payload = Vec::new();
        match self.tablets.get(&tablet_id) {
            Some(t) => t.state.encode_snapshot(&mut cur_payload),
            None => P::default().encode_snapshot(&mut cur_payload),
        }
        let mut candidate = P::decode_snapshot(&cur_payload)?;
        candidate.apply_wal_record(wal_payload)?;
        let mut next_payload = Vec::new();
        candidate.encode_snapshot(&mut next_payload);
        let persistence_id = format!("tablet-{tablet_id:04}");
        let mut out = Vec::with_capacity(64 + next_payload.len());
        encode_snapshot(
            &persistence_id,
            candidate_lsn,
            0,
            &next_payload,
            MAX_TABLET_SNAPSHOT_BYTES,
            &mut out,
        )
        .map_err(|_| "candidate tablet snapshot exceeds max size")?;
        Ok(out)
    }

    /// Replays all local [`TabletWalRecord`]s matching `tablet_id`,
    /// `expected_epoch`, and `lsn > min_lsn_exclusive` in ascending LSN order.
    ///
    /// Marks the tablet `dirty = true` whenever at least one record is replayed
    /// so recovered WAL mutations are promptly checkpointed to S3.
    pub fn replay_wal_records(
        &mut self,
        tablet_id: u32,
        records: &[TabletWalRecord],
        expected_epoch: u64,
        min_lsn_exclusive: u64,
    ) -> Result<usize, &'static str> {
        let mut idxs: Vec<(u64, usize)> = records
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.tablet_id == tablet_id
                    && r.epoch == expected_epoch
                    && r.lsn > min_lsn_exclusive
            })
            .map(|(i, r)| (r.lsn, i))
            .collect();
        if idxs.is_empty() {
            return Ok(0);
        }
        idxs.sort_unstable();
        let t = self.tablet_mut(tablet_id);
        let mut replayed = 0usize;
        for (lsn, idx) in idxs {
            t.state.apply_wal_record(&records[idx].payload)?;
            t.lsn = t.lsn.max(lsn);
            t.next_lsn_floor = t.next_lsn_floor.max(lsn);
            t.dirty = true;
            replayed = replayed.saturating_add(1);
        }
        Ok(replayed)
    }

    /// Marks `tablet_id` as currently hydrating.
    pub fn mark_hydrating(&mut self, tablet_id: u32) {
        let t = self.tablet_mut(tablet_id);
        t.hydrating = true;
    }

    /// Removes local state for a tablet that finished draining to another node.
    pub fn drop_tablet(&mut self, tablet_id: u32) {
        self.tablets.remove(&tablet_id);
    }

    /// Returns all currently hosted `(tablet_id, &TabletData<P>)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &TabletData<P>)> {
        self.tablets.iter().map(|(&id, data)| (id, data))
    }

    /// Encodes `tablet_id` into a CRC32C-authenticated `journal-core` snapshot blob.
    #[must_use]
    pub fn encode_tablet_snapshot(&self, tablet_id: u32) -> (u64, Vec<u8>) {
        let persistence_id = format!("tablet-{tablet_id:04}");
        let mut payload = Vec::new();
        let lsn = match self.tablets.get(&tablet_id) {
            Some(t) => {
                t.state.encode_snapshot(&mut payload);
                t.lsn
            }
            None => {
                P::default().encode_snapshot(&mut payload);
                0
            }
        };
        let mut out = Vec::with_capacity(64 + payload.len());
        let _ = encode_snapshot(
            &persistence_id,
            lsn,
            0,
            &payload,
            MAX_TABLET_SNAPSHOT_BYTES,
            &mut out,
        );
        (lsn, out)
    }

    /// Encodes an empty default partition snapshot for `tablet_id` at `lsn = 0`
    /// into a CRC32C-authenticated `journal-core` snapshot blob (used for
    /// S3 epoch-fencing on cold or failover activation).
    #[must_use]
    pub fn encode_empty_snapshot(tablet_id: u32) -> Vec<u8> {
        let persistence_id = format!("tablet-{tablet_id:04}");
        let mut payload = Vec::new();
        P::default().encode_snapshot(&mut payload);
        let mut out = Vec::with_capacity(64 + payload.len());
        let _ = encode_snapshot(
            &persistence_id,
            0,
            0,
            &payload,
            MAX_TABLET_SNAPSHOT_BYTES,
            &mut out,
        );
        out
    }

    /// Validates the CRC32C frame and partition payload of `raw_snapshot`
    /// without mutating local state (used by Core 0 before forwarding an S3
    /// snapshot to a sibling RSS core so corrupt blobs fail closed and retry).
    pub fn validate_tablet_snapshot(raw_snapshot: &[u8]) -> Result<u64, &'static str> {
        let decoded = decode_snapshot(raw_snapshot, MAX_TABLET_SNAPSHOT_BYTES)
            .map_err(|_| "corrupt tablet snapshot CRC32C")?;
        let _ = P::decode_snapshot(decoded.payload)?;
        Ok(decoded.seq_nr)
    }

    /// Decodes and CRC32C-verifies a `journal-core` tablet snapshot blob and
    /// installs it into `tablet_id` (clearing `hydrating` and `dirty`).
    pub fn install_tablet_snapshot(
        &mut self,
        tablet_id: u32,
        raw_snapshot: &[u8],
        s3_key: Option<String>,
        s3_etag: Option<String>,
        now_ns: u64,
    ) -> Result<u64, &'static str> {
        let decoded = decode_snapshot(raw_snapshot, MAX_TABLET_SNAPSHOT_BYTES)
            .map_err(|_| "corrupt tablet snapshot CRC32C")?;
        let state = P::decode_snapshot(decoded.payload)?;
        let lsn = decoded.seq_nr;
        let t = self.tablet_mut(tablet_id);
        t.state = state;
        t.lsn = lsn;
        t.next_lsn_floor = t.next_lsn_floor.max(lsn);
        t.dirty = false;
        t.hydrating = false;
        t.last_checkpoint_ns = now_ns;
        t.last_s3_key = s3_key;
        t.last_s3_etag = s3_etag;
        Ok(lsn)
    }
}

impl TabletStore<KvPartition> {
    /// Inserts or updates `(key, value)` in `tablet_id`, returning the new `lsn`.
    pub fn put(&mut self, tablet_id: u32, key: String, value: Vec<u8>) -> u64 {
        self.mutate(tablet_id, |kv| kv.put(key, value)).0
    }

    /// Reads `key` from `tablet_id`.
    #[must_use]
    pub fn get(&self, tablet_id: u32, key: &str) -> Option<&[u8]> {
        self.tablets
            .get(&tablet_id)
            .and_then(|t| t.state.get(key))
    }
}

/// Builds the lexicographically sortable S3 prefix for all snapshots of `tablet_id`.
#[must_use]
pub fn tablet_snapshot_prefix(cluster_name: &str, tablet_id: u32) -> String {
    format!("clusters/{cluster_name}/tablets/tablet-{tablet_id:04}/")
}

/// Builds the exact lexicographically sortable S3 object key for a tablet checkpoint.
#[must_use]
pub fn tablet_snapshot_key(cluster_name: &str, tablet_id: u32, epoch: u64, lsn: u64) -> String {
    format!(
        "clusters/{cluster_name}/tablets/tablet-{tablet_id:04}/epoch-{epoch:08}-lsn-{lsn:08}.snap"
    )
}

/// Parses the ownership fencing epoch from an S3 tablet snapshot key created by
/// [`tablet_snapshot_key`] (`.../epoch-<N>-lsn-<M>.snap`).
#[must_use]
pub fn parse_snapshot_key_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let rest = fname.strip_prefix("epoch-")?;
    let (epoch_str, _) = rest.split_once("-lsn-")?;
    epoch_str.parse::<u64>().ok()
}

fn encode_entries_payload(entries: &BTreeMap<String, Vec<u8>>, out: &mut Vec<u8>) {
    out.reserve(8 + entries.len() * 32);
    out.extend_from_slice(&TABLET_SNAP_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (k, v) in entries {
        let kb = k.as_bytes();
        out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
}

fn decode_entries_payload(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    if raw.len() < 8 || raw[..4] != TABLET_SNAP_MAGIC {
        return Err("invalid tablet snapshot payload magic");
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().map_err(|_| "truncated count")?) as usize;
    if count > MAX_TABLET_KEYS {
        return Err("tablet snapshot exceeds max key limit");
    }
    let mut pos = 8usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        if pos + 2 > raw.len() {
            return Err("truncated tablet key length");
        }
        let klen = usize::from(u16::from_le_bytes(
            raw[pos..pos + 2].try_into().map_err(|_| "klen")?,
        ));
        pos += 2;
        if klen > MAX_KEY_BYTES || pos + klen > raw.len() {
            return Err("invalid tablet key slice");
        }
        let key = String::from(
            core::str::from_utf8(&raw[pos..pos + klen]).map_err(|_| "non-UTF-8 tablet key")?,
        );
        pos += klen;
        if pos + 4 > raw.len() {
            return Err("truncated tablet value length");
        }
        let vlen = u32::from_le_bytes(raw[pos..pos + 4].try_into().map_err(|_| "vlen")?) as usize;
        pos += 4;
        if vlen > MAX_VAL_BYTES || pos + vlen > raw.len() {
            return Err("invalid tablet value slice");
        }
        let val = raw[pos..pos + vlen].to_vec();
        pos += vlen;
        map.insert(key, val);
    }
    Ok(map)
}
