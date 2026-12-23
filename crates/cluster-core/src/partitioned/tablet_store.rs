//! Pure `#![no_std]` generic virtual-tablet state store ([`PartitionState`],
//! [`TabletData`], [`TabletStore`]) with `journal-core` CRC32C snapshot
//! encoding/decoding for S3 checkpointing, direct P2P streaming, and cold-node
//! hydration, plus the built-in [`KvPartition`] key-value partition.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::fmt;

use journal_core::{decode_snapshot, encode_snapshot};

const TABLET_SNAP_MAGIC: [u8; 4] = *b"TSN1";
const MAX_TABLET_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLET_KEYS: usize = 4096;
const MAX_KEY_BYTES: usize = 256;
const MAX_VAL_BYTES: usize = 16 * 1024;

/// User-defined per-virtual-tablet partition state that can be durably
/// snapshotted via `journal-core` CRC32C framing (to S3 or direct P2P streams)
/// and hydrated onto cold or replacement cluster nodes.
pub trait PartitionState: Default + fmt::Debug + 'static {
    /// Encodes this partition's durable state into `out`.
    fn encode_snapshot(&self, out: &mut Vec<u8>);

    /// Decodes a previously encoded snapshot payload.
    fn decode_snapshot(bytes: &[u8]) -> Result<Self, &'static str>;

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

    /// Mutates `tablet_id`'s partition state, advancing its `lsn` and marking
    /// it dirty for the next checkpoint.
    pub fn mutate<R>(&mut self, tablet_id: u32, f: impl FnOnce(&mut P) -> R) -> (u64, R) {
        let t = self.tablet_mut(tablet_id);
        let res = f(&mut t.state);
        t.lsn = t.lsn.saturating_add(1);
        t.dirty = true;
        (t.lsn, res)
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
