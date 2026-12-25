//! Shared `std` filesystem WAL store (`raft.wal` + `tablet.wal`) over
//! [`journal_core`] with crash-atomic compaction (`write .tmp -> sync_data ->
//! rename`) used by `cluster-tokio` (via `spawn_blocking`) and tests.
//!
//! Fails closed (`InvalidData`) on corrupt non-empty headers so a damaged Raft
//! or tablet WAL is never silently truncated to empty state.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use glommio_cluster_inspect::NvmeInspect;
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, RecoveryMode, encode_event_frame, encode_segment_header, scan_segment,
};

use crate::partitioned::tablet_store::{
    TabletWalRecord, decode_tablet_wal_body, encode_tablet_wal_body,
};

const RAFT_WAL_COMPACT_FRAMES: u64 = 256;
const RAFT_WAL_COMPACT_BYTES: u64 = 512 * 1024;
const TABLET_WAL_COMPACT_FRAMES: u64 = 64;
const TABLET_WAL_COMPACT_BYTES: u64 = 256 * 1024;

/// State recovered from local `raft.wal` and `tablet.wal` on startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredLocalWal {
    /// Latest CRC32C-verified serialized Raft `PersistentState`, if any.
    pub raft_state: Option<Vec<u8>>,
    /// All intact CRC32C-verified [`TabletWalRecord`]s from `tablet.wal`.
    pub tablet_records: Vec<TabletWalRecord>,
}

/// Local filesystem CRC32C WAL store backing `raft.wal` and `tablet.wal`.
#[derive(Debug)]
pub struct LocalWalStore {
    dir: PathBuf,
    raft_path: PathBuf,
    tablet_path: PathBuf,
    raft_file: File,
    tablet_file: File,
    raft_seq: u64,
    tablet_seq: u64,
    raft_frames_since_compact: u64,
    raft_bytes_since_compact: u64,
    tablet_frames_since_compact: u64,
    tablet_bytes_since_compact: u64,
    latest_raft_payload: Option<Vec<u8>>,
    checkpointed_watermarks: BTreeMap<u32, (u64, u64)>,
    wal_frames: u64,
    wal_bytes: u64,
    last_fua_us: u64,
    max_fua_us: u64,
}

impl LocalWalStore {
    /// Opens or recovers `raft.wal` and `tablet.wal` in `dir`, returning the
    /// handle and the latest recovered serialized Raft `PersistentState` (if any).
    ///
    /// Prefer [`Self::open_with_tablet_wal`] to also recover [`TabletWalRecord`]s
    /// for `RPO = 0` crash recovery.
    pub fn open(dir: &Path) -> io::Result<(Self, Option<Vec<u8>>)> {
        let (store, recovered) = Self::open_with_tablet_wal(dir)?;
        Ok((store, recovered.raft_state))
    }

    /// Opens or recovers `raft.wal` and `tablet.wal` in `dir`, returning both
    /// the latest Raft `PersistentState` and all intact [`TabletWalRecord`]s.
    ///
    /// Fails closed with [`io::ErrorKind::InvalidData`] if a non-empty WAL has
    /// a corrupt or truncated segment header. Cleans up any orphaned `.tmp`
    /// files left by an interrupted crash-atomic compaction.
    pub fn open_with_tablet_wal(dir: &Path) -> io::Result<(Self, RecoveredLocalWal)> {
        fs::create_dir_all(dir)?;
        let raft_path = dir.join("raft.wal");
        let tablet_path = dir.join("tablet.wal");
        let _ = fs::remove_file(dir.join("raft.wal.tmp"));
        let _ = fs::remove_file(dir.join("tablet.wal.tmp"));

        let raft = open_or_recover_wal(&raft_path)?;
        let tablet = open_or_recover_wal(&tablet_path)?;

        let mut tablet_records = Vec::with_capacity(tablet.payloads.len());
        for raw in &tablet.payloads {
            if let Ok(rec) = decode_tablet_wal_body(raw) {
                tablet_records.push(rec);
            }
        }
        let latest_raft = raft.payloads.last().cloned();

        Ok((
            Self {
                dir: dir.to_path_buf(),
                raft_path,
                tablet_path,
                raft_file: raft.file,
                tablet_file: tablet.file,
                raft_seq: raft.max_seq,
                tablet_seq: tablet.max_seq,
                raft_frames_since_compact: raft.frames,
                raft_bytes_since_compact: raft.bytes,
                tablet_frames_since_compact: tablet.frames,
                tablet_bytes_since_compact: tablet.bytes,
                latest_raft_payload: latest_raft.clone(),
                checkpointed_watermarks: BTreeMap::new(),
                wal_frames: raft.frames.saturating_add(tablet.frames),
                wal_bytes: raft.bytes.saturating_add(tablet.bytes),
                last_fua_us: 0,
                max_fua_us: 0,
            },
            RecoveredLocalWal {
                raft_state: latest_raft,
                tablet_records,
            },
        ))
    }

    /// Appends and fsyncs a serialized Raft `PersistentState` frame to `raft.wal`,
    /// periodically compacting `raft.wal` crash-atomically to bound disk growth.
    pub fn append_raft(&mut self, bytes: &[u8], now_ns: u64) -> io::Result<()> {
        self.raft_seq = self.raft_seq.saturating_add(1);
        let mut frame = Vec::with_capacity(bytes.len() + 64);
        encode_event_frame(
            "raft",
            self.raft_seq,
            now_ns,
            bytes,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("raft wal encode: {e}")))?;
        let started = Instant::now();
        self.raft_file.write_all(&frame)?;
        self.raft_file.sync_data()?;
        let frame_len = frame.len() as u64;
        self.record_sync(frame_len, started.elapsed());
        self.latest_raft_payload = Some(bytes.to_vec());
        self.raft_frames_since_compact = self.raft_frames_since_compact.saturating_add(1);
        self.raft_bytes_since_compact = self.raft_bytes_since_compact.saturating_add(frame_len);
        if self.raft_frames_since_compact >= RAFT_WAL_COMPACT_FRAMES
            || self.raft_bytes_since_compact >= RAFT_WAL_COMPACT_BYTES
        {
            let _ = self.compact_raft_wal(now_ns);
        }
        Ok(())
    }

    /// Appends and fsyncs an epoch-tagged tablet mutation frame (`TWR1`) to `tablet.wal`.
    pub fn append_tablet(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> io::Result<()> {
        self.tablet_seq = self.tablet_seq.saturating_add(1);
        let pid = format!("t-{tablet_id}");
        let body = encode_tablet_wal_body(tablet_id, epoch, lsn, payload);
        let mut frame = Vec::with_capacity(body.len() + 64);
        encode_event_frame(
            &pid,
            self.tablet_seq,
            now_ns,
            &body,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("tablet wal encode: {e}")))?;
        let started = Instant::now();
        self.tablet_file.write_all(&frame)?;
        self.tablet_file.sync_data()?;
        let frame_len = frame.len() as u64;
        self.record_sync(frame_len, started.elapsed());
        self.tablet_frames_since_compact = self.tablet_frames_since_compact.saturating_add(1);
        self.tablet_bytes_since_compact = self.tablet_bytes_since_compact.saturating_add(frame_len);
        Ok(())
    }

    /// Records that `tablet_id` is durably checkpointed in S3 (or dropped when
    /// `epoch == u64::MAX`) through `(epoch, checkpointed_lsn)`, triggering
    /// crash-atomic `tablet.wal` compaction once thresholds are crossed.
    ///
    /// Returns `Ok(true)` if compaction ran.
    pub fn record_tablet_checkpoint(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        checkpointed_lsn: u64,
    ) -> io::Result<bool> {
        let entry = self
            .checkpointed_watermarks
            .entry(tablet_id)
            .or_insert((0, 0));
        if (epoch, checkpointed_lsn) > *entry {
            *entry = (epoch, checkpointed_lsn);
        }
        if self.tablet_frames_since_compact >= TABLET_WAL_COMPACT_FRAMES
            || self.tablet_bytes_since_compact >= TABLET_WAL_COMPACT_BYTES
        {
            let _ = self.compact_tablet_wal()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Crash-atomically compacts `tablet.wal` (`write tablet.wal.tmp ->
    /// sync_data -> rename -> dir sync`), pruning every record already covered
    /// by `checkpointed_watermarks` while preserving all uncheckpointed frames.
    ///
    /// Returns the number of frames retained in the compacted `tablet.wal`.
    pub fn compact_tablet_wal(&mut self) -> io::Result<usize> {
        let raw = fs::read(&self.tablet_path)?;
        let mut retained = Vec::new();
        if raw.len() >= journal_core::WAL_SEGMENT_HEADER_LEN
            && let Ok(scan) = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail)
        {
            for f in scan.frames {
                let keep = match decode_tablet_wal_body(f.payload) {
                    Ok(rec) => self
                        .checkpointed_watermarks
                        .get(&rec.tablet_id)
                        .is_none_or(|&(we, wl)| (rec.epoch, rec.lsn) > (we, wl)),
                    Err(_) => false,
                };
                if keep {
                    retained.push((
                        f.persistence_id.to_owned(),
                        f.seq_nr,
                        f.timestamp_ns,
                        f.payload.to_vec(),
                    ));
                }
            }
        }

        let tmp_path = self.dir.join("tablet.wal.tmp");
        let mut out_bytes = Vec::with_capacity(journal_core::WAL_SEGMENT_HEADER_LEN + 256);
        out_bytes.extend_from_slice(&encode_segment_header());
        for (pid, seq, ts, body) in &retained {
            encode_event_frame(pid, *seq, *ts, body, DEFAULT_MAX_FRAME_BYTES, &mut out_bytes)
                .map_err(|e| io::Error::other(format!("tablet wal compact encode: {e}")))?;
        }
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            tmp.write_all(&out_bytes)?;
            tmp.sync_data()?;
        }
        fs::rename(&tmp_path, &self.tablet_path)?;
        sync_dir_best_effort(&self.dir);
        self.tablet_file = OpenOptions::new().append(true).open(&self.tablet_path)?;
        self.tablet_frames_since_compact = retained.len() as u64;
        self.tablet_bytes_since_compact = out_bytes.len() as u64;
        Ok(retained.len())
    }

    fn compact_raft_wal(&mut self, now_ns: u64) -> io::Result<()> {
        let Some(ref latest) = self.latest_raft_payload else {
            return Ok(());
        };
        let tmp_path = self.dir.join("raft.wal.tmp");
        let mut out_bytes = Vec::with_capacity(journal_core::WAL_SEGMENT_HEADER_LEN + latest.len() + 64);
        out_bytes.extend_from_slice(&encode_segment_header());
        encode_event_frame(
            "raft",
            self.raft_seq.max(1),
            now_ns,
            latest,
            DEFAULT_MAX_FRAME_BYTES,
            &mut out_bytes,
        )
        .map_err(|e| io::Error::other(format!("raft wal compact encode: {e}")))?;
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            tmp.write_all(&out_bytes)?;
            tmp.sync_data()?;
        }
        fs::rename(&tmp_path, &self.raft_path)?;
        sync_dir_best_effort(&self.dir);
        self.raft_file = OpenOptions::new().append(true).open(&self.raft_path)?;
        self.raft_frames_since_compact = 1;
        self.raft_bytes_since_compact = out_bytes.len() as u64;
        Ok(())
    }

    /// Current on-disk byte size of `tablet.wal`.
    pub fn tablet_wal_len(&self) -> io::Result<u64> {
        Ok(fs::metadata(&self.tablet_path)?.len())
    }

    fn record_sync(&mut self, bytes: u64, elapsed: Duration) {
        let us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.wal_frames = self.wal_frames.saturating_add(1);
        self.wal_bytes = self.wal_bytes.saturating_add(bytes);
        self.last_fua_us = us;
        self.max_fua_us = self.max_fua_us.max(us);
    }

    /// Returns a [`glommio_cluster_inspect::NvmeInspect`] snapshot of WAL metrics.
    #[must_use]
    pub const fn inspect(&self) -> NvmeInspect {
        NvmeInspect {
            enabled: true,
            wal_frames: self.wal_frames,
            wal_bytes: self.wal_bytes,
            last_fua_us: self.last_fua_us,
            max_fua_us: self.max_fua_us,
        }
    }
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

struct RecoveredWalFile {
    file: File,
    max_seq: u64,
    payloads: Vec<Vec<u8>>,
    frames: u64,
    bytes: u64,
}

fn open_or_recover_wal(path: &Path) -> io::Result<RecoveredWalFile> {
    if path.exists() {
        let raw = fs::read(path)?;
        if !raw.is_empty() {
            if raw.len() < journal_core::WAL_SEGMENT_HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt truncated WAL header at {} ({} bytes < {}); refusing to wipe WAL state",
                        path.display(),
                        raw.len(),
                        journal_core::WAL_SEGMENT_HEADER_LEN
                    ),
                ));
            }
            let scan = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt WAL segment at {} ({e:?}); refusing to wipe WAL state",
                            path.display()
                        ),
                    )
                })?;
            let frames = scan.frames.len() as u64;
            let valid_len = scan.valid_end_offset as u64;
            let mut max_seq = 0u64;
            let mut payloads = Vec::with_capacity(scan.frames.len());
            for f in &scan.frames {
                max_seq = max_seq.max(f.seq_nr);
                payloads.push(f.payload.to_vec());
            }
            if scan.truncated_tail_bytes > 0 {
                let f = OpenOptions::new().write(true).open(path)?;
                f.set_len(valid_len)?;
                f.sync_data()?;
            }
            let file = OpenOptions::new().append(true).open(path)?;
            return Ok(RecoveredWalFile {
                file,
                max_seq,
                payloads,
                frames,
                bytes: valid_len,
            });
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    let hdr = encode_segment_header();
    file.write_all(&hdr)?;
    file.sync_data()?;
    let file = OpenOptions::new().append(true).open(path)?;
    Ok(RecoveredWalFile {
        file,
        max_seq: 0,
        payloads: Vec::new(),
        frames: 0,
        bytes: hdr.len() as u64,
    })
}
