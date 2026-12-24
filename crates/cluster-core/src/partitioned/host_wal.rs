//! Shared `std` filesystem WAL store (`raft.wal` + `tablet.wal`) over
//! [`journal_core`] used by both `cluster-tokio` and `glommio-cluster-glommio`.
//!
//! Fails closed (`InvalidData`) on corrupt non-empty headers so a damaged Raft
//! WAL is never silently truncated to empty state.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::Path,
    time::{Duration, Instant},
};

use glommio_cluster_inspect::NvmeInspect;
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, RecoveryMode, encode_event_frame, encode_segment_header, scan_segment,
};

/// Local filesystem CRC32C WAL store backing `raft.wal` and `tablet.wal`.
#[derive(Debug)]
pub struct LocalWalStore {
    raft_file: File,
    tablet_file: File,
    raft_seq: u64,
    tablet_seq: u64,
    wal_frames: u64,
    wal_bytes: u64,
    last_fua_us: u64,
    max_fua_us: u64,
}

impl LocalWalStore {
    /// Opens or recovers `raft.wal` and `tablet.wal` in `dir`, returning the
    /// handle and the latest recovered serialized Raft `PersistentState` (if any).
    ///
    /// Fails closed with [`io::ErrorKind::InvalidData`] if a non-empty WAL has
    /// a corrupt or truncated segment header.
    pub fn open(dir: &Path) -> io::Result<(Self, Option<Vec<u8>>)> {
        fs::create_dir_all(dir)?;
        let raft_path = dir.join("raft.wal");
        let tablet_path = dir.join("tablet.wal");

        let raft = open_or_recover_wal(&raft_path)?;
        let tablet = open_or_recover_wal(&tablet_path)?;

        Ok((
            Self {
                raft_file: raft.file,
                tablet_file: tablet.file,
                raft_seq: raft.max_seq,
                tablet_seq: tablet.max_seq,
                wal_frames: raft.frames.saturating_add(tablet.frames),
                wal_bytes: raft.bytes.saturating_add(tablet.bytes),
                last_fua_us: 0,
                max_fua_us: 0,
            },
            raft.last_payload,
        ))
    }

    /// Appends and fsyncs a serialized Raft `PersistentState` frame to `raft.wal`.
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
        self.record_sync(frame.len() as u64, started.elapsed());
        Ok(())
    }

    /// Appends and fsyncs a tablet mutation frame to `tablet.wal`.
    pub fn append_tablet(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> io::Result<()> {
        self.tablet_seq = self.tablet_seq.saturating_add(1);
        let pid = format!("t-{tablet_id}");
        let mut frame = Vec::with_capacity(payload.len() + 64);
        encode_event_frame(
            &pid,
            lsn.max(1),
            now_ns,
            payload,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("tablet wal encode: {e}")))?;
        let started = Instant::now();
        self.tablet_file.write_all(&frame)?;
        self.tablet_file.sync_data()?;
        self.record_sync(frame.len() as u64, started.elapsed());
        Ok(())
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

struct RecoveredWalFile {
    file: File,
    max_seq: u64,
    last_payload: Option<Vec<u8>>,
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
                        "corrupt truncated WAL header at {} ({} bytes < {}); refusing to wipe Raft state",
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
                            "corrupt WAL segment at {} ({e:?}); refusing to wipe Raft state",
                            path.display()
                        ),
                    )
                })?;
            let frames = scan.frames.len() as u64;
            let valid_len = scan.valid_end_offset as u64;
            let mut max_seq = 0u64;
            let mut recovered = None;
            for f in &scan.frames {
                max_seq = max_seq.max(f.seq_nr);
                recovered = Some(f.payload.to_vec());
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
                last_payload: recovered,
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
        last_payload: None,
        frames: 0,
        bytes: hdr.len() as u64,
    })
}
