//! External continuity journal. It detects a stale/missing database relative
//! to retained guard history, not coordinated rollback of every local copy.
use crate::{
    StoreError,
    codec::{self, CheckedRecords, MAX_RECORD_BYTES},
};
use cec_core::{Id, wire::Reader};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
const MAGIC: &[u8; 16] = b"CEC-CONTINUITY1\0";
const HEADER_LEN: u64 = 80;
const SEGMENT_MAGIC: &[u8; 16] = b"CEC-RETAINED-1\0\0";
/// Private selection coordinates, derived by the owning writer. Public archive
/// generation and private journal generation are deliberately separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SegmentSelection {
    pub context: cec_core::wire::Context,
    pub genesis: Id,
    pub height: u64,
    pub state: Id,
    pub root: Id,
    pub public_history: Id,
    pub public_generation: u64,
    pub generation: u64,
    pub predecessor_seq: u64,
    pub predecessor_hash: Id,
}
impl SegmentSelection {
    pub const SIZE: usize = 288;
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(Self::SIZE);
        for id in [
            self.context.network,
            self.context.config,
            self.context.profile,
            self.genesis,
        ] {
            b.extend(id);
        }
        b.extend(self.height.to_le_bytes());
        for id in [self.state, self.root, self.public_history] {
            b.extend(id);
        }
        for n in [
            self.public_generation,
            self.generation,
            self.predecessor_seq,
        ] {
            b.extend(n.to_le_bytes());
        }
        b.extend(self.predecessor_hash);
        b
    }
    pub fn decode(raw: &[u8]) -> Result<Self, StoreError> {
        let mut r = Reader::new(raw, Self::SIZE)?;
        let s = Self {
            context: cec_core::wire::Context {
                network: r.fixed()?,
                config: r.fixed()?,
                profile: r.fixed()?,
            },
            genesis: r.fixed()?,
            height: r.u64()?,
            state: r.fixed()?,
            root: r.fixed()?,
            public_history: r.fixed()?,
            public_generation: r.u64()?,
            generation: r.u64()?,
            predecessor_seq: r.u64()?,
            predecessor_hash: r.fixed()?,
        };
        r.finish()?;
        if s.generation == 0
            || s.height == 0
            || s.public_generation == 0
            || [
                s.context.network,
                s.context.config,
                s.context.profile,
                s.genesis,
                s.state,
                s.root,
                s.public_history,
                s.predecessor_hash,
            ]
            .contains(&[0; 32])
        {
            return Err(StoreError::Integrity);
        }
        Ok(s)
    }
}

#[derive(Clone)]
pub(crate) struct PreparedBatch {
    pub seq: u64,
    pub hash: Id,
    pub records: CheckedRecords,
}
pub(crate) struct Guard {
    file: File,
    path: PathBuf,
    root_path: PathBuf,
    custody_lock: Option<File>,
    pub segment_generation: u64,
    retained_bytes: u64,
    selected_segment: Option<SegmentSelection>,
    pub public_key: Id,
    pub nonce: Id,
    pub committed_seq: u64,
    pub committed_hash: Id,
    pub pending: Option<PreparedBatch>,
    pub batches: Vec<PreparedBatch>,
    retain_all_batches: bool,
}
fn effective_uid() -> Result<u32, StoreError> {
    let status = fs::read_to_string("/proc/self/status")?;
    status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(2))
        .and_then(|uid| uid.parse().ok())
        .ok_or(StoreError::Permissions)
}
pub(crate) fn check_private(path: &Path, directory: bool) -> Result<(), StoreError> {
    let m = fs::symlink_metadata(path)?;
    if m.file_type().is_symlink()
        || (if directory { !m.is_dir() } else { !m.is_file() })
        || m.uid() != effective_uid()?
        || m.permissions().mode() & 0o077 != 0
    {
        return Err(StoreError::Permissions);
    }
    Ok(())
}
pub(crate) fn sync_directory(path: &Path) -> Result<(), StoreError> {
    File::open(path)?.sync_all()?;
    Ok(())
}
pub(crate) fn write_new_private(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    sync_directory(path.parent().ok_or(StoreError::Layout)?)
}
impl Guard {
    pub(crate) fn custody_identity(&self) -> Result<(u64, u64), StoreError> {
        let m = self
            .custody_lock
            .as_ref()
            .unwrap_or(&self.file)
            .metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub fn len(&self) -> Result<u64, StoreError> {
        self.retained_bytes
            .checked_add(self.file.metadata()?.len())
            .ok_or(StoreError::Limit)
    }

    /// Exact growth for one prepare frame plus its commit frame. Both frames
    /// include their length prefix and checksum; records are already bounded.
    pub fn projected_len(&self, records: &codec::CheckedRecords) -> Result<u64, StoreError> {
        self.len()?
            .checked_add(records.encoded_len())
            .and_then(|length| length.checked_add(190))
            .ok_or(StoreError::Limit)
    }

    pub fn create(path: &Path, public_key: Id, nonce: Id) -> Result<Self, StoreError> {
        let mut header = MAGIC.to_vec();
        header.extend(public_key);
        header.extend(nonce);
        write_new_private(path, &header)?;
        let (guard, ()) = Self::open_checked(path, |guard| {
            guard.require_pristine()?;
            if guard.public_key != public_key || guard.nonce != nonce {
                return Err(StoreError::Integrity);
            }
            Ok(())
        })?;
        Ok(guard)
    }
    /// Parse under one retained exclusive lock, then authorize any recovery.
    /// The callback must bind the retained initialization to the requested
    /// context. A refusal leaves even an incomplete final frame untouched.
    pub fn open_checked<T>(
        path: &Path,
        check: impl FnOnce(&Self) -> Result<T, StoreError>,
    ) -> Result<(Self, T), StoreError> {
        let (guard, checked) = Self::open_processed(
            path,
            true,
            |_| Ok(None),
            |_, _| Ok(()),
            |g, result| {
                *result = Some(check(g)?);
                Ok(())
            },
        )?;
        Ok((guard, checked.ok_or(StoreError::Integrity)?))
    }
    /// One complete locked private audit, one bounded batch at a time. The
    /// initial and current state are owned by the caller; no serialized checked
    /// flag and no list of historical payloads/offsets is retained.
    pub fn open_fold_checked<T>(
        path: &Path,
        initialize: impl FnOnce(&Self) -> Result<T, StoreError>,
        visit: impl FnMut(&mut T, &PreparedBatch) -> Result<(), StoreError>,
        check: impl FnOnce(&Self, &mut T) -> Result<(), StoreError>,
    ) -> Result<(Self, T), StoreError> {
        Self::open_processed(path, false, initialize, visit, check)
    }
    fn open_processed<T>(
        path: &Path,
        retain_all_batches: bool,
        initialize: impl FnOnce(&Self) -> Result<T, StoreError>,
        mut visit: impl FnMut(&mut T, &PreparedBatch) -> Result<(), StoreError>,
        check: impl FnOnce(&Self, &mut T) -> Result<(), StoreError>,
    ) -> Result<(Self, T), StoreError> {
        check_private(path, false)?;
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.try_lock().map_err(|_| StoreError::Locked)?;
        let mut head = [0u8; HEADER_LEN as usize];
        file.read_exact(&mut head)?;
        if &head[..16] != MAGIC {
            return Err(StoreError::Integrity);
        }
        let mut s = Self {
            file,
            path: path.to_path_buf(),
            root_path: path.to_path_buf(),
            custody_lock: None,
            segment_generation: 0,
            retained_bytes: 0,
            selected_segment: None,
            public_key: head[16..48].try_into().map_err(|_| StoreError::Integrity)?,
            nonce: head[48..80].try_into().map_err(|_| StoreError::Integrity)?,
            committed_seq: 0,
            committed_hash: [0; 32],
            pending: None,
            batches: Vec::new(),
            retain_all_batches,
        };
        s.check_named_file()?;
        let mut folded = initialize(&s)?;
        let incomplete = loop {
            let offset = s.file.stream_position()?;
            let mut length = [0; 4];
            match s.file.read_exact(&mut length) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    break offset;
                }
                Err(e) => return Err(e.into()),
            }
            let n = u32::from_le_bytes(length) as usize;
            if !(9..=MAX_RECORD_BYTES + 128).contains(&n) {
                return Err(StoreError::Integrity);
            }
            let mut body = vec![0; n];
            let mut sum = [0; 32];
            if let Err(e) = s
                .file
                .read_exact(&mut body)
                .and_then(|()| s.file.read_exact(&mut sum))
            {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break offset;
                }
                return Err(e.into());
            }
            if codec::digest(b"CEC-GUARD-FRAME-1", &[&body]) != sum {
                return Err(StoreError::Integrity);
            }
            if body.first() == Some(&3) {
                let mut r = Reader::new(&body, 1 + SegmentSelection::SIZE + 40)?;
                r.u8()?;
                let selection = SegmentSelection::decode(r.take(SegmentSelection::SIZE)?)?;
                let seq = r.u64()?;
                let hash = r.fixed()?;
                r.finish()?;
                if s.file.stream_position()? != s.file.metadata()?.len() {
                    return Err(StoreError::Integrity);
                }
                s.follow_segment(&selection, seq, hash)?;
            } else {
                let previous = s.committed_seq;
                s.accept_frame(&body)?;
                if s.committed_seq != previous {
                    visit(&mut folded, s.batches.last().ok_or(StoreError::Integrity)?)?;
                }
            }
        };
        check(&s, &mut folded)?;
        // Validation and recovery use the same locked descriptor. Never reopen
        // a possibly replaced pathname after accepting the initialization.
        s.check_named_file()?;
        s.retain_incomplete_tail(incomplete)?;
        s.file.seek(SeekFrom::End(0))?;
        Ok((s, folded))
    }
    fn segment_path(&self, generation: u64) -> PathBuf {
        self.root_path
            .with_file_name(format!("cec-continuity-segment-{generation:020}.bin"))
    }
    fn segment_header(&self, selection: &SegmentSelection, seq: u64, hash: Id) -> Vec<u8> {
        let mut h = SEGMENT_MAGIC.to_vec();
        h.extend(self.public_key);
        h.extend(self.nonce);
        h.extend(selection.encode());
        h.extend(seq.to_le_bytes());
        h.extend(hash);
        h
    }
    fn check_segment_selection(
        &self,
        selection: &SegmentSelection,
        seq: u64,
        hash: Id,
    ) -> Result<(), StoreError> {
        if selection.generation
            != self
                .segment_generation
                .checked_add(1)
                .ok_or(StoreError::Limit)?
            || self.pending.is_some()
            || seq != self.committed_seq
            || hash != self.committed_hash
            || selection.predecessor_seq.checked_add(1) != Some(seq)
        {
            return Err(StoreError::Integrity);
        }
        let last = self.batches.last().ok_or(StoreError::Integrity)?;
        let previous = self.batches.iter().rev().nth(1).map_or([0; 32], |b| b.hash);
        if previous != selection.predecessor_hash || last.seq != seq {
            return Err(StoreError::Integrity);
        }
        let key = codec::event_key(seq);
        let record = last
            .records
            .records()
            .iter()
            .find(|r| r.family == 0 && r.key == key)
            .ok_or(StoreError::Integrity)?;
        if crate::events::Event::decode(&record.value)?
            != crate::events::Event::RetainedSegment(selection.clone())
        {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }
    fn follow_segment(
        &mut self,
        selection: &SegmentSelection,
        seq: u64,
        hash: Id,
    ) -> Result<(), StoreError> {
        self.check_segment_selection(selection, seq, hash)?;
        let path = self.segment_path(selection.generation);
        check_private(&path, false)?;
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let expected = self.segment_header(selection, seq, hash);
        let mut header = vec![0; expected.len()];
        file.read_exact(&mut header)?;
        if header != expected {
            return Err(StoreError::Integrity);
        }
        self.retained_bytes = self
            .retained_bytes
            .checked_add(self.file.metadata()?.len())
            .ok_or(StoreError::Limit)?;
        let old = std::mem::replace(&mut self.file, file);
        if self.custody_lock.is_none() {
            self.custody_lock = Some(old);
        }
        self.path = path;
        self.segment_generation = selection.generation;
        self.selected_segment = Some(selection.clone());
        self.check_named_file()
    }
    pub const SEGMENT_SELECTION_BYTES: u64 = (16
        + 32
        + 32
        + SegmentSelection::SIZE
        + 8
        + 32
        + 4
        + 1
        + SegmentSelection::SIZE
        + 8
        + 32
        + 32) as u64;
    /// Publish the successor before sealing its predecessor. An orphan prepared
    /// successor is reused only with exact bytes; the predecessor is never removed.
    pub fn select_segment(&mut self, selection: &SegmentSelection) -> Result<(), StoreError> {
        if self.segment_generation == selection.generation {
            return if self.selected_segment.as_ref() == Some(selection) {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        let (seq, hash) = (self.committed_seq, self.committed_hash);
        self.check_segment_selection(selection, seq, hash)?;
        let path = self.segment_path(selection.generation);
        let header = self.segment_header(selection, seq, hash);
        if path.exists() {
            check_private(&path, false)?;
            if fs::metadata(&path)?.len() != header.len() as u64 || fs::read(&path)? != header {
                return Err(StoreError::Integrity);
            }
        } else {
            write_new_private(&path, &header)?;
        }
        let mut seal = vec![3];
        seal.extend(selection.encode());
        seal.extend(seq.to_le_bytes());
        seal.extend(hash);
        self.append(&seal)?;
        self.follow_segment(selection, seq, hash)
    }
    pub fn bound_retained_batches(&mut self) {
        self.retain_all_batches = false;
        while self.batches.len() > 2 {
            self.batches.remove(0);
        }
    }
    pub fn require_pristine(&self) -> Result<(), StoreError> {
        if self.committed_seq != 0
            || self.pending.is_some()
            || !self.batches.is_empty()
            || self.len()? != HEADER_LEN
        {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    }
    fn check_named_file(&self) -> Result<(), StoreError> {
        check_private(&self.path, false)?;
        let named = fs::symlink_metadata(&self.path)?;
        let opened = self.file.metadata()?;
        if !opened.is_file()
            || named.dev() != opened.dev()
            || named.ino() != opened.ino()
            || opened.uid() != effective_uid()?
            || opened.permissions().mode() & 0o077 != 0
        {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }
    fn retain_incomplete_tail(&mut self, offset: u64) -> Result<(), StoreError> {
        let end = self.file.metadata()?.len();
        if end == offset {
            return Ok(());
        }
        if end - offset > (MAX_RECORD_BYTES + 164) as u64 {
            return Err(StoreError::Integrity);
        }
        self.file.seek(SeekFrom::Start(offset))?;
        let mut tail = Vec::new();
        self.file.read_to_end(&mut tail)?;
        let evidence = self.path.with_file_name(format!(
            "incomplete-guard-tail-{}-{offset}-{end}.bin",
            self.segment_generation
        ));
        if evidence.exists() {
            if fs::read(&evidence)? != tail {
                return Err(StoreError::Integrity);
            }
        } else {
            write_new_private(&evidence, &tail)?;
        }
        self.file.set_len(offset)?;
        self.file.sync_all()?;
        Ok(())
    }
    fn accept_frame(&mut self, body: &[u8]) -> Result<(), StoreError> {
        let mut r = Reader::new(body, MAX_RECORD_BYTES + 128)?;
        let kind = r.u8()?;
        let seq = r.u64()?;
        match kind {
            1 => {
                self.check_prepare_sequence(seq)?;
                let previous = r.fixed::<32>()?;
                let hash = r.fixed::<32>()?;
                let raw = r.bytes(MAX_RECORD_BYTES)?;
                r.finish()?;
                if previous != self.committed_hash
                    || codec::digest(b"CEC-GUARD-EVENT-1", &[&seq.to_le_bytes(), &previous, raw])
                        != hash
                {
                    return Err(StoreError::Integrity);
                }
                let records = CheckedRecords::new(codec::decode_records(raw)?)?;
                self.accept_prepared(previous, PreparedBatch { seq, hash, records })?;
            }
            2 => {
                let hash = r.fixed::<32>()?;
                r.finish()?;
                self.accept_commit(seq, hash)?;
            }
            _ => return Err(StoreError::Integrity),
        }
        Ok(())
    }
    fn check_prepare_sequence(&self, seq: u64) -> Result<(), StoreError> {
        if self.pending.is_some()
            || seq != self.committed_seq.checked_add(1).ok_or(StoreError::Limit)?
        {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }
    fn accept_prepared(&mut self, previous: Id, batch: PreparedBatch) -> Result<(), StoreError> {
        self.check_prepare_sequence(batch.seq)?;
        if previous != self.committed_hash {
            return Err(StoreError::Integrity);
        }
        self.pending = Some(batch);
        Ok(())
    }
    fn accept_commit(&mut self, seq: u64, hash: Id) -> Result<(), StoreError> {
        let pending = self.pending.take().ok_or(StoreError::Integrity)?;
        if seq != pending.seq || hash != pending.hash {
            return Err(StoreError::Integrity);
        }
        self.committed_seq = seq;
        self.committed_hash = hash;
        self.batches.push(pending);
        if !self.retain_all_batches && self.batches.len() > 2 {
            self.batches.remove(0);
        }
        Ok(())
    }
    // Disk replay parses retained bytes independently. Live callers install the
    // typed transition only after these exact frame bytes have been synchronized.
    fn append(&mut self, body: &[u8]) -> Result<(), StoreError> {
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&(body.len() as u32).to_le_bytes())?;
        self.file.write_all(body)?;
        self.file
            .write_all(&codec::digest(b"CEC-GUARD-FRAME-1", &[body]))?;
        self.file.sync_all()?;
        Ok(())
    }
    pub fn prepare(&mut self, records: &CheckedRecords) -> Result<PreparedBatch, StoreError> {
        if self.pending.is_some() {
            return Err(StoreError::Integrity);
        }
        let raw = codec::encode_records(records.records())?;
        let seq = self.committed_seq.checked_add(1).ok_or(StoreError::Limit)?;
        let previous = self.committed_hash;
        let hash = codec::digest(b"CEC-GUARD-EVENT-1", &[&seq.to_le_bytes(), &previous, &raw]);
        let mut body = vec![1];
        body.extend(seq.to_le_bytes());
        body.extend(previous);
        body.extend(hash);
        // Frame overhead is separate from the bounded batch payload.
        body.extend(
            u32::try_from(raw.len())
                .map_err(|_| StoreError::Limit)?
                .to_le_bytes(),
        );
        body.extend(raw);
        let batch = PreparedBatch {
            seq,
            hash,
            records: records.clone(),
        };
        self.append(&body)?;
        self.accept_prepared(previous, batch.clone())?;
        Ok(batch)
    }
    pub fn commit(&mut self) -> Result<(), StoreError> {
        let p = self.pending.as_ref().ok_or(StoreError::Integrity)?;
        let (seq, hash) = (p.seq, p.hash);
        let mut body = vec![2];
        body.extend(p.seq.to_le_bytes());
        body.extend(p.hash);
        self.append(&body)?;
        self.accept_commit(seq, hash)
    }
}

#[cfg(test)]
#[path = "guard_efficiency_tests.rs"]
mod efficiency_tests;

#[cfg(test)]
#[path = "guard_segment_tests.rs"]
mod segment_tests;
