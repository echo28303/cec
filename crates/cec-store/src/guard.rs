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
#[derive(Clone)]
pub(crate) struct PreparedBatch {
    pub seq: u64,
    pub hash: Id,
    pub records: CheckedRecords,
}
pub(crate) struct Guard {
    file: File,
    path: PathBuf,
    pub public_key: Id,
    pub nonce: Id,
    pub committed_seq: u64,
    pub committed_hash: Id,
    pub pending: Option<PreparedBatch>,
    pub batches: Vec<PreparedBatch>,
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
        let m = self.file.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub fn len(&self) -> Result<u64, StoreError> {
        Ok(self.file.metadata()?.len())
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
            public_key: head[16..48].try_into().map_err(|_| StoreError::Integrity)?,
            nonce: head[48..80].try_into().map_err(|_| StoreError::Integrity)?,
            committed_seq: 0,
            committed_hash: [0; 32],
            pending: None,
            batches: Vec::new(),
        };
        s.check_named_file()?;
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
            s.accept_frame(&body)?;
        };
        let checked = check(&s)?;
        // Validation and recovery use the same locked descriptor. Never reopen
        // a possibly replaced pathname after accepting the initialization.
        s.check_named_file()?;
        s.retain_incomplete_tail(incomplete)?;
        s.file.seek(SeekFrom::End(0))?;
        Ok((s, checked))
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
        let evidence = self
            .path
            .with_file_name(format!("incomplete-guard-tail-{offset}-{end}.bin"));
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
