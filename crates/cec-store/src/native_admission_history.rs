//! Checked native admission source: complete contiguous Stage records are
//! authenticated by the owning ledger replay, not by this framing reader.
use super::financial_history::{BootstrapReceipt, FinancialBootstrap};
use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
const OFFSET_HEADER: &[u8] = b"CEC-NATIVE-ADMISSION-OFFSETS-v1\0";
/// Born in this process while the complete framed source is walked. No reader
/// imports an offset index or a persisted trusted bit. Its sealed FD token
/// binds the exact whole-index digest and full native source EOF receipt.
struct OffsetIndex {
    writer: Option<File>,
    checked: Option<FinancialBootstrap>,
    path: std::path::PathBuf,
    count: u64,
    digest: Id,
    receipt: Option<BootstrapReceipt>,
}
impl OffsetIndex {
    fn position(&mut self, height: u64, offset: u64, frame_hash: Id) -> Result<(), StoreError> {
        let position = height
            .checked_sub(1)
            .and_then(|n| n.checked_mul(40))
            .and_then(|n| n.checked_add(OFFSET_HEADER.len() as u64))
            .ok_or(StoreError::Limit)?;
        let mut expected = offset.to_le_bytes().to_vec();
        expected.extend(frame_hash);
        if height <= self.count {
            let raw = if let Some(source) = &self.checked {
                source.read(position, 40)?
            } else {
                let file = self.writer.as_mut().ok_or(StoreError::Integrity)?;
                file.seek(SeekFrom::Start(position))?;
                let mut raw = vec![0; 40];
                file.read_exact(&mut raw)?;
                raw
            };
            if raw != expected {
                return Err(StoreError::Integrity);
            }
        } else {
            if self.count.checked_add(1) != Some(height) {
                return Err(StoreError::HistoryUnavailable);
            }
            let cpath = std::ffi::CString::new(self.path.as_os_str().as_encoded_bytes())
                .map_err(|_| StoreError::Configuration)?;
            let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            if unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let stat = unsafe { stat.assume_init() };
            if (stat.f_bavail as u128) * (stat.f_frsize as u128) < 64 * 1024 * 1024
                || stat.f_favail < 4096
            {
                return Err(StoreError::Busy);
            }
            let file = self.writer.as_mut().ok_or(StoreError::Integrity)?;
            file.seek(SeekFrom::Start(position))?;
            file.write_all(&expected)?;
            self.digest = codec::digest(b"CEC-NATIVE-OFFSET-INDEX-v1", &[&self.digest, &expected]);
            self.count = height;
        }
        Ok(())
    }
    fn seal(&mut self, receipt: BootstrapReceipt) -> Result<(), StoreError> {
        if receipt.count != self.count || self.receipt.is_some_and(|old| old != receipt) {
            return Err(StoreError::HistoryUnavailable);
        }
        if self.checked.is_none() {
            let mut file = self.writer.take().ok_or(StoreError::Integrity)?;
            file.sync_all()?;
            let size = self
                .count
                .checked_mul(40)
                .and_then(|n| n.checked_add(OFFSET_HEADER.len() as u64))
                .ok_or(StoreError::Limit)?;
            if file.metadata()?.len() != size {
                return Err(StoreError::Integrity);
            }
            file.seek(SeekFrom::Start(0))?;
            let mut header = vec![0; OFFSET_HEADER.len()];
            file.read_exact(&mut header)?;
            if header != OFFSET_HEADER {
                return Err(StoreError::Integrity);
            }
            let mut digest = codec::digest(b"CEC-NATIVE-OFFSET-INDEX-v1", &[OFFSET_HEADER]);
            // Authenticate the saved index through EOF once at its own private
            // write boundary. A substituted interior offset cannot become a
            // trusted point merely because it decodes as a Stage.
            for _ in 0..self.count {
                let mut row = [0; 40];
                file.read_exact(&mut row)?;
                digest = codec::digest(b"CEC-NATIVE-OFFSET-INDEX-v1", &[&digest, &row]);
            }
            if digest != self.digest {
                return Err(StoreError::Integrity);
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
            file.sync_all()?;
            self.checked = Some(FinancialBootstrap::open_private_header(
                &self.path,
                OFFSET_HEADER,
            )?);
            self.receipt = Some(receipt);
        }
        Ok(())
    }
    fn offset(&self, height: u64) -> Result<u64, StoreError> {
        if height == 0 || height > self.count {
            return Err(StoreError::NotFound);
        }
        let at = (height - 1)
            .checked_mul(40)
            .and_then(|n| n.checked_add(OFFSET_HEADER.len() as u64))
            .ok_or(StoreError::Limit)?;
        let raw = self
            .checked
            .as_ref()
            .ok_or(StoreError::HistoryUnavailable)?
            .read(at, 40)?;
        Ok(u64::from_le_bytes(
            raw[..8].try_into().map_err(|_| StoreError::Integrity)?,
        ))
    }
}
const HEADER: &[u8] = NATIVE_ADMISSION_STREAM_HEADER;
#[derive(Clone)]
pub(super) struct NativeAdmissionHistory {
    source: FinancialBootstrap,
    index: Arc<Mutex<OffsetIndex>>,
}
impl NativeAdmissionHistory {
    pub(super) fn open(path: &Path) -> Result<Self, StoreError> {
        let source = FinancialBootstrap::open_private_header(path, HEADER)?;
        let directory = source.validation_directory()?;
        let index_path = directory.join("native-offsets");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&index_path)?;
        file.write_all(OFFSET_HEADER)?;
        Ok(Self {
            source,
            index: Arc::new(Mutex::new(OffsetIndex {
                writer: Some(file),
                checked: None,
                path: index_path,
                count: 0,
                digest: codec::digest(b"CEC-NATIVE-OFFSET-INDEX-v1", &[OFFSET_HEADER]),
                receipt: None,
            })),
        })
    }
    pub(super) fn validation_directory(&self) -> Result<std::path::PathBuf, StoreError> {
        self.source.validation_directory()
    }
    pub(super) fn checkpoint(
        &self,
        height: u64,
        expected: BootstrapReceipt,
    ) -> Result<CheckpointRecord, StoreError> {
        self.source.fresh()?;
        let index = self.index.lock().map_err(|_| StoreError::Integrity)?;
        if index.receipt != Some(expected) {
            return Err(StoreError::HistoryUnavailable);
        }
        let offset = index.offset(height)?;
        drop(index);
        let mut cursor = NativeAdmissionCursor {
            source: self.source.clone(),
            index: Arc::clone(&self.index),
            offset,
            receipt: BootstrapReceipt {
                count: height - 1,
                digest: [0; 32],
            },
        };
        let row = cursor.next()?.ok_or(StoreError::HistoryUnavailable)?;
        if row.height != height {
            return Err(StoreError::Integrity);
        }
        Ok(row)
    }
    pub(super) fn cursor(&self) -> Result<NativeAdmissionCursor, StoreError> {
        self.source.fresh()?;
        Ok(NativeAdmissionCursor {
            source: self.source.clone(),
            index: Arc::clone(&self.index),
            offset: HEADER.len() as u64,
            receipt: BootstrapReceipt {
                count: 0,
                digest: codec::digest(b"CEC-NATIVE-ADMISSION-DATA-v1", &[HEADER]),
            },
        })
    }
}
pub(super) struct NativeAdmissionCursor {
    source: FinancialBootstrap,
    index: Arc<Mutex<OffsetIndex>>,
    offset: u64,
    receipt: BootstrapReceipt,
}
impl NativeAdmissionCursor {
    pub(super) fn next(&mut self) -> Result<Option<CheckpointRecord>, StoreError> {
        self.source.fresh()?;
        if self.offset == self.source.len() {
            return Ok(None);
        }
        let len = u32::from_le_bytes(
            self.source
                .read(self.offset, 4)?
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        ) as usize;
        if len == 0 || len > codec::MAX_RECORD_BYTES {
            return Err(StoreError::Limit);
        }
        let offset = self.offset.checked_add(4).ok_or(StoreError::Limit)?;
        let bytes = self.source.read(offset, len)?;
        let stage = Event::decode(&bytes)?;
        if stage.encode()? != bytes {
            return Err(StoreError::Integrity);
        }
        let Event::Stage {
            height,
            time,
            input_hash,
            previous_hash,
            state_hash,
            root,
            history,
            tree_size,
            engine_block_hash,
            native_input,
            validator_update,
            entries,
        } = stage
        else {
            return Err(StoreError::Integrity);
        };
        if self.receipt.count.checked_add(1) != Some(height) {
            return Err(StoreError::HistoryUnavailable);
        }
        self.index
            .lock()
            .map_err(|_| StoreError::Integrity)?
            .position(
                height,
                self.offset,
                codec::digest(b"CEC-NATIVE-ADMISSION-FRAME-v1", &[&bytes]),
            )?;
        self.receipt.count = height;
        self.receipt.digest = codec::digest(
            b"CEC-NATIVE-ADMISSION-DATA-v1",
            &[&self.receipt.digest, &bytes],
        );
        self.offset = offset.checked_add(len as u64).ok_or(StoreError::Limit)?;
        Ok(Some(CheckpointRecord {
            height,
            time,
            input_hash,
            previous_hash,
            state_hash,
            root,
            history,
            tree_size,
            engine_block_hash,
            native_input,
            validator_update,
            entries,
            terminal_halt: None,
            committed: true,
        }))
    }
    pub(super) fn receipt(&self) -> Result<BootstrapReceipt, StoreError> {
        self.source.fresh()?;
        if self.offset != self.source.len() {
            return Err(StoreError::HistoryUnavailable);
        }
        self.index
            .lock()
            .map_err(|_| StoreError::Integrity)?
            .seal(self.receipt)?;
        Ok(self.receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn native_admission_stream_crosses_128_without_truncation_and_refuses_changed_source() {
        let root = std::env::temp_dir().join(format!(
            "cec-native-admission-stream-{}",
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("native-prefix");
        let mut bytes = HEADER.to_vec();
        // Framing DATA only. Genuine genesis/native validation remains owned by
        // EnrolledWriterAdmission and is never claimed by this reader test.
        for height in 1..=160u64 {
            let event = Event::Stage {
                height,
                time: None,
                input_hash: [1; 32],
                previous_hash: [2; 32],
                state_hash: [3; 32],
                root: [4; 32],
                history: [5; 32],
                tree_size: height,
                engine_block_hash: [6; 32],
                native_input: None,
                validator_update: None,
                entries: Vec::new(),
            }
            .encode()
            .unwrap();
            bytes.extend(u32::try_from(event.len()).unwrap().to_le_bytes());
            bytes.extend(event);
        }
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let source = NativeAdmissionHistory::open(&path).unwrap();
        let mut cursor = source.cursor().unwrap();
        assert!(cursor.receipt().is_err());
        for height in 1..=160u64 {
            assert_eq!(cursor.next().unwrap().unwrap().height, height);
        }
        assert!(cursor.next().unwrap().is_none());
        let receipt = cursor.receipt().unwrap();
        assert_eq!(receipt.count, 160);
        assert_eq!(source.checkpoint(17, receipt).unwrap().height, 17);
        let mut crossed = receipt;
        crossed.digest[0] ^= 1;
        assert!(source.checkpoint(17, crossed).is_err());
        let mut changed = source.cursor().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(changed.next().is_err());
        // A missing final byte cannot become a complete checked EOF receipt.
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let source = NativeAdmissionHistory::open(&path).unwrap();
        let mut truncated = source.cursor().unwrap();
        for _ in 1..160 {
            truncated.next().unwrap().unwrap();
        }
        assert!(truncated.next().is_err());
        assert!(truncated.receipt().is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_offset_token_refuses_embedded_stage_substitution_before_sealing() {
        let root =
            std::env::temp_dir().join(format!("cec-native-offset-embedded-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("native-prefix");
        let stage = |entries| Event::Stage {
            height: 1,
            time: None,
            input_hash: [1; 32],
            previous_hash: [2; 32],
            state_hash: [3; 32],
            root: [4; 32],
            history: [5; 32],
            tree_size: 0,
            engine_block_hash: [6; 32],
            native_input: None,
            validator_update: None,
            entries,
        };
        let embedded = stage(Vec::new()).encode().unwrap();
        let outer = stage(vec![embedded.clone()]).encode().unwrap();
        let mut bytes = HEADER.to_vec();
        bytes.extend((outer.len() as u32).to_le_bytes());
        bytes.extend(&outer);
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let source = NativeAdmissionHistory::open(&path).unwrap();
        let mut cursor = source.cursor().unwrap();
        assert_eq!(cursor.next().unwrap().unwrap().entries.len(), 1);
        // The nested Stage has the same decoded height but different native
        // facts. Full-source integrity alone would not prove this frame offset.
        let inner = bytes
            .windows(embedded.len())
            .position(|window| window == embedded)
            .unwrap();
        let mut index = source.index.lock().unwrap();
        let file = index.writer.as_mut().unwrap();
        file.seek(SeekFrom::Start(OFFSET_HEADER.len() as u64))
            .unwrap();
        file.write_all(&((inner - 4) as u64).to_le_bytes()).unwrap();
        file.write_all(&codec::digest(
            b"CEC-NATIVE-ADMISSION-FRAME-v1",
            &[&embedded],
        ))
        .unwrap();
        drop(index);
        assert!(cursor.receipt().is_err());
        assert!(
            source
                .checkpoint(
                    1,
                    BootstrapReceipt {
                        count: 1,
                        digest: [0; 32]
                    }
                )
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
