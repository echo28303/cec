//! Local protected operation records. The original ciphertext is retained
//! before publication or material import, using the portable saved-file I/O.
use super::*;
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use age::{secrecy::ExposeSecret, x25519};
use cec_wallet_catalog::Scope;
use std::os::unix::{
    ffi::{OsStrExt, OsStringExt},
    fs::MetadataExt,
};

const PATH_MAX: usize = 4096;
const REQUEST_MAX: usize = 1024;
const SEEN_MAX: usize = 40;
const SEEN_WINDOW_MAX: usize = 32;
const EXPORT_MAX: usize = MAX_EXPECTATIONS + PATH_MAX + 1024;
const ADMISSION_MAX: usize = MAX_CARRIER_BYTES + REQUEST_MAX + 1024;

pub(super) struct BoundPath {
    pub(super) path: PathBuf,
    parent: (u64, u64),
}
impl BoundPath {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or(WalletError::Permissions)?;
        setup::private_directory(parent)?;
        require(
            path.is_absolute()
                && path.file_name().is_some()
                && path.as_os_str().as_bytes().len() <= PATH_MAX
                && std::fs::canonicalize(parent).map_err(|_| WalletError::Permissions)? == parent,
        )?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Io)?;
        Ok(Self {
            path: path.into(),
            parent: (metadata.dev(), metadata.ino()),
        })
    }
    pub(super) fn read(&self) -> Result<Zeroizing<Vec<u8>>> {
        files::read_bound(&self.path, MAX_CARRIER_BYTES, self.parent)
    }
    pub(super) fn recheck(&self) -> Result<()> {
        require(Self::capture(&self.path)?.parent == self.parent)
    }
    pub(super) fn publish(&self, bytes: &[u8]) -> Result<()> {
        self.recheck()?;
        if !files::exists(&self.path)? {
            files::publish_new_bound(&self.path, bytes, self.parent)?;
        }
        files::resync_bound(&self.path, bytes, self.parent)?;
        require(self.read()?.as_slice() == bytes)
    }
    pub(super) fn binding(&self, hash: &mut Sha256) {
        let path = self.path.as_os_str().as_bytes();
        hash.update((path.len() as u64).to_le_bytes());
        hash.update(path);
        hash.update(self.parent.0.to_le_bytes());
        hash.update(self.parent.1.to_le_bytes());
    }
}

pub(super) struct ReceiveRecord {
    pub(super) request: PairingRequest,
    pub(super) identity: x25519::Identity,
    pub(super) destination: Id,
    pub(super) scope: Scope,
}

impl ReceiveRecord {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::new());
        append(&mut bytes, self.request.to_qr().as_bytes())?;
        append(
            &mut bytes,
            self.identity.to_string().expose_secret().as_bytes(),
        )?;
        bytes.extend(self.destination);
        bytes.extend(self.scope.wallet_id);
        bytes.extend(self.scope.root_ref);
        Ok(bytes)
    }
    fn decode(id: Id, bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader(bytes);
        let request = PairingRequest::from_qr(reader.text(704)?).map_err(refused)?;
        let identity: x25519::Identity = reader.text(128)?.parse().map_err(refused)?;
        let destination = reader.id()?;
        let scope = Scope {
            wallet_id: reader.id()?,
            root_ref: reader.id()?,
        };
        require(
            reader.0.is_empty()
                && request.request_id == id
                && identity.to_public() == request.recipient,
        )?;
        Ok(Self {
            request,
            identity,
            destination,
            scope,
        })
    }
}

pub(super) struct LiveReceive {
    pub(super) record: ReceiveRecord,
    _key: SelectedRecordKey,
    _scratch: files::Scratch,
}

pub(super) struct ExportRecord {
    pub(super) request: PairingRequest,
    pub(super) destination: BoundPath,
    pub(super) capture: Id,
    pub(super) generation: u64,
    pub(super) expectations: Zeroizing<Vec<u8>>,
}
impl ExportRecord {
    pub(super) fn binding(&self) -> Id {
        let mut hash = Sha256::new();
        hash.update(b"CEC-S07-EXPORT-v1");
        hash.update(self.request.commitment());
        hash.update(self.capture);
        hash.update(self.generation.to_le_bytes());
        hash.update(Sha256::digest(&*self.expectations));
        self.destination.binding(&mut hash);
        hash.finalize().into()
    }
}

pub(super) struct ExchangeRecords<'a> {
    pub(super) directory: &'a Path,
    pub(super) key: SelectedRecordKey,
    pub(super) read_budget: std::cell::Cell<Option<usize>>,
}
impl ExchangeRecords<'_> {
    fn path(&self, id: Id, part: &str) -> PathBuf {
        self.directory
            .join(format!(".exchange-{}-{part}", hex::encode(id)))
    }
    fn retain(&self, path: &Path, bytes: &[u8], cap: usize) -> Result<()> {
        let protected = self
            .key
            .seal(path, RecordPurpose::PairedExchange, bytes, cap)
            .map_err(refused)?;
        files::publish_new(path, &protected)?;
        require(self.read(path, cap)?.as_slice() == bytes)
    }
    pub(super) fn limit_reads(&self, bytes: usize) {
        self.read_budget.set(Some(bytes));
    }
    fn read(&self, path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
        // Reserve before I/O, including the owning reader's cap+1 sentinel.
        // A failed read keeps its reservation, so hostile failures cannot
        // repeatedly consume an uncharged large read within one acquisition.
        let reservation = self
            .read_budget
            .get()
            .map(|remaining| (cap + OVERHEAD + 1).min(remaining));
        let maximum = if let Some(reserved) = reservation {
            if reserved <= 1 {
                return Err(WalletError::Limit);
            }
            self.read_budget
                .set(Some(self.read_budget.get().unwrap() - reserved));
            reserved - 1
        } else {
            cap + OVERHEAD
        };
        let saved = files::read(path, maximum)?;
        if let Some(reserved) = reservation {
            self.read_budget.set(Some(
                self.read_budget.get().unwrap() + reserved - saved.len(),
            ));
        }
        self.key
            .open(path, RecordPurpose::PairedExchange, &saved, cap)
            .map_err(refused)
    }

    // One setup-bound original pairing identity. This is an owning encrypted
    // receive record, not a second setup or a new wire/package format.
    pub(super) fn setup_receive(&self, setup: Id) -> Result<Option<ReceiveRecord>> {
        let path = self
            .directory
            .join(format!(".setup-exchange-{}-receive", hex::encode(setup)));
        let marker = self
            .directory
            .join(format!(".setup-exchange-{}-intent", hex::encode(setup)));
        if !files::exists(&path)? {
            if files::exists(&marker)? {
                return Err(WalletError::PersistenceUncertain);
            }
            return Ok(None);
        }
        require(files::exists(&marker)?)?;
        let raw = self.read(&path, REQUEST_MAX)?;
        let mut reader = Reader(&raw);
        let request = PairingRequest::from_qr(reader.text(704)?).map_err(refused)?;
        let record = ReceiveRecord::decode(request.request_id, &raw)?;
        let original = self.read(&marker, 32)?;
        require(original.as_slice() == record.request.commitment())?;
        Ok(Some(record))
    }
    pub(super) fn retain_setup_receive(&self, setup: Id, record: &ReceiveRecord) -> Result<()> {
        // The original identity exists in memory but is not published outside
        // the owner until both immutable records are durable. An interrupted
        // prefix with missing private key refuses; it cannot mint another peer.
        self.retain(
            &self
                .directory
                .join(format!(".setup-exchange-{}-intent", hex::encode(setup))),
            &record.request.commitment(),
            32,
        )?;
        self.retain(
            &self
                .directory
                .join(format!(".setup-exchange-{}-receive", hex::encode(setup))),
            &record.encode()?,
            REQUEST_MAX,
        )
    }
    pub(super) fn retain_live_receive(&self, record: ReceiveRecord) -> Result<LiveReceive> {
        let scratch = files::Scratch::new(self.directory)?;
        let records = ExchangeRecords {
            directory: &scratch.path,
            read_budget: Default::default(),
            key: SelectedRecordKey::from_persisted(
                random()?,
                self.key.vault_id(),
                record.scope.wallet_id,
                record.scope.root_ref,
                &scratch.path,
            )
            .map_err(refused)?,
        };
        let path = scratch.path.join("exchange-request");
        records.retain(&path, &record.encode()?, REQUEST_MAX)?;
        Ok(LiveReceive {
            record,
            _key: records.key,
            _scratch: scratch,
        })
    }

    pub(super) fn seen(&self, id: Id) -> Result<bool> {
        for part in ["seen", "export", "candidate", "published"] {
            if files::exists(&self.path(id, part))? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn limit_seen_window(&self, now: u64) -> Result<()> {
        let mut active = 0;
        for entry in std::fs::read_dir(self.directory).map_err(|_| WalletError::Io)? {
            let entry = entry.map_err(|_| WalletError::Io)?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix(".exchange-")?.strip_suffix("-seen"))
            else {
                continue;
            };
            if id.len() != 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                continue;
            }
            let path = entry.path();
            let encrypted = files::read(&path, SEEN_MAX + OVERHEAD)?;
            let record = self
                .key
                .open(&path, RecordPurpose::PairedExchange, &encrypted, SEEN_MAX)
                .map_err(refused)?;
            require(record.len() == SEEN_MAX)?;
            let expiry = u64::from_le_bytes(record[..8].try_into().map_err(refused)?);
            // The extra lifetime covers normal wall-clock skew. Admitted
            // exports retain independent markers regardless of wall time.
            if expiry.saturating_add(600) <= now {
                files::remove_exact(&path, &encrypted)?;
            } else {
                active += 1;
            }
        }
        require(active < SEEN_WINDOW_MAX)
    }
    pub(super) fn mark_seen(&self, request: &PairingRequest) -> Result<()> {
        let mut bytes = [0; SEEN_MAX];
        bytes[..8].copy_from_slice(&request.expires_unix_seconds.to_le_bytes());
        bytes[8..].copy_from_slice(&request.commitment());
        self.retain(&self.path(request.request_id, "seen"), &bytes, SEEN_MAX)
    }
    pub(super) fn admit_export(&self, record: &ExportRecord) -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        append(&mut bytes, record.request.to_qr().as_bytes())?;
        append(&mut bytes, record.destination.path.as_os_str().as_bytes())?;
        bytes.extend(record.destination.parent.0.to_le_bytes());
        bytes.extend(record.destination.parent.1.to_le_bytes());
        bytes.extend(record.capture);
        bytes.extend(record.generation.to_le_bytes());
        append(&mut bytes, &record.expectations)?;
        self.retain(
            &self.path(record.request.request_id, "export"),
            &bytes,
            EXPORT_MAX,
        )
    }
    pub(super) fn export(&self, id: Id) -> Result<ExportRecord> {
        let bytes = self.read(&self.path(id, "export"), EXPORT_MAX)?;
        let mut reader = Reader(&bytes);
        let request = PairingRequest::from_qr(reader.text(704)?).map_err(refused)?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(
            reader.bytes(PATH_MAX)?.to_vec(),
        ));
        let parent = (reader.u64()?, reader.u64()?);
        let capture = reader.id()?;
        let generation = reader.u64()?;
        let expectations = Zeroizing::new(reader.bytes(MAX_EXPECTATIONS)?.to_vec());
        require(reader.0.is_empty() && request.request_id == id)?;
        Ok(ExportRecord {
            request,
            destination: BoundPath { path, parent },
            capture,
            generation,
            expectations,
        })
    }
    pub(super) fn retain_candidate(&self, id: Id, bytes: &[u8]) -> Result<()> {
        self.retain(&self.path(id, "candidate"), bytes, MAX_CARRIER_BYTES)
    }
    pub(super) fn candidate(&self, id: Id) -> Result<Zeroizing<Vec<u8>>> {
        self.read(&self.path(id, "candidate"), MAX_CARRIER_BYTES)
    }

    pub(super) fn check_publication(
        &self,
        id: Id,
        confirmation: &PairingConfirmation,
    ) -> Result<bool> {
        let path = self.path(id, "published");
        if !files::exists(&path)? {
            return Ok(false);
        }
        require(self.read(&path, 704)?.as_slice() == confirmation.to_qr().as_bytes())?;
        Ok(true)
    }
    pub(super) fn complete_publication(
        &self,
        id: Id,
        confirmation: &PairingConfirmation,
    ) -> Result<()> {
        if !self.check_publication(id, confirmation)? {
            self.retain(
                &self.path(id, "published"),
                confirmation.to_qr().as_bytes(),
                704,
            )?;
        }
        Ok(())
    }

    pub(super) fn admit_import(
        &self,
        record: &ReceiveRecord,
        confirmation: &PairingConfirmation,
        saved: &[u8],
    ) -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        append(&mut bytes, &record.encode()?)?;
        append(&mut bytes, confirmation.to_qr().as_bytes())?;
        bytes.extend(saved);
        self.retain(
            &self.path(record.request.request_id, "admission"),
            &bytes,
            ADMISSION_MAX,
        )
    }
    pub(super) fn admission(
        &self,
        id: Id,
    ) -> Result<(ReceiveRecord, PairingConfirmation, Zeroizing<Vec<u8>>)> {
        let bytes = self.read(&self.path(id, "admission"), ADMISSION_MAX)?;
        let mut reader = Reader(&bytes);
        let record = ReceiveRecord::decode(id, reader.bytes(REQUEST_MAX)?)?;
        let confirmation = PairingConfirmation::from_qr(reader.text(704)?).map_err(refused)?;
        require(reader.0.len() <= MAX_CARRIER_BYTES)?;
        Ok((record, confirmation, Zeroizing::new(reader.0.to_vec())))
    }
    pub(super) fn result(&self, id: Id) -> Result<Option<Id>> {
        let path = self.path(id, "result");
        if !files::exists(&path)? {
            return Ok(None);
        }
        Ok(Some(
            self.read(&path, 32)?
                .as_slice()
                .try_into()
                .map_err(refused)?,
        ))
    }
    pub(super) fn complete(&self, id: Id, receipt: Id) -> Result<()> {
        if let Some(old) = self.result(id)? {
            return require(old == receipt);
        }
        self.retain(&self.path(id, "result"), &receipt, 32)
    }
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(u32::try_from(bytes.len()).map_err(refused)?.to_le_bytes());
    out.extend(bytes);
    Ok(())
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        require(n <= self.0.len())?;
        let (take, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(take)
    }
    fn bytes(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().map_err(refused)?) as usize;
        require(n <= cap)?;
        self.take(n)
    }
    fn text(&mut self, cap: usize) -> Result<&'a str> {
        std::str::from_utf8(self.bytes(cap)?).map_err(refused)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(refused)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(refused)?,
        ))
    }
}
