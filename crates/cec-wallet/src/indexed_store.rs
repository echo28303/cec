//! Unactivated LLWR encrypted indexed-store prototype.
//!
//! This module deliberately has no integration with `Wallet` or `VerifiedReplay`.
//! The generic API accepts private keys only; it cannot install replay authority.
//! All objects and index separators are age ciphertext. Protected independent
//! heads select immutable generations; old selected objects are never replaced.
use crate::{Result, WalletError};
use age::{secrecy::ExposeSecret, x25519};
use cec_abci::{
    incremental::CompletedReplay,
    joint_head::{Context as JointContext, OpenedJointHead, RootedPrivateSelection},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use zeroize::Zeroizing;

const SCHEMA: &str = "cec-wallet-store-v2-prototype-1";
const HEAD: &[u8] = b"CEC-WALLET-INDEXED-HEAD-v2\n";
const EXPORT: &[u8] = b"CEC-WALLET-INDEXED-EXPORT-v2\n";
const JOINT_EXPORT: &[u8] = b"CEC-WALLET-JOINT-EXPORT-v2\n";
const MAX_LEGACY_CIPHER: u64 = 65 * 1024 * 1024;
const FANOUT: usize = 32;
const MAX_OBJECT: usize = 2 * 1024 * 1024;
const MAX_CIPHER: usize = MAX_OBJECT + 64 * 1024;
pub const MAX_VALUE: usize = 256 * 1024;
pub const MAX_METADATA: usize = 64 * 1024;
pub const MAX_KEY: usize = 128;
pub const MAX_PAGE_ROWS: usize = 128;
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_JOB_BYTES: usize = 128 * 1024;
const MAX_ACTIVE_JOBS: usize = 3;
const JOB_SCHEMA: &str = "cec-wallet-export-job-data-v1";
const RESTORE_STAGE: &str = ".llwr-restore-stage-v1.age";
const MAINTENANCE_QUANTUM: usize = 64 * 1024;
const MAINTENANCE_OVERHEAD: u64 = 64 * 1024;
const CURRENT_INDEX_PREFIX: &[u8] = b"p/index/";
type Hash = [u8; 32];

/// Owner-local backup observations only. This journal cannot select a private
/// generation, create replay authority, or reserve financial authorization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobEnvelope {
    schema: String,
    wallet: Hash,
    context: Hash,
    id: Hash,
    payload: Vec<u8>,
}
impl Drop for JobEnvelope {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.payload);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    hash: Hash,
    min: Vec<u8>,
    max: Vec<u8>,
    count: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    key: Vec<u8>,
    record: Hash,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
enum Object {
    Record {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Leaf {
        rows: Vec<Row>,
    },
    Branch {
        children: Vec<Reference>,
    },
    Manifest {
        generation: u64,
        previous: Option<Hash>,
        root: Option<Reference>,
        metadata: Vec<u8>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    wallet: Hash,
    context: Hash,
    object: Object,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    schema: String,
    wallet: Hash,
    context: Hash,
    generation: u64,
    manifest: Hash,
}
/// Resumable migration hint only. It never selects financial authority and is
/// validated against the exact still-current legacy source before use. All
/// semantic migration progress and private counters remain in age ciphertext.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationStage {
    version: u32,
    source_selection: Hash,
    source_cipher: Hash,
    anchor: Anchor,
}

#[derive(Clone)]
struct ExportSelection {
    selected_head: Vec<u8>,
    metadata_objects: Vec<(Hash, Vec<u8>)>,
}
/// A captured immutable private generation, usable only by the backup worker.
/// It has no writer lock, joint-head handle, replay token or mutation interface.
/// The wrapping identity never has a serialization/debug or accessor route.
pub(crate) struct FrozenExport {
    reader: IndexedStore,
    selection_hash: Hash,
}
/// One retained, fully audited unselected history publication. This is DATA,
/// never a replay or writer capability. Only a genuine completed replay may
/// consume it, after comparing every resulting private row and metadata byte.
pub(crate) struct RetainedHistoryCandidate {
    reader: Box<IndexedStore>,
    private: RootedPrivateSelection,
    binding: cec_core::pndr_publication::NativeBinding,
    selection: ExportSelection,
    descriptor: Zeroizing<Vec<u8>>,
    archive: Zeroizing<Vec<u8>>,
    height: u64,
}
impl RetainedHistoryCandidate {
    pub(crate) fn height(&self) -> u64 {
        self.height
    }
}
pub(crate) struct ExportReport {
    pub generation: u64,
    pub selection_hash: Hash,
    pub work: Work,
}
impl FrozenExport {
    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    pub(crate) fn terminal_financial_projection(
        self,
        context: &JointContext,
        wallet: Hash,
        command: Hash,
    ) -> crate::pndr_s17_fixture::Check<Zeroizing<Vec<u8>>> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )
        .map_err(|_| "S23_TERMINAL_DATA_AUDIT")?;
        let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)
            .map_err(|_| "S23_TERMINAL_DATA_READER")?;
        crate::pndr_s19_recovery::terminal_financial_projection_data(&mut data, command)
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn retained_signed_projection_diagnosed(
        self,
        context: &JointContext,
        wallet: Hash,
        command: Hash,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, (&'static str, WalletError)> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )
        .map_err(|error| ("SNAPSHOT_AUDIT", error))?;
        crate::wallet_store::pndr_recovery::retained_signed_projection_from_data(reader, command)
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn retained_parent_projections(
        self,
        context: &JointContext,
        wallet: Hash,
        command: Hash,
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )?;
        crate::wallet_store::pndr_recovery::retained_parent_projections_from_data(reader, command)
    }
    pub(crate) fn check_archive_binding(&mut self, digest: Hash, length: u64) -> Result<()> {
        let usage = self.reader.count_export(ArchiveExportLimits {
            max_archive_bytes: 4 * 1024 * 1024,
            max_seen_files: 4 * 1024 * 1024 / 36,
        })?;
        if usage.stream_sha256 != digest || usage.archive_bytes != length {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    pub(crate) fn generation(&self) -> u64 {
        self.reader.anchor.generation
    }
    pub(crate) fn selection_hash(&self) -> Hash {
        self.selection_hash
    }
    pub(crate) fn prepare(
        mut self,
        destination: &Path,
        limits: ArchiveExportLimits,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<PreparedNativeExport> {
        if limits.max_archive_bytes == 0
            || limits.max_seen_files == 0
            || self.reader.export_snapshot.is_none()
        {
            return Err(WalletError::Limit);
        }
        self.reader.export_control = Some((cancel, deadline));
        self.reader.check_current()?;
        crate::wallet_store::audit_export_engine(&mut self.reader)?;
        let parent_binding = ExportParentBinding::prepare(destination)?;
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        if parent.starts_with(&self.reader.directory)
            || parent.starts_with(&self.reader.keyring)
            || self.reader.directory.starts_with(parent)
            || self.reader.keyring.starts_with(parent)
        {
            return Err(WalletError::Permissions);
        }
        let temporary = parent.join(format!(".llwr-export-{}.partial", random_name()?));
        let marker = parent.join(format!(".llwr-export-seen-{}", random_name()?));
        for path in [destination, temporary.as_path(), marker.as_path()] {
            require_absent(path)?;
        }
        let usage = self.reader.count_export(limits)?;
        usage
            .archive_bytes
            .checked_mul(2)
            .and_then(|n| i64::try_from(n).ok().map(|_| n))
            .ok_or(WalletError::Limit)?;
        usage
            .seen_files
            .checked_add(2)
            .and_then(|n| i64::try_from(n).ok().map(|_| n))
            .ok_or(WalletError::Limit)?;
        self.reader.check_current()?;
        Ok(PreparedNativeExport {
            frozen: self,
            destination: destination.to_owned(),
            temporary,
            marker,
            usage,
            parent_binding,
        })
    }
    pub(crate) fn write_to(
        mut self,
        path: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<ExportReport> {
        self.reader.export_control = Some((cancel, deadline));
        self.reader.check_current()?;
        crate::wallet_store::audit_export_engine(&mut self.reader)?;
        // export itself validates the complete deduplicated ancestry. Walking
        // every full historical root first would repeat unchanged pages.
        self.reader.export(path)?;
        Ok(ExportReport {
            generation: self.reader.anchor.generation,
            selection_hash: self.selection_hash,
            work: self.reader.work,
        })
    }
}

/// Logical object/head I/O and encrypted plaintext work, not physical disk
/// I/O or native acceptance. `syncs` covers object and selected-head writes,
/// excluding key/lock provisioning and archive output.
#[derive(Default, Clone, Copy, Debug)]
pub struct Work {
    pub objects_read: u64,
    pub objects_written: u64,
    pub ciphertext_read: u64,
    pub ciphertext_written: u64,
    pub syncs: u64,
    pub index_pages_decoded: u64,
    pub records_decoded: u64,
    pub manifests_decoded: u64,
    pub plaintext_decrypted: u64,
    pub plaintext_encrypted: u64,
    pub encryption_calls: u64,
    pub head_reads: u64,
    pub head_bytes_read: u64,
    /// Separate mutable encrypted backup DATA, excluding financial objects.
    pub job_files_read: u64,
    pub job_read_bytes: u64,
    pub job_files_written: u64,
    pub job_written_bytes: u64,
    pub job_file_sync_attempts: u64,
    pub job_directory_sync_attempts: u64,
}

/// A page's cursor binds the selected wallet/context/manifest/index generation
/// and is exclusive of the last emitted key.
#[derive(Clone, Debug)]
pub struct Cursor {
    wallet: Hash,
    context: Hash,
    manifest: Hash,
    root: Option<Hash>,
    generation: u64,
    after: Vec<u8>,
    lower: Option<Vec<u8>>,
    upper: Option<Vec<u8>>,
}
pub struct Page {
    pub rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    pub next: Option<Cursor>,
}

/// Only current-index references may be removed. Original operation, receipt
/// and event keys have no deletion interface. Append-only domain rules remain
/// the responsibility of the private WalletStore integration.
#[derive(Clone)]
pub struct CurrentIndexKey(Vec<u8>);
impl CurrentIndexKey {
    pub fn new(suffix: &[u8]) -> Result<Self> {
        if suffix.is_empty() || suffix.len() > MAX_KEY - CURRENT_INDEX_PREFIX.len() {
            return Err(WalletError::Limit);
        }
        let mut key = CURRENT_INDEX_PREFIX.to_vec();
        key.extend(suffix);
        Ok(Self(key))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct RangeRows {
    rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    limit: usize,
    byte_limit: usize,
    bytes: usize,
    more: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Failpoint {
    ObjectWrite,
    ObjectSync,
    ObjectDurable,
    ManifestDurable,
    HeadRename,
    HeadSync,
    HeadDurable,
    KillManifestDurable,
    KillHeadDurable,
    KillObjectDurable,
}
#[cfg(test)]
std::thread_local! {
    // Test-child-only injection into the actual explicit migration path. This
    // has no production environment flag or alternate authority constructor.
    static NEXT_JOINT_MIGRATION_FAILURE: std::cell::Cell<Option<Failpoint>> = const {
        std::cell::Cell::new(None)
    };
    static TEST_CRASH_RECEIPT: std::cell::RefCell<Option<File>> = const {
        std::cell::RefCell::new(None)
    };
}

#[derive(Clone)]
struct MaintenanceBudget {
    requirement: Arc<Mutex<u64>>,
    protected_devices: [u64; 2],
    control: Option<(Arc<AtomicBool>, Instant)>,
}
impl MaintenanceBudget {
    fn guard<'a>(
        &'a self,
        file: &File,
        bytes: u64,
    ) -> std::io::Result<std::sync::MutexGuard<'a, u64>> {
        if self
            .control
            .as_ref()
            .is_some_and(|(cancel, end)| cancel.load(Ordering::Acquire) || Instant::now() >= *end)
        {
            return Err(std::io::Error::other("MAINTENANCE_CANCELLED_OR_DEADLINE"));
        }
        let requirement = self
            .requirement
            .lock()
            .map_err(|_| std::io::Error::other("MAINTENANCE_CAPACITY_UNCERTAIN"))?;
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(file), &mut stats) } != 0 {
            return Err(std::io::Error::other("MAINTENANCE_FILESYSTEM_UNAVAILABLE"));
        }
        let fragment = if stats.f_frsize == 0 {
            stats.f_bsize
        } else {
            stats.f_frsize
        } as u128;
        let reserve = if self.protected_devices.contains(&file.metadata()?.dev()) {
            u128::from(*requirement)
        } else {
            0
        };
        if fragment == 0 {
            return Err(std::io::Error::other("MAINTENANCE_FILESYSTEM_UNAVAILABLE"));
        }
        let allocation = (u128::from(bytes) + fragment - 1) / fragment * fragment;
        let needed = reserve + allocation + u128::from(MAINTENANCE_OVERHEAD);
        // Conservatively retain both data blocks and possible future object/
        // head inodes. Host-wide unrelated writes are outside this local budget.
        if u128::from(stats.f_bavail) * fragment < needed
            || u128::from(stats.f_favail) < (reserve + fragment - 1) / fragment + 16
        {
            return Err(std::io::Error::other("MAINTENANCE_SPACE_RESERVED"));
        }
        Ok(requirement)
    }
    fn metadata_guard<'a>(&'a self, parent: &Path) -> Result<std::sync::MutexGuard<'a, u64>> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(parent)
            .map_err(|_| WalletError::Io)?;
        self.guard(&directory, MAINTENANCE_OVERHEAD)
            .map_err(|_| WalletError::Limit)
    }
}
struct BudgetedWriter {
    file: File,
    budget: MaintenanceBudget,
    observed_path: Option<PathBuf>,
    publication: Option<Box<dyn cec_ledger::page_store::PublicationPermit>>,
    written: u64,
    materialized_files: i64,
}
impl Write for BudgetedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let length = bytes.len().min(MAINTENANCE_QUANTUM);
        let _guard = self.budget.guard(&self.file, length as u64)?;
        #[cfg(feature = "local-fault-tests")]
        let _measurement = if self.publication.is_some() {
            None
        } else {
            self.observed_path
                .as_ref()
                .map(|path| {
                    cec_swap_core::store::retention_measurement::PathMutation::begin(&[
                        path.as_path()
                    ])
                })
                .transpose()?
        };
        let count = self.file.write(&bytes[..length])?;
        self.written = self
            .written
            .checked_add(count as u64)
            .ok_or_else(|| std::io::Error::other("PUBLICATION_LIMIT"))?;
        if let Some(permit) = &self.publication {
            permit
                .materialized(
                    i64::try_from(self.written)
                        .map_err(|_| std::io::Error::other("PUBLICATION_LIMIT"))?,
                    self.materialized_files,
                )
                .map_err(|_| std::io::Error::other("PUBLICATION_LIMIT"))?;
        }
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}
impl BudgetedWriter {
    fn sync_all(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

/// Finite caller job bounds, independent of ordinary native lifetime capacity.
#[derive(Clone, Copy)]
pub struct ArchiveExportLimits {
    pub max_archive_bytes: u64,
    pub max_seen_files: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveExportUsage {
    pub archive_bytes: u64,
    pub seen_files: u64,
    pub stream_sha256: Hash,
}
/// Opaque source-bound plan; only the maintained count pass constructs it.
pub(crate) struct PreparedNativeExport {
    frozen: FrozenExport,
    destination: PathBuf,
    temporary: PathBuf,
    marker: PathBuf,
    usage: ArchiveExportUsage,
    parent_binding: ExportParentBinding,
}
impl PreparedNativeExport {
    pub(crate) fn usage(&self) -> ArchiveExportUsage {
        self.usage
    }
    pub(crate) fn inventory(&self) -> (&Path, &Path, &Path) {
        (&self.destination, &self.temporary, &self.marker)
    }
    pub(crate) fn commitment(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"cec-joint-export-plan-v1\0");
        hash.update(self.frozen.selection_hash);
        hash.update(self.frozen.reader.anchor.generation.to_le_bytes());
        hash.update(self.usage.archive_bytes.to_le_bytes());
        hash.update(self.usage.seen_files.to_le_bytes());
        hash.update(self.usage.stream_sha256);
        self.parent_binding.commitment(&mut hash);
        for path in [&self.destination, &self.temporary, &self.marker] {
            let bytes = path.as_os_str().as_encoded_bytes();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        hash.finalize().into()
    }
    pub(crate) fn publish(
        mut self,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<ExportReport> {
        // The caller creates a future capture namespace only after shared job
        // admission. Recheck its original canonical anchor before any callback.
        self.parent_binding.check_current()?;
        self.frozen.reader.export_prepared(
            &self.destination,
            &self.temporary,
            &self.marker,
            self.usage,
            publication,
        )?;
        Ok(ExportReport {
            generation: self.frozen.reader.anchor.generation,
            selection_hash: self.frozen.selection_hash,
            work: self.frozen.reader.work,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ExportDirectoryIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
}
impl ExportDirectoryIdentity {
    fn read(path: &Path) -> Result<Self> {
        private_dir(path)?;
        let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
            mode: meta.mode() & 0o7777,
        })
    }
}
struct ExportParentBinding {
    parent: PathBuf,
    anchor: PathBuf,
    identity: ExportDirectoryIdentity,
    future: bool,
}
impl ExportParentBinding {
    fn prepare(destination: &Path) -> Result<Self> {
        // Path::components normalizes interior dots/separators. Compare its
        // exact reconstructed bytes too; only RootDir/Normal spelling is valid.
        let mut normal = PathBuf::new();
        for component in destination.components() {
            match component {
                Component::RootDir | Component::Normal(_) => normal.push(component.as_os_str()),
                _ => return Err(WalletError::Permissions),
            }
        }
        if !destination.is_absolute()
            || destination.file_name().is_none()
            || normal.as_os_str() != destination.as_os_str()
        {
            return Err(WalletError::Permissions);
        }
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        let future = match fs::symlink_metadata(parent) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => return Err(WalletError::Permissions),
        };
        // At most one absent immediate parent; its grandparent must already be
        // the exact canonical owner-private 0700 directory, without symlinks.
        let anchor = if future {
            parent.parent().ok_or(WalletError::Permissions)?
        } else {
            parent
        };
        if anchor
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            != anchor
        {
            return Err(WalletError::Permissions);
        }
        let identity = ExportDirectoryIdentity::read(anchor)?;
        if future && identity.mode != 0o700 {
            return Err(WalletError::Permissions);
        }
        Ok(Self {
            parent: parent.to_owned(),
            anchor: anchor.to_owned(),
            identity,
            future,
        })
    }
    fn check_current(&self) -> Result<()> {
        if self
            .anchor
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            != self.anchor
            || ExportDirectoryIdentity::read(&self.anchor)? != self.identity
            || self
                .parent
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != self.parent
        {
            return Err(WalletError::Permissions);
        }
        let parent = ExportDirectoryIdentity::read(&self.parent)?;
        if self.future && (parent.mode != 0o700 || parent.device != self.identity.device) {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
    fn commitment(&self, hash: &mut Sha256) {
        hash.update([u8::from(self.future)]);
        hash.update(self.identity.device.to_le_bytes());
        hash.update(self.identity.inode.to_le_bytes());
        hash.update(self.identity.owner.to_le_bytes());
        hash.update(self.identity.mode.to_le_bytes());
        let bytes = self.anchor.as_os_str().as_encoded_bytes();
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
}

// Both modes run the same framing and authenticated ancestry walker. Only the
// count mode uses a caller-bounded opaque-hash set; ordinary output keeps its
// original disk-marker deduplication and unlimited historical coverage.
struct ExportStream {
    writer: Option<BudgetedWriter>,
    marker: Option<PathBuf>,
    seen: BTreeSet<Hash>,
    limits: ArchiveExportLimits,
    seen_files: u64,
    bytes: u64,
    hash: Sha256,
}
impl ExportStream {
    fn count(limits: ArchiveExportLimits) -> Self {
        Self {
            writer: None,
            marker: None,
            seen: BTreeSet::new(),
            limits,
            seen_files: 0,
            bytes: 0,
            hash: Sha256::new(),
        }
    }
    fn output(writer: BudgetedWriter, marker: PathBuf, limits: ArchiveExportLimits) -> Self {
        Self {
            writer: Some(writer),
            marker: Some(marker),
            seen: BTreeSet::new(),
            limits,
            seen_files: 0,
            bytes: 0,
            hash: Sha256::new(),
        }
    }
    fn usage(&self) -> ArchiveExportUsage {
        ArchiveExportUsage {
            archive_bytes: self.bytes,
            seen_files: self.seen_files,
            stream_sha256: self.hash.clone().finalize().into(),
        }
    }
    fn first_visit(&mut self, hash: Hash) -> Result<bool> {
        if let Some(writer) = &mut self.writer {
            let marker = self.marker.as_ref().ok_or(WalletError::Artifact)?;
            let mark = marker.join(hex::encode(hash));
            if self.seen_files >= self.limits.max_seen_files {
                if mark.try_exists().map_err(|_| WalletError::Io)? {
                    return Ok(false);
                }
                return Err(WalletError::Limit);
            }
            let result = {
                let _guard = writer.budget.metadata_guard(marker)?;
                #[cfg(feature = "local-fault-tests")]
                let _measurement = if writer.publication.is_none() {
                    Some(
                        cec_swap_core::store::retention_measurement::PathMutation::begin(&[&mark])
                            .map_err(|_| WalletError::Io)?,
                    )
                } else {
                    None
                };
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&mark)
            };
            match result {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                Err(_) => return Err(WalletError::Io),
            }
            self.seen_files = self.seen_files.checked_add(1).ok_or(WalletError::Limit)?;
            writer.materialized_files =
                1 + i64::try_from(self.seen_files).map_err(|_| WalletError::Limit)?;
            if let Some(permit) = &writer.publication {
                permit
                    .materialized(
                        i64::try_from(writer.written).map_err(|_| WalletError::Limit)?,
                        writer.materialized_files,
                    )
                    .map_err(|_| WalletError::Limit)?;
            }
        } else {
            if self.seen.contains(&hash) {
                return Ok(false);
            }
            if self.seen_files >= self.limits.max_seen_files {
                return Err(WalletError::Limit);
            }
            self.seen.insert(hash);
            self.seen_files = self.seen_files.checked_add(1).ok_or(WalletError::Limit)?;
        }
        Ok(true)
    }
}
impl Write for ExportStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.limits.max_archive_bytes.saturating_sub(self.bytes) {
            return Err(std::io::Error::other("EXPORT_JOB_LIMIT"));
        }
        let n = if let Some(writer) = &mut self.writer {
            writer.write(bytes)?
        } else {
            bytes.len()
        };
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("EXPORT_JOB_LIMIT"))?;
        self.hash.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = &mut self.writer {
            writer.flush()
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RestoreStage {
    version: u32,
    selected_head_sha: Hash,
    archive_sha: Hash,
    archive_length: u64,
    wallet: Hash,
    context: Hash,
    destination: PathBuf,
}

// The sole logical writer owns this non-cloneable guard. Closing a File alone
// can leave its flock alive in an unrelated child between fork and exec, even
// with CLOEXEC. Deliberate owner teardown releases the lease before closing;
// an inherited guard in a fork child must never unlock the still-active owner.
struct WriterLock {
    file: File,
    creator_pid: libc::pid_t,
}
impl Drop for WriterLock {
    fn drop(&mut self) {
        if self.creator_pid == unsafe { libc::getpid() } {
            // Drop cannot return an I/O error. If unlock fails, close retains
            // normal kernel cleanup; no acquisition or durability is assumed.
            let _ = self.file.unlock();
        }
    }
}

pub struct IndexedStore {
    directory: PathBuf,
    keyring: PathBuf,
    identity: x25519::Identity,
    _lock: Option<WriterLock>,
    joint: Option<OpenedJointHead>,
    native_publication_budget: Option<cec_ledger::page_store::PublicationBudget>,
    export_snapshot: Option<ExportSelection>,
    export_control: Option<(Arc<AtomicBool>, Instant)>,
    exact_history_resume: Option<RetainedHistoryCandidate>,
    history_overlay: Option<Arc<cec_abci::joint_head::RecoveryReadLease>>,
    maintenance_space: Arc<Mutex<u64>>,
    legacy_source: Option<Hash>,
    migration_staging: bool,
    staging_source: Option<Hash>,
    staging_parent: Option<Hash>,
    staging_generation: Option<u64>,
    anchor: Anchor,
    root: Option<Reference>,
    metadata: Zeroizing<Vec<u8>>,
    poisoned: bool,
    work: Work,
    #[cfg(test)]
    failpoint: Option<Failpoint>,
    #[cfg(test)]
    fixture_export_hook: Option<RuntimeExportHook>,
}

pub struct Transaction<'a> {
    store: &'a mut IndexedStore,
    root: Option<Reference>,
    metadata: Zeroizing<Vec<u8>>,
}

impl IndexedStore {
    /// Restore only from the directly opened, exclusively owned protected head.
    /// The head supplies authority; ciphertext decoding alone supplies none.
    pub(crate) fn open_joint(directory: &Path, head: OpenedJointHead) -> Result<Self> {
        Self::open_joint_internal(directory, head, false)
    }
    fn open_joint_internal(
        directory: &Path,
        head: OpenedJointHead,
        restoring: bool,
    ) -> Result<Self> {
        if !restoring {
            for path in [
                directory.join(RESTORE_STAGE),
                restore_stage_path(directory, head.keyring_directory())?,
            ] {
                match fs::symlink_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(WalletError::PersistenceUncertain),
                }
            }
        }
        private_dir(directory)?;
        private_dir(&directory.join("objects"))?;
        if directory
            .join("objects")
            .canonicalize()
            .map_err(|_| WalletError::Io)?
            != head.objects_directory()
        {
            return Err(WalletError::Permissions);
        }
        let selected = head.private_selection().map_err(joint_error)?;
        let identity = established_identity(&head)?;
        let keyring = head.keyring_directory().to_path_buf();
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            _lock: None,
            joint: Some(head),
            native_publication_budget: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            legacy_source: selected.legacy_source_cipher_sha,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet: selected.wallet,
                context: context_digest(&selected.context)?,
                generation: selected.generation,
                manifest: selected.manifest_cipher_sha,
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        if selected.rooted_manifest_commitment != digest(&encode_anchor(&store.anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        store.load_joint_manifest()?;
        Ok(store)
    }

    /// Stage a migration under the established identity and owned lease. This
    /// creates no selected generation and cannot expose a submission. The exact
    /// old ciphertext is retained and checked against the v1 protected head by
    /// commit_joint before one atomic activation fences every legacy reader.
    pub(crate) fn stage_joint_migration(
        directory: &Path,
        mut head: OpenedJointHead,
        legacy_cipher: &[u8],
    ) -> Result<Self> {
        private_dir(directory)?;
        private_dir(&directory.join("objects"))?;
        if directory
            .join("objects")
            .canonicalize()
            .map_err(|_| WalletError::Io)?
            != head.objects_directory()
        {
            return Err(WalletError::Permissions);
        }
        if !matches!(
            head.private_selection(),
            Err(cec_abci::joint_head::Error::MigrationRequired)
        ) {
            return Err(WalletError::JournalRollback);
        }
        let identity = established_identity(&head)?;
        let staging_source = head.selection_hash().map_err(joint_error)?;
        let legacy_source = head
            .stage_ciphertext_object(legacy_cipher)
            .map_err(joint_error)?;
        let wallet = head.wallet_identity().map_err(joint_error)?;
        let context = context_digest(head.expected_context())?;
        let keyring = head.keyring_directory().to_path_buf();
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            _lock: None,
            joint: Some(head),
            native_publication_budget: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            legacy_source: Some(legacy_source),
            migration_staging: true,
            staging_source: Some(staging_source),
            staging_parent: None,
            staging_generation: Some(0),
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context,
                generation: 0,
                manifest: [0; 32],
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        store.restore_migration_stage()?;
        #[cfg(test)]
        {
            store.failpoint = NEXT_JOINT_MIGRATION_FAILURE.with(|failure| failure.take());
        }
        Ok(store)
    }
    /// Begin a bounded staged private scan. Ordinary actor mutations must defer
    /// until final commit_joint; only the same selected source may be read.
    pub(crate) fn begin_coherent_update(&mut self) -> Result<()> {
        self.check_current()?;
        if self.staging_source.is_some() {
            return Err(WalletError::Busy);
        }
        let source = self.joint_head()?.selection_hash().map_err(joint_error)?;
        let generation = self
            .anchor
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.staging_source = Some(source);
        self.staging_parent = Some(self.anchor.manifest);
        self.staging_generation = Some(generation);
        Ok(())
    }
    pub(crate) fn coherent_update_pending(&self) -> bool {
        self.staging_source.is_some()
    }
    /// Discard only this handle's unselected scan view. The selected keyring
    /// head and every immutable candidate object remain unchanged. No elected
    /// counter, reservation, outbox or signing history is rolled back.
    pub(crate) fn abort_coherent_update(&mut self) -> Result<()> {
        self.check_current()?;
        if self.staging_source.is_none() {
            return Ok(());
        }
        if self.migration_staging {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let selected = head.private_selection().map_err(joint_error)?;
        if Some(head.selection_hash().map_err(joint_error)?) != self.staging_source {
            return Err(WalletError::JournalRollback);
        }
        let anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: selected.wallet,
            context: context_digest(&selected.context)?,
            generation: selected.generation,
            manifest: selected.manifest_cipher_sha,
        };
        if selected.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        self.poisoned = true;
        self.anchor = anchor;
        self.root = None;
        self.metadata = Zeroizing::new(Vec::new());
        self.load_joint_manifest()?;
        self.staging_source = None;
        self.staging_parent = None;
        self.staging_generation = None;
        self.poisoned = false;
        self.check_current()
    }
    fn migration_stage_path(&self) -> Result<PathBuf> {
        let source = self.staging_source.ok_or(WalletError::Artifact)?;
        Ok(self
            .keyring
            .join(format!("llwr-migration-stage-{}.json", hex::encode(source))))
    }
    fn restore_migration_stage(&mut self) -> Result<()> {
        if !self.migration_staging {
            return Err(WalletError::Artifact);
        }
        self.check_current()?;
        let path = self.migration_stage_path()?;
        let bytes = match fs::symlink_metadata(&path) {
            Ok(_) => read_private(&path, 4096)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(WalletError::Io),
        };
        let stage: MigrationStage =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if stage.version != 1
            || Some(stage.source_selection) != self.staging_source
            || Some(stage.source_cipher) != self.legacy_source
            || stage.anchor.schema != SCHEMA
            || stage.anchor.wallet != self.anchor.wallet
            || stage.anchor.context != self.anchor.context
            || stage.anchor.generation != 0
            || stage.anchor.manifest == [0; 32]
        {
            return Err(WalletError::JournalRollback);
        }
        self.anchor = stage.anchor;
        self.load_joint_manifest()?;
        self.check_current()
    }
    fn persist_migration_stage(&self) -> Result<()> {
        if !self.migration_staging {
            return Ok(());
        }
        let stage = MigrationStage {
            version: 1,
            source_selection: self.staging_source.ok_or(WalletError::Artifact)?,
            source_cipher: self.legacy_source.ok_or(WalletError::Artifact)?,
            anchor: self.anchor.clone(),
        };
        let bytes = serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?;
        if bytes.len() > 4096 {
            return Err(WalletError::Limit);
        }
        let target = self.migration_stage_path()?;
        let temporary = self
            .keyring
            .join(format!(".llwr-migration-stage-{}.tmp", random_name()?));
        write_new(&temporary, &bytes)?;
        sync_dir(&self.keyring)?;
        observed_rename(temporary, target).map_err(|_| WalletError::Io)?;
        sync_dir(&self.keyring)
    }
    pub(crate) fn joint_head(&self) -> Result<&OpenedJointHead> {
        self.joint.as_ref().ok_or(WalletError::NotSynchronized)
    }
    pub(crate) fn check_native_writable(&mut self) -> Result<()> {
        self.check_current()?;
        if self.export_snapshot.is_some() {
            return Err(WalletError::Permissions);
        }
        if let Some(head) = &self.joint {
            head.check_writable().map_err(joint_error)?;
        }
        Ok(())
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn activate_pndr_publication(
        &mut self,
        authority: Arc<cec_abci::pndr_publication::Authority>,
    ) -> Result<()> {
        self.check_current()?;
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .activate_publication(authority)
            .map_err(joint_error)?;
        self.check_current()
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn bootstrap_pndr_publication(
        &mut self,
        authority: Arc<cec_abci::pndr_publication::Authority>,
        archive: Vec<u8>,
    ) -> Result<()> {
        self.check_current()?;
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .bootstrap_publication(authority, archive)
            .map_err(joint_error)?;
        self.check_current()
    }
    pub(crate) fn check_joint_selection(&self, expected: Hash) -> Result<()> {
        if self.joint_head()?.selection_hash().map_err(joint_error)? != expected {
            return Err(WalletError::History);
        }
        Ok(())
    }
    fn load_joint_manifest(&mut self) -> Result<()> {
        match self.read_object(self.anchor.manifest)? {
            Object::Manifest {
                generation,
                previous,
                root,
                metadata,
            } if generation == self.anchor.generation
                && (generation == 0) == previous.is_none()
                && metadata.len() <= MAX_METADATA =>
            {
                if let Some(reference) = &root {
                    check_reference(reference)?;
                    self.load_page(reference)?;
                }
                self.root = root;
                self.metadata = Zeroizing::new(metadata);
                Ok(())
            }
            _ => Err(WalletError::Artifact),
        }
    }
    /// Fresh disposable/private store only. Migration must reuse the existing
    /// protected identity through a separately reviewed integration interface.
    pub fn create(directory: &Path, keyring: &Path, context: Hash) -> Result<Self> {
        make_dir(directory)?;
        make_dir(keyring)?;
        locations(directory, keyring)?;
        let lock = lock(keyring, true)?;
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingAttempt);
        let identity = x25519::Identity::generate();
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingSuccess);
        write_new(
            &keyring.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )?;
        make_dir(&directory.join("objects"))?;
        let mut wallet = [0; 32];
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WalletIdAttempt);
        OsRng
            .try_fill_bytes(&mut wallet)
            .map_err(|_| WalletError::Entropy)?;
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WalletIdSuccess);
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring: keyring.to_path_buf(),
            identity,
            _lock: Some(lock),
            joint: None,
            native_publication_budget: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            legacy_source: None,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context,
                generation: 0,
                manifest: [0; 32],
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        let manifest = store.write_object(Object::Manifest {
            generation: 0,
            previous: None,
            root: None,
            metadata: Vec::new(),
        })?;
        store.anchor.manifest = manifest;
        write_new(
            &keyring.join("current-head"),
            &encode_anchor(&store.anchor)?,
        )?;
        store.work.syncs = store.work.syncs.saturating_add(2);
        Ok(store)
    }

    pub fn open(directory: &Path, keyring: &Path, expected_context: Hash) -> Result<Self> {
        private_dir(directory)?;
        private_dir(keyring)?;
        private_dir(&directory.join("objects"))?;
        locations(directory, keyring)?;
        let lock = lock(keyring, false)?;
        let raw_identity = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
        let identity = std::str::from_utf8(&raw_identity)
            .map_err(|_| WalletError::Encryption)?
            .parse()
            .map_err(|_| WalletError::Encryption)?;
        let (anchor, head_bytes) = read_anchor(keyring)?;
        if anchor.context != expected_context {
            return Err(WalletError::Network);
        }
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring: keyring.to_path_buf(),
            identity,
            _lock: Some(lock),
            joint: None,
            native_publication_budget: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            legacy_source: None,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work {
                head_reads: 1,
                head_bytes_read: head_bytes as u64,
                ..Work::default()
            },
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        match store.read_object(store.anchor.manifest)? {
            Object::Manifest {
                generation,
                previous,
                root,
                metadata,
            } if generation == store.anchor.generation
                && (generation == 0) == previous.is_none()
                && metadata.len() <= MAX_METADATA =>
            {
                if let Some(reference) = &root {
                    check_reference(reference)?;
                    store.load_page(reference)?;
                }
                store.root = root;
                store.metadata = Zeroizing::new(metadata);
            }
            _ => return Err(WalletError::Artifact),
        }
        Ok(store)
    }

    pub fn generation(&self) -> u64 {
        self.anchor.generation
    }
    pub fn count(&self) -> u64 {
        self.root.as_ref().map_or(0, |r| r.count)
    }
    pub fn metadata(&mut self) -> Result<&[u8]> {
        self.check_current()?;
        Ok(&self.metadata)
    }
    pub(crate) fn set_native_publication_budget(
        &mut self,
        budget: cec_ledger::page_store::PublicationBudget,
    ) -> Result<()> {
        self.native_publication_budget = Some(budget.clone());
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .set_publication_budget(budget);
        Ok(())
    }
    pub fn work(&self) -> Work {
        self.work
    }

    /// Best-effort fresh-work admission against both persistence locations.
    /// The caller includes ALL still-reserved completion credits, not lifetime
    /// history. Completion writes do not use this gate. Other host writers can
    /// still consume space later; an I/O failure retains the selected history
    /// and poisons uncertain handles rather than inventing successful capacity.
    /// Numeric capacity DATA shared only with the captured backup reader. It
    /// cannot select a root, construct replay authority or authorize a payment.
    pub(crate) fn set_maintenance_space_requirement(&mut self, bytes: u64) -> Result<()> {
        if self.export_snapshot.is_some() && self.history_overlay.is_none() {
            return Err(WalletError::Artifact);
        }
        let provisional = self.coherent_update_pending() || self.migration_staging;
        let mut current = self
            .maintenance_space
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        *current = if provisional {
            (*current).max(bytes)
        } else {
            bytes
        };
        Ok(())
    }
    pub(crate) fn raise_maintenance_space_requirement(&mut self, bytes: u64) -> Result<()> {
        if self.export_snapshot.is_some() && self.history_overlay.is_none() {
            return Err(WalletError::Artifact);
        }
        let mut current = self
            .maintenance_space
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        *current = (*current).max(bytes);
        Ok(())
    }
    fn maintenance_budget(&self) -> Result<MaintenanceBudget> {
        Ok(MaintenanceBudget {
            requirement: self.maintenance_space.clone(),
            protected_devices: [
                fs::metadata(&self.directory)
                    .map_err(|_| WalletError::Io)?
                    .dev(),
                fs::metadata(&self.keyring)
                    .map_err(|_| WalletError::Io)?
                    .dev(),
            ],
            control: self.export_control.clone(),
        })
    }

    pub(crate) fn check_admission_headroom(
        &mut self,
        object_bytes: u64,
        head_bytes: u64,
    ) -> Result<()> {
        self.check_native_writable()?;
        let capacity = self.maintenance_space.clone();
        let _capacity_guard = capacity
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        self.check_current()?;
        if self.export_snapshot.is_some() || object_bytes == 0 || head_bytes == 0 {
            return Err(WalletError::Limit);
        }
        // If both locations share a filesystem, this sum conservatively counts
        // both obligations. On separate filesystems it remains conservative.
        let required = object_bytes
            .checked_add(head_bytes)
            .ok_or(WalletError::Limit)?;
        for path in [&self.directory, &self.keyring] {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|_| WalletError::Io)?;
            let metadata = file.metadata().map_err(|_| WalletError::Io)?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(WalletError::Permissions);
            }
            // SAFETY: fstatvfs fills a live numeric C struct for this owned fd.
            let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(&file), &mut stats) } != 0 {
                return Err(WalletError::Io);
            }
            let fragment = if stats.f_frsize == 0 {
                stats.f_bsize
            } else {
                stats.f_frsize
            };
            let available = u128::from(stats.f_bavail) * u128::from(fragment);
            // Match maintenance admission: reserve potential object/head
            // inodes as well as blocks before auxiliary/fresh financial work.
            // Selected completion and recovery do not call this admission gate.
            if fragment == 0
                || available < u128::from(required)
                || u128::from(stats.f_favail)
                    < u128::from(required).div_ceil(u128::from(fragment)) + 16
            {
                return Err(WalletError::Limit);
            }
        }
        self.check_current()
    }
    fn job_directories(&mut self, create: bool) -> Result<Option<(PathBuf, PathBuf)>> {
        if self.export_snapshot.is_some() || self.joint.is_none() {
            return Err(WalletError::Permissions);
        }
        self.check_current()?;
        self.joint_head()?.generation().map_err(joint_error)?;
        let budget = self.maintenance_budget()?;
        let base = self.keyring.join("export-jobs-v1");
        match fs::symlink_metadata(&base) {
            Ok(_) => private_dir(&base)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(&self.keyring)?;
                make_dir(&base)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        let records = base.join("records");
        let active = base.join("active");
        for path in [&records, &active] {
            match fs::symlink_metadata(path) {
                Ok(_) => private_dir(path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                    let _guard = budget.metadata_guard(&base)?;
                    make_dir(path)?;
                }
                Err(_) => return Err(WalletError::Artifact),
            }
        }
        self.check_current()?;
        Ok(Some((records, active)))
    }
    fn job_active_ids(&mut self, active: &Path) -> Result<Vec<Hash>> {
        private_dir(active)?;
        let mut ids = Vec::with_capacity(MAX_ACTIVE_JOBS);
        for item in fs::read_dir(active).map_err(|_| WalletError::Io)? {
            if ids.len() == MAX_ACTIVE_JOBS {
                return Err(WalletError::Limit);
            }
            let item = item.map_err(|_| WalletError::Io)?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| WalletError::Artifact)?;
            if name.len() != 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(WalletError::Artifact);
            }
            let id: Hash = hex::decode(name)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let marker = read_private(&item.path(), 1)?;
            self.work.job_files_read = self
                .work
                .job_files_read
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
            self.work.job_read_bytes = self
                .work
                .job_read_bytes
                .checked_add(marker.len() as u64)
                .ok_or(WalletError::Limit)?;
            if marker.as_slice() != [1] {
                return Err(WalletError::Artifact);
            }
            ids.push(id);
        }
        ids.sort();
        Ok(ids)
    }
    pub(crate) fn runtime_job_record(&mut self, id: Hash) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some((records, _)) = self.job_directories(false)? else {
            return Ok(None);
        };
        let path = records.join(hex::encode(id));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(WalletError::Io),
            Ok(_) => {}
        }
        let ciphertext = read_private(&path, MAX_JOB_BYTES + 64 * 1024)?;
        self.work.job_files_read = self
            .work
            .job_files_read
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.work.job_read_bytes = self
            .work
            .job_read_bytes
            .checked_add(ciphertext.len() as u64)
            .ok_or(WalletError::Limit)?;
        let decryptor = age::Decryptor::new_buffered(ciphertext.as_slice())
            .map_err(|_| WalletError::Encryption)?;
        let mut reader = decryptor
            .decrypt(std::iter::once(&self.identity as &dyn age::Identity))
            .map_err(|_| WalletError::Encryption)?;
        let mut raw = Zeroizing::new(Vec::new());
        (&mut reader)
            .take((MAX_JOB_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| WalletError::Encryption)?;
        if raw.len() > MAX_JOB_BYTES {
            return Err(WalletError::Limit);
        }
        let mut envelope: JobEnvelope =
            serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if envelope.schema != JOB_SCHEMA
            || envelope.wallet != self.anchor.wallet
            || envelope.context != self.anchor.context
            || envelope.id != id
        {
            return Err(WalletError::Artifact);
        }
        self.check_current()?;
        Ok(Some(Zeroizing::new(std::mem::take(&mut envelope.payload))))
    }
    fn job_atomic(&mut self, directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
        // Retained incomplete writes never enter the finite active directory.
        let staging = directory.parent().ok_or(WalletError::Io)?;
        private_dir(staging)?;
        let budget = self.maintenance_budget()?;
        let temporary = staging.join(format!(".{}.partial", random_name()?));
        let target = directory.join(name);
        let old = match fs::symlink_metadata(&target) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => Some(m.len()),
            Ok(_) => return Err(WalletError::Permissions),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(WalletError::Io),
        };
        let retained_bytes = i64::try_from(bytes.len()).map_err(|_| WalletError::Limit)?
            - i64::try_from(old.unwrap_or(0)).map_err(|_| WalletError::Limit)?;
        let retained_files = i64::from(old.is_none());
        let permit = self
            .native_publication_budget
            .as_ref()
            .map(|callback| {
                callback(
                    staging,
                    cec_ledger::page_store::PublicationGrowth {
                        bytes: bytes.len() as u64,
                        files: 1,
                        retained_bytes,
                        retained_files,
                        height: None,
                    },
                )
            })
            .transpose()
            .map_err(|_| WalletError::Limit)?;
        let created = {
            let _guard = budget.metadata_guard(staging)?;
            if permit.is_some() {
                new_file_unobserved(&temporary)?
            } else {
                new_file(&temporary)?
            }
        };
        if let Some(p) = &permit {
            p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
        }
        let mut file = BudgetedWriter {
            file: created,
            budget: budget.clone(),
            observed_path: if permit.is_some() {
                None
            } else {
                Some(temporary.clone())
            },
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        self.work.job_files_written = self
            .work
            .job_files_written
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        // Count each successful bounded write even if a later capacity check,
        // fsync or publication refuses; the retained temp remains evidence.
        let mut written = 0;
        while written < bytes.len() {
            let count = file
                .write(&bytes[written..])
                .map_err(|_| WalletError::Limit)?;
            if count == 0 {
                return Err(WalletError::Io);
            }
            self.work.job_written_bytes = self
                .work
                .job_written_bytes
                .checked_add(count as u64)
                .ok_or(WalletError::Limit)?;
            written = written.checked_add(count).ok_or(WalletError::Limit)?;
            if let Some(p) = &permit {
                p.materialized(written as i64, 1)
                    .map_err(|_| WalletError::Limit)?;
            }
        }
        self.work.job_file_sync_attempts = self
            .work
            .job_file_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
        drop(file);
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(staging)?;
        self.check_current()?;
        {
            let _guard = budget.metadata_guard(directory)?;
            if permit.is_some() {
                fs::rename(&temporary, &target)
            } else {
                observed_rename(&temporary, &target)
            }
            .map_err(|_| WalletError::Io)?;
            if let Some(p) = &permit {
                p.materialized(retained_bytes, retained_files)
                    .map_err(|_| WalletError::Limit)?;
            }
        }
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(directory)?;
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(staging)?;
        if let Some(p) = permit {
            p.published().map_err(|_| WalletError::Limit)?;
        }
        self.check_current()
    }
    pub(crate) fn runtime_job_write(&mut self, id: Hash, bytes: &[u8], active: bool) -> Result<()> {
        if bytes.len() > MAX_JOB_BYTES - 1024 {
            return Err(WalletError::Limit);
        }
        let (records, active_directory) =
            self.job_directories(true)?.ok_or(WalletError::Artifact)?;
        let ids = self.job_active_ids(&active_directory)?;
        let already_active = ids.binary_search(&id).is_ok();
        if active && !already_active && ids.len() == MAX_ACTIVE_JOBS {
            return Err(WalletError::Limit);
        }
        let name = hex::encode(id);
        let raw = Zeroizing::new(
            serde_json::to_vec(&JobEnvelope {
                schema: JOB_SCHEMA.into(),
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                id,
                payload: bytes.to_vec(),
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        if raw.len() > MAX_JOB_BYTES {
            return Err(WalletError::Limit);
        }
        let ciphertext =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        // Selection is deliberately unchanged; durable active admission is ACKed
        // only after both record and bounded marker have reached their directories.
        self.job_atomic(&records, &name, &ciphertext)?;
        if active && !already_active {
            self.job_atomic(&active_directory, &name, &[1])?;
        } else if !active && already_active {
            let permit = self
                .native_publication_budget
                .as_ref()
                .map(|callback| {
                    callback(
                        &active_directory,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: 0,
                            files: 0,
                            retained_bytes: -1,
                            retained_files: -1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| WalletError::Limit)?;
            let target = active_directory.join(&name);
            if permit.is_some() {
                fs::remove_file(&target)
            } else {
                observed_remove_file(&target)
            }
            .map_err(|_| WalletError::Io)?;
            if let Some(p) = permit {
                p.published().map_err(|_| WalletError::Limit)?;
            }
        }
        // Retry uncertain marker publication/removal durability even when its
        // new state is already visible. File existence alone never supplies ACK.
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(&active_directory)?;
        self.check_current()
    }
    pub(crate) fn runtime_job_active(
        &mut self,
        after: Option<Hash>,
        limit: usize,
    ) -> Result<Vec<(Hash, Zeroizing<Vec<u8>>)>> {
        if limit == 0 || limit > 32 {
            return Err(WalletError::Limit);
        }
        let Some((_, active)) = self.job_directories(false)? else {
            return Ok(Vec::new());
        };
        let ids = self.job_active_ids(&active)?;
        let mut result = Vec::with_capacity(limit.min(MAX_ACTIVE_JOBS));
        for id in ids
            .into_iter()
            .filter(|id| after.is_none_or(|after| *id > after))
            .take(limit)
        {
            let record = self.runtime_job_record(id)?.ok_or(WalletError::Artifact)?;
            result.push((id, record));
        }
        self.check_current()?;
        Ok(result)
    }
    // Only the private recovery adapter can mint this DATA overlay. Normal
    // transaction()/check_native_writable remain closed to all export readers.
    pub(crate) fn history_overlay_active(&self) -> bool {
        self.history_overlay.is_some()
    }
    pub(crate) fn history_overlay_transaction(&mut self) -> Result<Transaction<'_>> {
        self.check_current()?;
        if self.history_overlay.is_none()
            || self.export_snapshot.is_none()
            || self.joint.is_some()
            || self.staging_source.is_none()
        {
            return Err(WalletError::Permissions);
        }
        let root = self.root.clone();
        let metadata = self.metadata.clone();
        Ok(Transaction {
            store: self,
            root,
            metadata,
        })
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn history_overlay_pair(
        recovery: &cec_abci::joint_head::OpenedHistoryRecovery,
    ) -> Result<(Self, Self)> {
        let parent = recovery.parent_snapshot().map_err(joint_error)?;
        let target = recovery.target_snapshot().map_err(joint_error)?;
        let identity = recovery
            .with_identity_reader(parse_identity_reader)
            .map_err(joint_error)?;
        let build = |data: cec_abci::joint_head::HistorySnapshot| -> Result<Self> {
            let private = data.private;
            let mut reader = Self {
                directory: recovery
                    .objects_directory()
                    .parent()
                    .ok_or(WalletError::Artifact)?
                    .to_path_buf(),
                keyring: recovery.keyring_directory().to_path_buf(),
                identity: identity.clone(),
                _lock: None,
                joint: None,
                native_publication_budget: None,
                export_snapshot: Some(ExportSelection {
                    selected_head: data.selected_head,
                    metadata_objects: data.metadata_objects,
                }),
                export_control: None,
                exact_history_resume: None,
                history_overlay: None,
                maintenance_space: Arc::new(Mutex::new(0)),
                legacy_source: private.legacy_source_cipher_sha,
                migration_staging: false,
                staging_source: None,
                staging_parent: None,
                staging_generation: None,
                anchor: Anchor {
                    schema: SCHEMA.into(),
                    wallet: private.wallet,
                    context: context_digest(&private.context)?,
                    generation: private.generation,
                    manifest: private.manifest_cipher_sha,
                },
                root: None,
                metadata: Zeroizing::new(Vec::new()),
                poisoned: false,
                work: Work::default(),
                #[cfg(test)]
                failpoint: None,
                #[cfg(test)]
                fixture_export_hook: None,
            };
            if private.rooted_manifest_commitment != digest(&encode_anchor(&reader.anchor)?) {
                return Err(WalletError::JournalRollback);
            }
            reader.load_joint_manifest()?;
            crate::wallet_store::WalletStore::audit_publication_candidate(
                reader,
                recovery.context(),
                recovery.wallet(),
            )
        };
        let source = digest(&parent.selected_head);
        if target.private.source_selection_sha != source
            || parent.private.generation.checked_add(1) != Some(target.private.generation)
            || parent.private.context != target.private.context
            || parent.private.wallet != target.private.wallet
        {
            return Err(WalletError::JournalRollback);
        }
        let mut parent = build(parent)?;
        let mut target = build(target)?;
        match target.read_object(target.anchor.manifest)? {
            Object::Manifest {
                previous: Some(previous),
                ..
            } if previous == parent.anchor.manifest => (),
            _ => return Err(WalletError::JournalRollback),
        }
        target.audit_retained_history_original_closure()?;
        parent.staging_source = Some(source);
        parent.staging_parent = Some(parent.anchor.manifest);
        parent.staging_generation = Some(target.anchor.generation);
        parent.history_overlay = Some(recovery.read_lease().map_err(joint_error)?);
        Ok((parent, target))
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn compare_history_overlay(
        mut self,
        mut target: Self,
        context: &JointContext,
        wallet: Hash,
    ) -> Result<()> {
        self.check_current()?;
        if self.history_overlay.is_none()
            || self.staging_generation != Some(target.anchor.generation)
        {
            return Err(WalletError::Permissions);
        }
        // Adopt only comparison identity; never load target rows or metadata into
        // the independently recomputed root. No selected file is changed.
        self.anchor = target.anchor.clone();
        self.export_snapshot = target.export_snapshot.clone();
        let mut expected =
            crate::wallet_store::WalletStore::audit_publication_candidate(self, context, wallet)?;
        Self::same_history_effects(&mut expected, &mut target)?;
        expected.check_current()
    }
    pub fn transaction(&mut self) -> Result<Transaction<'_>> {
        if self.export_snapshot.is_some() {
            return Err(WalletError::Permissions);
        }
        self.check_current()?;
        self.check_native_writable()?;
        let root = self.root.clone();
        let metadata = self.metadata.clone();
        Ok(Transaction {
            store: self,
            root,
            metadata,
        })
    }
    pub(crate) fn prepare_export(&mut self) -> Result<FrozenExport> {
        self.check_current()?;
        if self.coherent_update_pending() || self.export_snapshot.is_some() {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let selected_head = head.selected_head_bytes().map_err(joint_error)?;
        let metadata_objects = head.selected_backup_objects().map_err(joint_error)?;
        let selection_hash = digest(&selected_head);
        if head.selection_hash().map_err(joint_error)? != selection_hash {
            return Err(WalletError::JournalRollback);
        }
        Ok(FrozenExport {
            selection_hash,
            reader: Self {
                directory: self.directory.clone(),
                keyring: self.keyring.clone(),
                identity: self.identity.clone(),
                _lock: None,
                joint: None,
                native_publication_budget: None,
                export_snapshot: Some(ExportSelection {
                    selected_head,
                    metadata_objects,
                }),
                export_control: None,
                exact_history_resume: None,
                history_overlay: None,
                maintenance_space: self.maintenance_space.clone(),
                legacy_source: self.legacy_source,
                migration_staging: false,
                staging_source: None,
                staging_parent: None,
                staging_generation: None,
                anchor: self.anchor.clone(),
                root: self.root.clone(),
                metadata: self.metadata.clone(),
                poisoned: false,
                work: Work::default(),
                #[cfg(test)]
                failpoint: None,
                #[cfg(test)]
                fixture_export_hook: None,
            },
        })
    }
    /// Export the complete *unselected* candidate through the maintained joint
    /// grammar. PreparedPublication is opaque native DATA from the real head;
    /// this snapshot cannot create a writer, substitute roots or select itself.
    #[cfg(feature = "pndr-recovery-candidate")]
    fn publication_candidate_archive(
        &self,
        prepared: &cec_abci::joint_head::PreparedPublication,
        anchor: &Anchor,
        root: Option<Reference>,
        metadata: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let _timing = HistoryTiming::new("ARCHIVE_WORK");
        let head = self.joint_head()?;
        let lease = head.protected_read_lease().map_err(joint_error)?;
        if lease.selection_hash() != prepared.source_hash() {
            return Err(WalletError::JournalRollback);
        }
        let mut candidate = Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            _lock: None,
            joint: None,
            native_publication_budget: None,
            export_snapshot: Some(ExportSelection {
                selected_head: prepared.head_bytes().to_vec(),
                metadata_objects: prepared.metadata_objects().to_vec(),
            }),
            export_control: self.export_control.clone(),
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            legacy_source: self.legacy_source,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: anchor.clone(),
            root,
            metadata,
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        // Parse the staged manifest itself before using copied root/metadata.
        // This proves that prepared head, actual ciphertext and all domain
        // audits describe exactly the same native candidate.
        history_stage("ARCHIVE_MANIFEST", candidate.load_joint_manifest())?;
        candidate = history_stage(
            "ARCHIVE_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                candidate,
                head.expected_context(),
                anchor.wallet,
            ),
        )?;
        lease.check_current().map_err(joint_error)?;
        let limits = ArchiveExportLimits {
            max_archive_bytes: crate::pndr_archive_verifier::ARCHIVE_CAP,
            max_seen_files: crate::pndr_archive_verifier::ARCHIVE_CAP / 36,
        };
        let usage = candidate.count_export(limits)?;
        let budget = candidate.maintenance_budget()?;
        let archive = self
            .directory
            .join(format!(".pndr-publication-{}.archive", random_name()?));
        let marker = self
            .directory
            .join(format!(".pndr-publication-seen-{}", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(&self.directory)?;
            make_dir(&marker)?;
            new_file(&archive)?
        };
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(archive.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let mut output = ExportStream::output(writer, marker.clone(), limits);
        if candidate.stream_export(&mut output)?.as_deref() != Some(prepared.head_bytes())
            || output.usage() != usage
        {
            return Err(WalletError::JournalRollback);
        }
        let writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        drop(writer);
        sync_dir(&self.directory)?;
        lease.check_current().map_err(joint_error)?;
        let bytes = Zeroizing::new(read_private(
            &archive,
            crate::pndr_archive_verifier::ARCHIVE_CAP as usize,
        )?);
        if bytes.len() as u64 != usage.archive_bytes || digest(&bytes) != usage.stream_sha256 {
            return Err(WalletError::Artifact);
        }
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            observed_remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        sync_dir(&self.directory)?;
        lease.check_current().map_err(joint_error)?;
        // Exact archive bytes remain retained local evidence after either
        // provider outcome. Nothing here installs or promotes the candidate.
        Ok(bytes)
    }
    pub(crate) fn resume_export(
        &mut self,
        selected: Hash,
        generation: u64,
    ) -> Result<FrozenExport> {
        self.check_current()?;
        if self.coherent_update_pending() || self.export_snapshot.is_some() {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let (selected_head, private, metadata_objects) = head
            .retained_private_backup(selected)
            .map_err(joint_error)?;
        if digest(&selected_head) != selected || private.generation != generation {
            return Err(WalletError::JournalRollback);
        }
        let anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: private.wallet,
            context: context_digest(&private.context)?,
            generation,
            manifest: private.manifest_cipher_sha,
        };
        if private.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        let mut reader = Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            _lock: None,
            joint: None,
            native_publication_budget: None,
            export_snapshot: Some(ExportSelection {
                selected_head,
                metadata_objects,
            }),
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            legacy_source: private.legacy_source_cipher_sha,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        };
        reader.load_joint_manifest()?;
        Ok(FrozenExport {
            reader,
            selection_hash: selected,
        })
    }

    /// Called only after the maintained owner import and complete private DATA
    /// audits. Captures immutable DATA without retaining a guarded writer handle.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn retained_history_candidate(
        &mut self,
        binding: cec_core::pndr_publication::NativeBinding,
        descriptor: Zeroizing<Vec<u8>>,
        archive: Zeroizing<Vec<u8>>,
    ) -> Result<RetainedHistoryCandidate> {
        let head = self.joint_head()?;
        let private = head.private_selection().map_err(joint_error)?;
        let height = head.replay_height().map_err(joint_error)?;
        if binding.command_kind != 2
            || binding.parent != private.source_selection_sha
            || binding.head != head.selection_hash().map_err(joint_error)?
            || binding.private_manifest != private.manifest_cipher_sha
            || binding.public_record != head.public_record_hash().map_err(joint_error)?
            || binding.archive_length != archive.len() as u64
            || binding.archive_digest != digest(&archive)
            || archive.len() > 4 * 1024 * 1024
            || descriptor.len() > 24576
        {
            return Err(WalletError::JournalRollback);
        }
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(binding.parent);
        command.extend(binding.private_manifest);
        command.extend(binding.public_record);
        command.push(binding.command_kind);
        if digest(&command) != binding.command {
            return Err(WalletError::JournalRollback);
        }
        let frozen = self.prepare_export()?;
        let selection = frozen
            .reader
            .export_snapshot
            .clone()
            .ok_or(WalletError::Artifact)?;
        Ok(RetainedHistoryCandidate {
            reader: Box::new(frozen.reader),
            private,
            binding,
            selection,
            descriptor,
            archive,
            height,
        })
    }

    pub(crate) fn arm_exact_history_resume(
        &mut self,
        target: RetainedHistoryCandidate,
    ) -> Result<()> {
        self.check_current()?;
        self.check_native_writable()?;
        let head = self.joint_head()?;
        let private = head.private_selection().map_err(joint_error)?;
        if self.exact_history_resume.is_some()
            || self.coherent_update_pending()
            || self.export_snapshot.is_some()
            || target.binding.parent != head.selection_hash().map_err(joint_error)?
            || target.private.generation
                != private
                    .generation
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
            || target.private.context != private.context
            || target.private.wallet != private.wallet
            || target.reader.identity.to_public().to_string()
                != self.identity.to_public().to_string()
            || target.height <= head.replay_height().map_err(joint_error)?
        {
            return Err(WalletError::JournalRollback);
        }
        self.exact_history_resume = Some(target);
        Ok(())
    }
    pub(crate) fn disarm_exact_history_resume(&mut self) -> bool {
        self.exact_history_resume.take().is_some()
    }

    // Same DATA-only reader grammar as publication_candidate_archive. No lock,
    // joint authority, mutation interface, or replay capability is copied.
    fn history_comparison_reader(
        &self,
        anchor: Anchor,
        root: Option<Reference>,
        metadata: Zeroizing<Vec<u8>>,
        selection: ExportSelection,
    ) -> Self {
        Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            _lock: None,
            joint: None,
            native_publication_budget: None,
            export_snapshot: Some(selection),
            export_control: self.export_control.clone(),
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            legacy_source: self.legacy_source,
            migration_staging: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root,
            metadata,
            poisoned: false,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
        }
    }

    /// Compare complete decrypted logical state, including unknown future keys,
    /// retained obligations and all current indexes. Ciphertext identities need
    /// not match: ordinary staging uses randomized authenticated encryption.
    fn same_history_effects(expected: &mut Self, retained: &mut Self) -> Result<()> {
        if expected.anchor.wallet != retained.anchor.wallet
            || expected.anchor.context != retained.anchor.context
            || expected.generation() != retained.generation()
            || expected.metadata()? != retained.metadata()?
            || expected.count() != retained.count()
        {
            return Err(WalletError::JournalRollback);
        }
        let mut a = None;
        let mut b = None;
        let mut count = 0u64;
        loop {
            let left = expected.page(a.as_ref(), 32)?;
            let right = retained.page(b.as_ref(), 32)?;
            if left.rows.len() != right.rows.len()
                || left
                    .rows
                    .iter()
                    .zip(&right.rows)
                    .any(|(x, y)| x.0 != y.0 || x.1 != y.1)
                || left.next.is_some() != right.next.is_some()
            {
                return Err(WalletError::JournalRollback);
            }
            count = count
                .checked_add(left.rows.len() as u64)
                .ok_or(WalletError::Limit)?;
            for (old, next, rows) in [(&a, &left.next, &left.rows), (&b, &right.next, &right.rows)]
            {
                if next.as_ref().is_some_and(|next| {
                    rows.is_empty() || old.as_ref().is_some_and(|old| next.after <= old.after)
                }) {
                    return Err(WalletError::JournalRollback);
                }
            }
            a = left.next;
            b = right.next;
            if a.is_none() {
                return if count == expected.count() && count == retained.count() {
                    Ok(())
                } else {
                    Err(WalletError::JournalRollback)
                };
            }
        }
    }

    fn audit_retained_history_original_closure(&mut self) -> Result<()> {
        // Current-root equality is insufficient: the original store must also
        // retain every historical manifest, index/record and referenced blob.
        // Use the maintained publication retention rules; never copy missing
        // objects back from the independently complete audit quarantine.
        self.audit_retained_ancestry_inner(true)
    }

    /// Read-only installed-candidate audit. The maintained count-only exporter
    /// traverses the complete immutable ancestry and hashes its canonical bytes
    /// without creating disk markers or writing into the original wallet.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn compare_selected_history_data(
        &mut self,
        recovered: &mut Self,
        binding: &cec_core::pndr_publication::NativeBinding,
    ) -> Result<()> {
        let mut actual = self.prepare_export()?.reader;
        let mut expected = recovered.prepare_export()?.reader;
        if actual.identity.to_public().to_string() != expected.identity.to_public().to_string() {
            return Err(WalletError::JournalRollback);
        }
        Self::same_history_effects(&mut actual, &mut expected)?;
        let usage = actual.count_export(ArchiveExportLimits {
            max_archive_bytes: 4 * 1024 * 1024,
            max_seen_files: 4 * 1024 * 1024 / 36,
        })?;
        if usage.archive_bytes != binding.archive_length
            || usage.stream_sha256 != binding.archive_digest
        {
            return Err(WalletError::JournalRollback);
        }
        self.check_joint_selection(binding.head)
    }

    pub fn read(&mut self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.check_current()?;
        check_key(key)?;
        let Some(mut current) = self.root.clone() else {
            return Ok(None);
        };
        for _ in 0..MAX_DEPTH {
            // Even out-of-range absence authenticates the selected page.
            match self.load_page(&current)? {
                Object::Leaf { rows } => {
                    return match rows.binary_search_by(|r| r.key.as_slice().cmp(key)) {
                        Ok(index) => self.read_record(&rows[index]).map(Some),
                        Err(_) => Ok(None),
                    };
                }
                Object::Branch { children } => {
                    let Some(child) = children
                        .into_iter()
                        .find(|r| key >= r.min.as_slice() && key <= r.max.as_slice())
                    else {
                        return Ok(None);
                    };
                    current = child;
                }
                _ => return Err(WalletError::Artifact),
            }
        }
        Err(WalletError::Limit)
    }

    pub fn page(&mut self, cursor: Option<&Cursor>, limit: usize) -> Result<Page> {
        self.range(None, None, cursor, limit, MAX_PAGE_BYTES)
    }

    /// Seek through rooted ranges. Lower is inclusive and upper exclusive;
    /// cursors bind these query bounds as well as the selected generation.
    pub fn range(
        &mut self,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        cursor: Option<&Cursor>,
        limit: usize,
        byte_limit: usize,
    ) -> Result<Page> {
        self.check_current()?;
        if !(1..=MAX_PAGE_ROWS).contains(&limit) || !(1..=MAX_PAGE_BYTES).contains(&byte_limit) {
            return Err(WalletError::Limit);
        }
        if let Some(lower) = lower {
            check_key(lower)?;
        }
        if let Some(upper) = upper {
            check_upper_bound(upper)?;
        }
        if lower.zip(upper).is_some_and(|(lower, upper)| lower > upper) {
            return Err(WalletError::Artifact);
        }
        if cursor.is_some_and(|c| {
            c.wallet != self.anchor.wallet
                || c.context != self.anchor.context
                || c.manifest != self.anchor.manifest
                || c.root != self.root.as_ref().map(|root| root.hash)
                || c.generation != self.anchor.generation
                || c.lower.as_deref() != lower
                || c.upper.as_deref() != upper
        }) {
            return Err(WalletError::JournalRollback);
        }
        let after = cursor.map(|c| c.after.as_slice());
        let mut output = RangeRows {
            rows: Vec::with_capacity(limit),
            limit,
            byte_limit,
            bytes: 0,
            more: false,
        };
        if let Some(root) = self.root.clone() {
            self.collect_range(&root, lower, upper, after, &mut output, 0)?;
        }
        let next = if output.more {
            output.rows.last().map(|r| Cursor {
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                manifest: self.anchor.manifest,
                root: self.root.as_ref().map(|root| root.hash),
                generation: self.anchor.generation,
                after: r.0.clone(),
                lower: lower.map(Vec::from),
                upper: upper.map(Vec::from),
            })
        } else {
            None
        };
        Ok(Page {
            rows: output.rows,
            next,
        })
    }

    pub fn prefix(
        &mut self,
        prefix: &[u8],
        cursor: Option<&Cursor>,
        limit: usize,
        byte_limit: usize,
    ) -> Result<Page> {
        check_key(prefix)?;
        let mut upper = prefix.to_vec();
        while upper.last() == Some(&u8::MAX) {
            upper.pop();
        }
        let last = upper.last_mut().ok_or(WalletError::Artifact)?;
        *last = last.checked_add(1).ok_or(WalletError::Limit)?;
        self.range(Some(prefix), Some(&upper), cursor, limit, byte_limit)
    }

    /// Explicit complete audit; ordinary point queries/reopen do not walk history.
    pub fn audit(&mut self) -> Result<u64> {
        self.check_current()?;
        let Some(root) = self.root.clone() else {
            return Ok(0);
        };
        self.audit_page(&root, 0)
    }

    /// Stream the complete immutable generation ancestry, deduplicating object
    /// hashes with owner-only disk markers instead of a lifetime-sized RAM set.
    /// The output contains ciphertext and a public opaque root, never private rows.
    pub fn export(&mut self, path: &Path) -> Result<()> {
        self.check_current()?;
        if self.coherent_update_pending() {
            return Err(WalletError::Busy);
        }
        let parent = path.parent().ok_or(WalletError::Io)?;
        private_dir(parent)?;
        let budget = self.maintenance_budget()?;
        let marker = parent.join(format!(".llwr-export-seen-{}", random_name()?));
        {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(&marker)?;
        }
        if fs::symlink_metadata(path).is_ok() {
            return Err(WalletError::Io);
        }
        // Keep an incomplete archive under a private evidence name. The final
        // requested path appears only after a complete durable trailer.
        let temporary = parent.join(format!(".llwr-export-{}.partial", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            new_file(&temporary)?
        };
        let output = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let mut stream = ExportStream::output(
            output,
            marker.clone(),
            ArchiveExportLimits {
                max_archive_bytes: u64::MAX,
                max_seen_files: u64::MAX,
            },
        );
        let selected = self.stream_export(&mut stream)?;
        let output = stream.writer.take().ok_or(WalletError::Artifact)?;
        output.sync_all().map_err(|_| WalletError::Io)?;
        drop(output);
        sync_dir(parent)?;
        self.check_current()?;
        if let Some(selected) = selected {
            if self.export_snapshot.is_none() {
                if self
                    .joint_head()?
                    .selected_head_bytes()
                    .map_err(joint_error)?
                    != selected
                {
                    return Err(WalletError::JournalRollback);
                }
            }
        }
        self.check_export_control()?;
        {
            let _guard = budget.metadata_guard(parent)?;
            observed_hard_link(&temporary, path).map_err(|_| WalletError::Io)?;
        }
        sync_dir(parent)?;
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            let entry = entry.map_err(|_| WalletError::Io)?;
            observed_remove_file(entry.path()).map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        Ok(())
    }

    fn count_export(&mut self, limits: ArchiveExportLimits) -> Result<ArchiveExportUsage> {
        self.check_current()?;
        let mut output = ExportStream::count(limits);
        self.stream_export(&mut output)?;
        self.check_current()?;
        Ok(output.usage())
    }
    fn stream_export(&mut self, output: &mut ExportStream) -> Result<Option<Vec<u8>>> {
        let selection = if let Some(snapshot) = &self.export_snapshot {
            Some(snapshot.clone())
        } else if let Some(head) = self.joint.as_ref() {
            Some(ExportSelection {
                selected_head: head.selected_head_bytes().map_err(joint_error)?,
                metadata_objects: head.selected_backup_objects().map_err(joint_error)?,
            })
        } else {
            None
        };
        let selected = if let Some(selection) = selection {
            let selected = selection.selected_head;
            output
                .write_all(JOINT_EXPORT)
                .map_err(|_| WalletError::Io)?;
            write_bounded_bytes(output, &selected, 4096)?;
            let objects = selection.metadata_objects;
            if objects.len() != 3 {
                return Err(WalletError::Artifact);
            }
            output
                .write_all(&3u32.to_le_bytes())
                .map_err(|_| WalletError::Io)?;
            for (hash, bytes) in objects {
                if digest(&bytes) != hash {
                    return Err(WalletError::Artifact);
                }
                output.write_all(&hash).map_err(|_| WalletError::Io)?;
                write_bounded_bytes(output, &bytes, 1024 * 1024)?;
            }
            // Exact legacy ciphertext remains unique retained evidence. It is
            // streamed as ciphertext and never decoded with the new page codec.
            output
                .write_all(&[u8::from(self.legacy_source.is_some())])
                .map_err(|_| WalletError::Io)?;
            if let Some(hash) = self.legacy_source {
                let mut source = open_readonly_object(&self.path(hash), MAX_LEGACY_CIPHER)?;
                let length = source.metadata().map_err(|_| WalletError::Io)?.len();
                output
                    .write_all(&hash)
                    .and_then(|_| output.write_all(&length.to_le_bytes()))
                    .map_err(|_| WalletError::Io)?;
                copy_hashed_controlled(
                    &mut source,
                    output,
                    length,
                    hash,
                    self.export_control.as_ref(),
                )?;
            }
            Some(selected)
        } else {
            output.write_all(EXPORT).map_err(|_| WalletError::Io)?;
            None
        };
        let head = encode_anchor(&self.anchor)?;
        output
            .write_all(&(head.len() as u32).to_le_bytes())
            .and_then(|_| output.write_all(&head))
            .map_err(|_| WalletError::Io)?;
        #[cfg(test)]
        let mut first_written_frame = true;
        let mut pending = vec![(self.anchor.manifest, 0usize)];
        while let Some((hash, depth)) = pending.pop() {
            // Manifest ancestry is processed sequentially, not at tree depth.
            if depth > MAX_DEPTH {
                return Err(WalletError::Limit);
            }
            if !output.first_visit(hash)? {
                continue;
            }
            let ciphertext = self.read_cipher(hash)?;
            let object = self.decode_object(&ciphertext)?;
            match object {
                Object::Manifest {
                    generation,
                    previous,
                    root,
                    metadata,
                } => {
                    if metadata.len() > MAX_METADATA || (generation == 0) != previous.is_none() {
                        return Err(WalletError::Artifact);
                    }
                    if let Some(previous) = previous {
                        match self.read_object(previous)? {
                            Object::Manifest {
                                generation: prior, ..
                            } if prior.checked_add(1) == Some(generation) => (),
                            _ => return Err(WalletError::Artifact),
                        }
                        pending.push((previous, 0));
                    }
                    if let Some(root) = root {
                        self.load_page(&root)?;
                        pending.push((root.hash, 0));
                    }
                }
                Object::Branch { children } => {
                    validate_branch(&children)?;
                    for child in children.into_iter().rev() {
                        self.load_page(&child)?;
                        pending.push((child.hash, depth + 1));
                    }
                }
                Object::Leaf { rows } => {
                    validate_leaf(&rows)?;
                    for row in rows.into_iter().rev() {
                        self.read_record(&row)?;
                        pending.push((row.record, depth + 1));
                    }
                }
                Object::Record { key, value } => {
                    check_key(&key)?;
                    if value.len() > MAX_VALUE {
                        return Err(WalletError::Limit);
                    }
                }
            }
            output
                .write_all(&hash)
                .and_then(|_| output.write_all(&(ciphertext.len() as u32).to_le_bytes()))
                .and_then(|_| output.write_all(&ciphertext))
                .map_err(|_| WalletError::Io)?;
            #[cfg(test)]
            if first_written_frame {
                first_written_frame = false;
                if let Some(hook) = &self.fixture_export_hook {
                    if let Some(writer) = &output.writer {
                        let written = writer.file.metadata().map_err(|_| WalletError::Io)?.len();
                        hook(
                            writer.observed_path.as_ref().ok_or(WalletError::Artifact)?,
                            written,
                        )?;
                    }
                }
            }
        }
        // Explicit trailer: truncated archives cannot be reported as complete.
        output
            .write_all(&[0; 32])
            .and_then(|_| output.write_all(&0u32.to_le_bytes()))
            .map_err(|_| WalletError::Io)?;
        Ok(selected)
    }
    fn export_prepared(
        &mut self,
        destination: &Path,
        temporary: &Path,
        marker: &Path,
        planned: ArchiveExportUsage,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<()> {
        self.check_current()?;
        if self.export_snapshot.is_none() || self.coherent_update_pending() {
            return Err(WalletError::Busy);
        }
        let parent = destination.parent().ok_or(WalletError::Io)?;
        private_dir(parent)?;
        for path in [destination, temporary, marker] {
            require_absent(path)?;
        }
        let budget = self.maintenance_budget()?;
        let bytes = planned
            .archive_bytes
            .checked_mul(2)
            .ok_or(WalletError::Limit)?;
        let files = planned
            .seen_files
            .checked_add(2)
            .ok_or(WalletError::Limit)?;
        let permit = publication(
            parent,
            cec_ledger::page_store::PublicationGrowth {
                bytes,
                files,
                retained_bytes: i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                retained_files: 2,
                height: None,
            },
        )
        .map_err(|_| WalletError::Limit)?;
        {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(marker)?;
        }
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            new_file_unobserved(temporary)?
        };
        permit.materialized(0, 1).map_err(|_| WalletError::Limit)?;
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.to_owned()),
            publication: Some(permit),
            written: 0,
            materialized_files: 1,
        };
        let mut output = ExportStream::output(
            writer,
            marker.to_owned(),
            ArchiveExportLimits {
                max_archive_bytes: planned.archive_bytes,
                max_seen_files: planned.seen_files,
            },
        );
        self.stream_export(&mut output)?;
        if output.usage() != planned {
            return Err(WalletError::Artifact);
        }
        let mut writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        let permit = writer.publication.take().ok_or(WalletError::Permissions)?;
        drop(writer);
        sync_dir(parent)?;
        self.check_current()?;
        self.check_export_control()?;
        {
            let _guard = budget.metadata_guard(parent)?;
            fs::hard_link(temporary, destination).map_err(|_| WalletError::Io)?;
        }
        permit
            .materialized(
                i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                i64::try_from(files).map_err(|_| WalletError::Limit)?,
            )
            .map_err(|_| WalletError::Limit)?;
        sync_dir(parent)?;
        let mut remaining = planned.seen_files;
        for entry in fs::read_dir(marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            fs::remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
            remaining = remaining.checked_sub(1).ok_or(WalletError::Artifact)?;
            permit
                .materialized(
                    i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                    2 + i64::try_from(remaining).map_err(|_| WalletError::Limit)?,
                )
                .map_err(|_| WalletError::Limit)?;
        }
        if remaining != 0 {
            return Err(WalletError::Artifact);
        }
        fs::remove_dir(marker).map_err(|_| WalletError::Io)?;
        sync_dir(parent)?;
        permit.published().map_err(|_| WalletError::Limit)
    }

    /// Restore one exact private generation against the already retained
    /// independent keyring. No head, key or identity is created or replaced.
    /// Public cache pages are reconstructible and are not granted authority by
    /// this archive; the observer still has to restore or repair their exact
    /// protected roots before any financial command can run.
    pub(crate) fn restore_joint(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
    ) -> Result<Self> {
        Self::restore_joint_with_control(
            directory,
            keyring,
            archive,
            context,
            wallet,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(1800),
        )
    }

    pub(crate) fn restore_joint_with_control(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self> {
        Self::restore_joint_with_control_inner(
            directory, keyring, archive, context, wallet, cancel, deadline, None, false,
        )
    }

    pub(crate) fn restore_joint_with_control_budgeted(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<Self> {
        Self::restore_joint_with_control_inner(
            directory,
            keyring,
            archive,
            context,
            wallet,
            cancel,
            deadline,
            Some(publication),
            false,
        )
    }

    fn restore_joint_with_control_inner(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
        recovery_guarded: bool,
    ) -> Result<Self> {
        let control = (cancel, deadline);
        let check = || {
            if control.0.load(Ordering::Acquire) || Instant::now() >= control.1 {
                Err(WalletError::Busy)
            } else {
                Ok(())
            }
        };
        check()?;
        private_dir(keyring)?;
        let owner = lock(keyring, false)?;
        let actual = read_private(&keyring.join("current-head"), 4096)?;
        let identity_raw = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
        let identity: x25519::Identity = std::str::from_utf8(&identity_raw)
            .map_err(|_| WalletError::Encryption)?
            .parse()
            .map_err(|_| WalletError::Encryption)?;
        let mut input = open_private_archive(archive)?;
        let original = input.metadata().map_err(|_| WalletError::Io)?;
        // First pass authenticates the complete input and decodes ONLY the
        // manifest selected by the actual protected head. No archive-controlled
        // budget or destination object is admitted before this finishes.
        let mut first = ArchiveReader {
            file: &mut input,
            hash: Sha256::new(),
            length: 0,
            control: &control,
        };
        let checked =
            checked_restore_archive(&mut first, &actual, &context, wallet, &identity, None)?;
        let archive_length = first.length;
        let archive_sha: Hash = first.hash.finalize().into();
        if archive_length != original.len() {
            return Err(WalletError::Artifact);
        }
        check()?;
        if read_private(&keyring.join("current-head"), 4096)? != actual {
            return Err(WalletError::JournalRollback);
        }
        let destination = restore_destination(directory)?;
        let stage_path = restore_stage_path(directory, keyring)?;
        let stage = RestoreStage {
            version: 1,
            selected_head_sha: digest(&actual),
            archive_sha,
            archive_length,
            wallet,
            context: context_digest(&context)?,
            destination,
        };
        let parent = directory.parent().ok_or(WalletError::Io)?;
        let budget = MaintenanceBudget {
            requirement: Arc::new(Mutex::new(checked.requirement)),
            protected_devices: [
                fs::metadata(parent).map_err(|_| WalletError::Io)?.dev(),
                fs::metadata(keyring).map_err(|_| WalletError::Io)?.dev(),
            ],
            control: Some(control.clone()),
        };
        match fs::symlink_metadata(&stage_path) {
            Ok(_) => verify_restore_stage(&stage_path, &identity, &stage)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Refuse an unrelated or already-complete destination. The
                // protected sidecar is installed before creating the directory,
                // making a kill between mkdir and journal linking resumable.
                match fs::symlink_metadata(directory) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(WalletError::Artifact),
                }
                let raw =
                    Zeroizing::new(serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?);
                if raw.len() > 4096 {
                    return Err(WalletError::Limit);
                }
                let cipher = age::encrypt(&identity.to_public(), &raw)
                    .map_err(|_| WalletError::Encryption)?;
                publish_restore_stage_budgeted(
                    keyring,
                    &stage_path,
                    &cipher,
                    &budget,
                    publication.as_ref(),
                )?;
                verify_restore_stage(&stage_path, &identity, &stage)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        match fs::symlink_metadata(directory) {
            Ok(_) => private_dir(directory)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(parent)?;
                make_dir(directory)?;
                sync_dir(parent)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        locations(directory, keyring)?;
        let inner_stage = directory.join(RESTORE_STAGE);
        match fs::symlink_metadata(&inner_stage) {
            Ok(_) => verify_restore_stage(&inner_stage, &identity, &stage)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Keyring and object store can be on different filesystems;
                // publish an independently durable equal ciphertext, not a
                // cross-device hardlink or a new wrapping identity.
                let cipher = read_private(&stage_path, 16 * 1024)?;
                publish_restore_stage_budgeted(
                    directory,
                    &inner_stage,
                    &cipher,
                    &budget,
                    publication.as_ref(),
                )?;
                verify_restore_stage(&inner_stage, &identity, &stage)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        let objects = directory.join("objects");
        match fs::symlink_metadata(&objects) {
            Ok(_) => private_dir(&objects)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(directory)?;
                make_dir(&objects)?;
                sync_dir(directory)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        input
            .seek(SeekFrom::Start(0))
            .map_err(|_| WalletError::Io)?;
        let mut second = ArchiveReader {
            file: &mut input,
            hash: Sha256::new(),
            length: 0,
            control: &control,
        };
        let repeated = checked_restore_archive(
            &mut second,
            &actual,
            &context,
            wallet,
            &identity,
            Some((&objects, &budget, publication.as_ref())),
        )?;
        let second_length = second.length;
        let second_sha: Hash = second.hash.finalize().into();
        if second_length != archive_length
            || second_sha != archive_sha
            || repeated.anchor != checked.anchor
            || repeated.legacy != checked.legacy
            || repeated.requirement != checked.requirement
        {
            return Err(WalletError::JournalRollback);
        }
        let after = input.metadata().map_err(|_| WalletError::Io)?;
        if after.dev() != original.dev()
            || after.ino() != original.ino()
            || after.len() != original.len()
        {
            return Err(WalletError::Artifact);
        }
        sync_dir(&objects)?;
        sync_dir(directory)?;
        check()?;
        if read_private(&keyring.join("current-head"), 4096)? != actual {
            return Err(WalletError::JournalRollback);
        }
        drop(owner);
        // Actual head/keyring ownership, exact source and complete audits remain
        // mandatory on EVERY retry. The resume journal never mints authority.
        let mut head = if recovery_guarded {
            OpenedJointHead::open_guarded(keyring, &objects, context, wallet)
        } else {
            OpenedJointHead::open(keyring, &objects, context, wallet)
        }
        .map_err(joint_error)?;
        if let Some(callback) = &publication {
            head.set_publication_budget(callback.clone());
        }
        if head.selected_head_bytes().map_err(joint_error)? != actual {
            return Err(WalletError::JournalRollback);
        }
        let mut restored = Self::open_joint_internal(directory, head, true)?;
        if let Some(callback) = &publication {
            restored.set_native_publication_budget(callback.clone())?;
        }
        restored.export_control = Some(control);
        restored.maintenance_space = budget.requirement.clone();
        if encode_anchor(&restored.anchor)? != checked.anchor
            || restored.legacy_source != checked.legacy
        {
            return Err(WalletError::JournalRollback);
        }
        restored.audit_retained_ancestry()?;
        crate::wallet_store::audit_export_engine(&mut restored)?;
        restored.check_export_control()?;
        restored.check_current()?;
        verify_restore_stage(&stage_path, &restored.identity, &stage)?;
        verify_restore_stage(&inner_stage, &restored.identity, &stage)?;
        remove_publication_file(&inner_stage, publication.as_ref())?;
        sync_dir(directory)?;
        remove_publication_file(&stage_path, publication.as_ref())?;
        sync_dir(keyring)?;
        restored.export_control = None;
        Ok(restored)
    }

    /// Backup/restore qualification walks all retained private generations in
    /// bounded memory. Ordinary reopen and point queries never perform this.
    fn audit_retained_ancestry(&mut self) -> Result<()> {
        self.audit_retained_ancestry_inner(false)
    }
    fn audit_retained_ancestry_inner(&mut self, publication_retention: bool) -> Result<()> {
        self.check_current()?;
        let budget = self.maintenance_budget()?;
        let marker = self
            .directory
            .join(format!(".llwr-audit-seen-{}", random_name()?));
        {
            let _guard = budget.metadata_guard(&self.directory)?;
            make_dir(&marker)?;
        }
        let mut pending = vec![(self.anchor.manifest, 0usize, Some(self.anchor.generation))];
        while let Some((hash, depth, expected_generation)) = pending.pop() {
            self.check_export_control()?;
            if depth > MAX_DEPTH {
                return Err(WalletError::Limit);
            }
            let object = self.read_object(hash)?;
            if let Some(expected) = expected_generation {
                if !matches!(&object, Object::Manifest { generation, .. } if *generation == expected)
                {
                    return Err(WalletError::Artifact);
                }
            }
            let mark = marker.join(hex::encode(hash));
            if mark.try_exists().map_err(|_| WalletError::Io)? {
                continue;
            }
            let permit = self
                .native_publication_budget
                .as_ref()
                .map(|callback| {
                    callback(
                        &marker,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: 0,
                            files: 1,
                            retained_bytes: 0,
                            retained_files: 1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| WalletError::Limit)?;
            {
                let _guard = budget.metadata_guard(&marker)?;
                if permit.is_some() {
                    new_file_unobserved(&mark)?;
                } else {
                    new_file(&mark)?;
                }
            }
            if let Some(p) = &permit {
                p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
            }
            sync_dir(&marker)?;
            if let Some(p) = permit {
                p.published().map_err(|_| WalletError::Limit)?;
            }
            match object {
                Object::Manifest {
                    generation,
                    previous,
                    root,
                    metadata,
                } => {
                    if expected_generation != Some(generation) || metadata.len() > MAX_METADATA {
                        return Err(WalletError::Artifact);
                    }
                    if publication_retention {
                        crate::wallet_store::audit_publication_metadata_retention(
                            &self.metadata,
                            &metadata,
                        )?;
                    }
                    match (generation, previous) {
                        (0, None) => (),
                        (0, Some(_)) | (_, None) => return Err(WalletError::Artifact),
                        (_, Some(prior)) => pending.push((prior, 0, Some(generation - 1))),
                    }
                    if let Some(root) = root {
                        self.load_page(&root)?;
                        pending.push((root.hash, 0, None));
                    }
                }
                Object::Branch { children } => {
                    if expected_generation.is_some() {
                        return Err(WalletError::Artifact);
                    }
                    validate_branch(&children)?;
                    for child in children.into_iter().rev() {
                        self.load_page(&child)?;
                        pending.push((child.hash, depth + 1, None));
                    }
                }
                Object::Leaf { rows } => {
                    if expected_generation.is_some() {
                        return Err(WalletError::Artifact);
                    }
                    validate_leaf(&rows)?;
                    for row in rows.into_iter().rev() {
                        self.read_record(&row)?;
                        pending.push((row.record, depth + 1, None));
                    }
                }
                Object::Record { key, value } => {
                    if expected_generation.is_some() || value.len() > MAX_VALUE {
                        return Err(WalletError::Artifact);
                    }
                    check_key(&key)?;
                    if publication_retention
                        && !key.starts_with(CURRENT_INDEX_PREFIX)
                        && self.read(&key)?.as_ref().map(|bytes| bytes.as_slice())
                            != Some(value.as_slice())
                    {
                        return Err(WalletError::JournalRollback);
                    }
                }
            }
        }
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            remove_publication_file(
                &entry.map_err(|_| WalletError::Io)?.path(),
                self.native_publication_budget.as_ref(),
            )?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        self.check_current()
    }

    fn check_current(&mut self) -> Result<()> {
        self.check_export_control()?;
        if let Some(lease) = &self.history_overlay {
            lease.check().map_err(joint_error)?;
        }
        if self.poisoned {
            return Err(WalletError::PersistenceUncertain);
        }
        if self.export_snapshot.is_some() {
            // Backup-only reader pins one immutable chosen generation. Later
            // actor commits do not turn it into current financial authority.
            self.read_cipher(self.anchor.manifest)?;
            return Ok(());
        }
        if let Some(head) = self.joint.as_ref() {
            if let Some(source) = self.staging_source {
                // No chunk is selected. All staged generations remain tied to
                // the exact old head until one final joint activation.
                if head.selection_hash().map_err(joint_error)? != source {
                    return Err(WalletError::JournalRollback);
                }
                if self.migration_staging
                    && !matches!(
                        head.private_selection(),
                        Err(cec_abci::joint_head::Error::MigrationRequired)
                    )
                {
                    return Err(WalletError::JournalRollback);
                }
                if self.anchor.manifest != [0; 32] {
                    self.read_cipher(self.anchor.manifest)?;
                }
                return Ok(());
            }
            let selected = head.private_selection().map_err(joint_error)?;
            if selected.manifest_cipher_sha != self.anchor.manifest
                || selected.generation != self.anchor.generation
                || selected.wallet != self.anchor.wallet
                || context_digest(&selected.context)? != self.anchor.context
                || selected.rooted_manifest_commitment != digest(&encode_anchor(&self.anchor)?)
            {
                return Err(WalletError::JournalRollback);
            }
            self.read_cipher(self.anchor.manifest)?;
            return Ok(());
        }
        let (actual, head_bytes) = read_anchor(&self.keyring)?;
        self.work.head_reads = self.work.head_reads.saturating_add(1);
        self.work.head_bytes_read = self.work.head_bytes_read.saturating_add(head_bytes as u64);
        if actual.wallet != self.anchor.wallet
            || actual.context != self.anchor.context
            || actual.generation != self.anchor.generation
            || actual.manifest != self.anchor.manifest
        {
            return Err(WalletError::JournalRollback);
        }
        // A cached in-memory root does not excuse a missing selected manifest.
        // This is one bounded ciphertext read, never a history walk.
        self.read_cipher(self.anchor.manifest)?;
        Ok(())
    }
    fn path(&self, hash: Hash) -> PathBuf {
        self.directory.join("objects").join(hex::encode(hash))
    }
    fn read_cipher(&mut self, hash: Hash) -> Result<Vec<u8>> {
        self.check_export_control()?;
        let bytes = read_private(&self.path(hash), MAX_CIPHER)?;
        self.work.objects_read = self.work.objects_read.saturating_add(1);
        self.work.ciphertext_read = self.work.ciphertext_read.saturating_add(bytes.len() as u64);
        if digest(&bytes) != hash {
            return Err(WalletError::Artifact);
        }
        Ok(bytes)
    }
    fn check_export_control(&self) -> Result<()> {
        if let Some((cancel, deadline)) = &self.export_control {
            if cancel.load(Ordering::Acquire) || Instant::now() >= *deadline {
                return Err(WalletError::Busy);
            }
        }
        Ok(())
    }
    fn decode_object(&mut self, ciphertext: &[u8]) -> Result<Object> {
        let decryptor =
            age::Decryptor::new_buffered(ciphertext).map_err(|_| WalletError::Encryption)?;
        let mut reader = decryptor
            .decrypt(std::iter::once(&self.identity as &dyn age::Identity))
            .map_err(|_| WalletError::Encryption)?;
        let mut raw = Zeroizing::new(Vec::new());
        (&mut reader)
            .take((MAX_OBJECT + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| WalletError::Encryption)?;
        drop(reader);
        self.work.plaintext_decrypted = self
            .work
            .plaintext_decrypted
            .saturating_add(raw.len() as u64);
        if raw.len() > MAX_OBJECT {
            return Err(WalletError::Limit);
        }
        let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if envelope.schema != SCHEMA
            || envelope.wallet != self.anchor.wallet
            || envelope.context != self.anchor.context
        {
            return Err(WalletError::Artifact);
        }
        match &envelope.object {
            Object::Leaf { .. } | Object::Branch { .. } => {
                self.work.index_pages_decoded = self.work.index_pages_decoded.saturating_add(1)
            }
            Object::Record { .. } => {
                self.work.records_decoded = self.work.records_decoded.saturating_add(1)
            }
            Object::Manifest { .. } => {
                self.work.manifests_decoded = self.work.manifests_decoded.saturating_add(1)
            }
        }
        Ok(envelope.object)
    }
    fn read_object(&mut self, hash: Hash) -> Result<Object> {
        let bytes = self.read_cipher(hash)?;
        self.decode_object(&bytes)
    }
    fn write_object(&mut self, object: Object) -> Result<Hash> {
        let raw = Zeroizing::new(
            serde_json::to_vec(&Envelope {
                schema: SCHEMA.into(),
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                object,
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        if raw.len() > MAX_OBJECT {
            return Err(WalletError::Limit);
        }
        self.work.encryption_calls = self.work.encryption_calls.saturating_add(1);
        self.work.plaintext_encrypted = self
            .work
            .plaintext_encrypted
            .saturating_add(raw.len() as u64);
        let bytes =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        if bytes.len() > MAX_CIPHER {
            return Err(WalletError::Limit);
        }
        let hash = digest(&bytes);
        if let Some(head) = self.joint.as_mut() {
            let staged = head.stage_ciphertext_object(&bytes).map_err(joint_error)?;
            if staged != hash {
                return Err(WalletError::Artifact);
            }
            self.work.objects_written = self.work.objects_written.saturating_add(1);
            self.work.ciphertext_written = self
                .work
                .ciphertext_written
                .saturating_add(bytes.len() as u64);
            #[cfg(test)]
            self.trip(Failpoint::ObjectDurable)?;
            return Ok(hash);
        }
        #[cfg(test)]
        self.trip(Failpoint::ObjectWrite)?;
        let path = self.path(hash);
        let mut file = new_file(&path)?;
        #[cfg(feature = "local-fault-tests")]
        let _measurement =
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                .map_err(|_| WalletError::Io)?;
        file.write_all(&bytes).map_err(|_| WalletError::Io)?;
        #[cfg(test)]
        self.trip(Failpoint::ObjectSync)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
        sync_dir(&self.directory.join("objects"))?;
        self.work.objects_written = self.work.objects_written.saturating_add(1);
        self.work.ciphertext_written = self
            .work
            .ciphertext_written
            .saturating_add(bytes.len() as u64);
        self.work.syncs = self.work.syncs.saturating_add(2);
        #[cfg(test)]
        self.trip(Failpoint::ObjectDurable)?;
        Ok(hash)
    }
    fn load_page(&mut self, expected: &Reference) -> Result<Object> {
        check_reference(expected)?;
        let page = self.read_object(expected.hash)?;
        let (min, max, count) = match &page {
            Object::Leaf { rows } => {
                validate_leaf(rows)?;
                (
                    rows[0].key.clone(),
                    rows[rows.len() - 1].key.clone(),
                    rows.len() as u64,
                )
            }
            Object::Branch { children } => {
                validate_branch(children)?;
                (
                    children[0].min.clone(),
                    children[children.len() - 1].max.clone(),
                    sum_counts(children)?,
                )
            }
            _ => return Err(WalletError::Artifact),
        };
        if min != expected.min || max != expected.max || count != expected.count {
            return Err(WalletError::Artifact);
        }
        Ok(page)
    }
    fn read_record(&mut self, row: &Row) -> Result<Zeroizing<Vec<u8>>> {
        match self.read_object(row.record)? {
            Object::Record { key, value } if key == row.key && value.len() <= MAX_VALUE => {
                Ok(Zeroizing::new(value))
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn write_page(&mut self, page: Object) -> Result<Reference> {
        let (min, max, count) = match &page {
            Object::Leaf { rows } => {
                validate_leaf(rows)?;
                (
                    rows[0].key.clone(),
                    rows[rows.len() - 1].key.clone(),
                    rows.len() as u64,
                )
            }
            Object::Branch { children } => {
                validate_branch(children)?;
                (
                    children[0].min.clone(),
                    children[children.len() - 1].max.clone(),
                    sum_counts(children)?,
                )
            }
            _ => return Err(WalletError::Artifact),
        };
        Ok(Reference {
            hash: self.write_object(page)?,
            min,
            max,
            count,
        })
    }
    fn insert(&mut self, reference: &Reference, row: Row, depth: usize) -> Result<Vec<Reference>> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { mut rows } => {
                match rows.binary_search_by(|old| old.key.cmp(&row.key)) {
                    Ok(i) => rows[i] = row,
                    Err(i) => rows.insert(i, row),
                }
                if rows.len() <= FANOUT {
                    return Ok(vec![self.write_page(Object::Leaf { rows })?]);
                }
                let right = rows.split_off(rows.len() / 2);
                Ok(vec![
                    self.write_page(Object::Leaf { rows })?,
                    self.write_page(Object::Leaf { rows: right })?,
                ])
            }
            Object::Branch { mut children } => {
                let index = children
                    .iter()
                    .position(|r| row.key <= r.max)
                    .unwrap_or(children.len() - 1);
                let replacements = self.insert(&children[index], row, depth + 1)?;
                children.splice(index..=index, replacements);
                if children.len() <= FANOUT {
                    return Ok(vec![self.write_page(Object::Branch { children })?]);
                }
                let right = children.split_off(children.len() / 2);
                Ok(vec![
                    self.write_page(Object::Branch { children })?,
                    self.write_page(Object::Branch { children: right })?,
                ])
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn collect_range(
        &mut self,
        reference: &Reference,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        after: Option<&[u8]>,
        output: &mut RangeRows,
        depth: usize,
    ) -> Result<()> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { rows } => {
                for row in rows {
                    if lower.is_none_or(|k| row.key.as_slice() >= k)
                        && upper.is_none_or(|k| row.key.as_slice() < k)
                        && after.is_none_or(|k| row.key.as_slice() > k)
                    {
                        if output.rows.len() == output.limit {
                            output.more = true;
                            break;
                        }
                        let value = self.read_record(&row)?;
                        let bytes = row
                            .key
                            .len()
                            .checked_add(value.len())
                            .ok_or(WalletError::Limit)?;
                        if output
                            .bytes
                            .checked_add(bytes)
                            .is_none_or(|bytes| bytes > output.byte_limit)
                        {
                            if output.rows.is_empty() {
                                return Err(WalletError::Limit);
                            }
                            output.more = true;
                            break;
                        }
                        output.bytes += bytes;
                        output.rows.push((row.key, value));
                    }
                }
            }
            Object::Branch { children } => {
                for child in children {
                    if lower.is_none_or(|k| child.max.as_slice() >= k)
                        && upper.is_none_or(|k| child.min.as_slice() < k)
                        && after.is_none_or(|k| child.max.as_slice() > k)
                    {
                        self.collect_range(&child, lower, upper, after, output, depth + 1)?;
                        if output.more {
                            break;
                        }
                    }
                }
            }
            _ => return Err(WalletError::Artifact),
        }
        Ok(())
    }

    fn remove_index(
        &mut self,
        reference: &Reference,
        key: &[u8],
        depth: usize,
    ) -> Result<(Option<Reference>, bool)> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { mut rows } => {
                let Ok(index) = rows.binary_search_by(|row| row.key.as_slice().cmp(key)) else {
                    return Ok((Some(reference.clone()), false));
                };
                rows.remove(index);
                if rows.is_empty() {
                    Ok((None, true))
                } else {
                    Ok((Some(self.write_page(Object::Leaf { rows })?), true))
                }
            }
            Object::Branch { mut children } => {
                let Some(index) = children
                    .iter()
                    .position(|child| key >= child.min.as_slice() && key <= child.max.as_slice())
                else {
                    return Ok((Some(reference.clone()), false));
                };
                let (replacement, changed) = self.remove_index(&children[index], key, depth + 1)?;
                if !changed {
                    return Ok((Some(reference.clone()), false));
                }
                match replacement {
                    Some(child) => {
                        children[index] = child;
                        self.rebalance_children(&mut children, index)?;
                    }
                    None => {
                        children.remove(index);
                    }
                }
                match children.len() {
                    0 => Ok((None, true)),
                    _ => Ok((Some(self.write_page(Object::Branch { children })?), true)),
                }
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn rebalance_children(&mut self, children: &mut Vec<Reference>, index: usize) -> Result<()> {
        if children.len() < 2 {
            return Ok(());
        }
        let child = self.load_page(&children[index])?;
        let occupancy = match &child {
            Object::Leaf { rows } => rows.len(),
            Object::Branch { children } => children.len(),
            _ => return Err(WalletError::Artifact),
        };
        if occupancy >= FANOUT / 2 {
            return Ok(());
        }
        let left = if index == 0 { 0 } else { index - 1 };
        let right = left + 1;
        let first = if index == left {
            child.clone()
        } else {
            self.load_page(&children[left])?
        };
        let second = if index == right {
            child
        } else {
            self.load_page(&children[right])?
        };
        let replacements = match (first, second) {
            (Object::Leaf { mut rows }, Object::Leaf { rows: next }) => {
                rows.extend(next);
                if rows.len() <= FANOUT {
                    vec![self.write_page(Object::Leaf { rows })?]
                } else {
                    let next = rows.split_off(rows.len() / 2);
                    vec![
                        self.write_page(Object::Leaf { rows })?,
                        self.write_page(Object::Leaf { rows: next })?,
                    ]
                }
            }
            (Object::Branch { children: mut refs }, Object::Branch { children: next }) => {
                refs.extend(next);
                if refs.len() <= FANOUT {
                    vec![self.write_page(Object::Branch { children: refs })?]
                } else {
                    let next = refs.split_off(refs.len() / 2);
                    vec![
                        self.write_page(Object::Branch { children: refs })?,
                        self.write_page(Object::Branch { children: next })?,
                    ]
                }
            }
            _ => return Err(WalletError::Artifact),
        };
        children.splice(left..=right, replacements);
        Ok(())
    }
    fn audit_page(&mut self, reference: &Reference, depth: usize) -> Result<u64> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        let count = match self.load_page(reference)? {
            Object::Leaf { rows } => {
                for row in &rows {
                    self.read_record(row)?;
                }
                rows.len() as u64
            }
            Object::Branch { children } => {
                let mut count = 0u64;
                for child in children {
                    count = count
                        .checked_add(self.audit_page(&child, depth + 1)?)
                        .ok_or(WalletError::Limit)?;
                }
                count
            }
            _ => return Err(WalletError::Artifact),
        };
        if count != reference.count {
            return Err(WalletError::Artifact);
        }
        Ok(count)
    }
    #[cfg(test)]
    pub fn fail_once(&mut self, failpoint: Failpoint) {
        self.failpoint = Some(failpoint);
    }
    #[cfg(test)]
    pub(crate) fn fail_next_joint_migration(failpoint: Failpoint) {
        NEXT_JOINT_MIGRATION_FAILURE.with(|failure| failure.set(Some(failpoint)));
    }
    #[cfg(test)]
    pub(crate) fn set_crash_receipt(writer: File) {
        TEST_CRASH_RECEIPT.with(|receipt| *receipt.borrow_mut() = Some(writer));
    }
    #[cfg(test)]
    fn trip(&mut self, at: Failpoint) -> Result<()> {
        if matches!(
            (self.failpoint, at),
            (
                Some(Failpoint::KillManifestDurable),
                Failpoint::ManifestDurable
            ) | (Some(Failpoint::KillHeadDurable), Failpoint::HeadDurable)
                | (Some(Failpoint::KillObjectDurable), Failpoint::ObjectDurable)
        ) {
            TEST_CRASH_RECEIPT.with(|receipt| {
                if let Some(writer) = receipt.borrow_mut().as_mut() {
                    let marker: &[u8] = match at {
                        Failpoint::ObjectDurable => b"LLWR_KILL_OBJECT_DURABLE\n",
                        Failpoint::ManifestDurable => b"LLWR_KILL_MANIFEST_DURABLE\n",
                        Failpoint::HeadDurable => b"LLWR_KILL_HEAD_DURABLE\n",
                        _ => unreachable!("invalid test crash boundary"),
                    };
                    writer
                        .write_all(marker)
                        .expect("test boundary receipt write");
                }
            });
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            unreachable!("SIGKILL failed");
        }
        if self.failpoint == Some(at) {
            self.failpoint = None;
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(())
    }
}

impl Transaction<'_> {
    /// Private effects and the completed native/CEC suffix become visible only
    /// through this single joint protected selection. Every earlier object is
    /// immutable and unselected until install succeeds.
    pub(crate) fn commit_joint(self, completed: CompletedReplay) -> Result<u64> {
        let retained = self.store.exact_history_resume.take();
        self.select_joint(Some(completed), retained)
    }
    fn select_joint(
        self,
        completed: Option<CompletedReplay>,
        retained: Option<RetainedHistoryCandidate>,
    ) -> Result<u64> {
        self.store.check_current()?;
        self.store.check_native_writable()?;
        let staged = self.store.staging_source.is_some();
        let generation = if let Some(generation) = self.store.staging_generation {
            generation
        } else {
            self.store
                .anchor
                .generation
                .checked_add(1)
                .ok_or(WalletError::Limit)?
        };
        let previous = if staged {
            self.store.staging_parent
        } else {
            Some(self.store.anchor.manifest)
        };
        if let Some(retained) = retained {
            #[cfg(feature = "pndr-recovery-candidate")]
            return self.select_retained_history(
                completed.ok_or(WalletError::Permissions)?,
                retained,
                generation,
                previous,
            );
            #[cfg(not(feature = "pndr-recovery-candidate"))]
            {
                let _ = retained;
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.store.poisoned = true;
        let manifest = history_stage(
            "MANIFEST_PERSIST",
            self.store.write_object(Object::Manifest {
                generation,
                previous,
                root: self.root.clone(),
                metadata: self.metadata.to_vec(),
            }),
        )?;
        let anchor = Anchor {
            generation,
            manifest,
            ..self.store.anchor.clone()
        };
        let len = self.store.read_cipher(manifest)?.len() as u64;
        #[cfg(test)]
        self.store.trip(Failpoint::ManifestDurable)?;
        if staged && completed.is_none() {
            // A complete legacy source can be converted in bounded chunks. Each
            // chunk's immutable manifest remains provisional; private/public
            // authority and legacy-reader fencing still select the old v1 head.
            self.store
                .joint_head()?
                .selection_hash()
                .map_err(joint_error)?;
            self.store.anchor = anchor;
            self.store.root = self.root;
            self.store.metadata = self.metadata;
            self.store.persist_migration_stage()?;
            self.store.poisoned = false;
            return Ok(generation);
        }
        let head = self
            .store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?;
        let private = RootedPrivateSelection {
            source_selection_sha: head.selection_hash().map_err(joint_error)?,
            manifest_cipher_sha: manifest,
            manifest_cipher_len: len,
            generation,
            wallet: anchor.wallet,
            context: head.expected_context().clone(),
            rooted_manifest_commitment: digest(&encode_anchor(&anchor)?),
            legacy_source_cipher_sha: self.store.legacy_source,
        };
        let mut prepared = if let Some(completed) = completed {
            let candidate = history_stage(
                "REPLAY_CANDIDATE",
                completed.candidate(head).map_err(|_| WalletError::History),
            )?;
            history_stage(
                "PREPARE_CANDIDATE",
                head.prepare_joint(private, candidate).map_err(joint_error),
            )?
        } else {
            head.prepare_private(private).map_err(joint_error)?
        };
        let requires_archive = head.requires_publication_archive();
        #[cfg(feature = "pndr-recovery-candidate")]
        let archive = if requires_archive {
            Some(history_stage(
                "ARCHIVE_BUILD",
                self.store.publication_candidate_archive(
                    &prepared,
                    &anchor,
                    self.root.clone(),
                    self.metadata.clone(),
                ),
            )?)
        } else {
            None
        };
        #[cfg(not(feature = "pndr-recovery-candidate"))]
        let archive: Option<Zeroizing<Vec<u8>>> = if requires_archive {
            return Err(WalletError::RecoveryGuarded);
        } else {
            None
        };
        let protected = if let Some(archive) = archive {
            Some(history_stage(
                "VERIFY_ARCHIVE",
                self.store
                    .joint_head()?
                    .verify_publication_archive(&mut prepared, archive.to_vec())
                    .map_err(joint_error),
            )?)
        } else {
            None
        };
        let publication_timing = HistoryTiming::new("PROVIDER_PUBLICATION_LOCAL_SELECTION");
        self.store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .finish_publication_diagnosed(prepared, protected)
            .map_err(|(stage, error)| {
                let label = match stage {
                    cec_abci::joint_head::FinishStage::Current => "PUBLISH_CURRENT",
                    cec_abci::joint_head::FinishStage::LocalCurrent => "PUBLISH_LOCAL_CURRENT",
                    cec_abci::joint_head::FinishStage::RetainPrevious => "RETAIN_PREVIOUS",
                    cec_abci::joint_head::FinishStage::PrepareLocalSelection => {
                        "PREPARE_LOCAL_SELECTION"
                    }
                    cec_abci::joint_head::FinishStage::ProviderPublication => {
                        "PROVIDER_PUBLICATION"
                    }
                    cec_abci::joint_head::FinishStage::BeforeLocalSelection => {
                        "BEFORE_LOCAL_SELECTION"
                    }
                    cec_abci::joint_head::FinishStage::LocalSelection => "LOCAL_SELECTION",
                    cec_abci::joint_head::FinishStage::AfterLocalSelection => {
                        "AFTER_LOCAL_SELECTION"
                    }
                };
                let error = joint_error(error);
                history_failure(label, &error);
                error
            })?;
        drop(publication_timing);
        #[cfg(test)]
        self.store.trip(Failpoint::HeadDurable)?;
        self.store.anchor = anchor;
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.migration_staging = false;
        self.store.staging_source = None;
        self.store.staging_parent = None;
        self.store.staging_generation = None;
        self.store.poisoned = false;
        Ok(generation)
    }

    #[cfg(feature = "pndr-recovery-candidate")]
    fn select_retained_history(
        self,
        completed: CompletedReplay,
        mut target: RetainedHistoryCandidate,
        generation: u64,
        previous: Option<Hash>,
    ) -> Result<u64> {
        // Taking the target precedes every fallible operation. No error can
        // leave an armed target available for another commit or private turn.
        self.store.poisoned = true;
        let source = self.store.staging_source.ok_or(WalletError::Permissions)?;
        if self.store.migration_staging
            || source != target.binding.parent
            || completed.source_selection_hash() != source
            || completed.height() != target.height
            || generation != target.private.generation
        {
            return Err(WalletError::JournalRollback);
        }
        match history_stage(
            "TARGET_MANIFEST",
            target.reader.read_object(target.reader.anchor.manifest),
        )? {
            Object::Manifest {
                generation: actual,
                previous: parent,
                ..
            } if actual == generation && parent == previous => {}
            _ => return Err(WalletError::JournalRollback),
        }
        let anchor = Anchor {
            generation,
            manifest: target.private.manifest_cipher_sha,
            ..self.store.anchor.clone()
        };
        if target.private.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        let mut expected = self.store.history_comparison_reader(
            anchor.clone(),
            self.root,
            self.metadata,
            target.selection.clone(),
        );
        // Audit both full closures, including blob references, before equality.
        let context = target.private.context.clone();
        expected = history_stage(
            "RECONSTRUCTED_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                expected,
                &context,
                target.private.wallet,
            ),
        )?;
        history_stage(
            "RECONSTRUCTED_EQUALITY",
            IndexedStore::same_history_effects(&mut expected, &mut target.reader),
        )?;
        let target_root = target.reader.root.clone();
        let target_metadata = target.reader.metadata.clone();
        // The original store already durably retained these exact immutable
        // ciphertexts during attempt07. Refuse missing/different objects rather
        // than restoring, replacing or copying the audit quarantine into it.
        let mut retained_here = self.store.history_comparison_reader(
            anchor.clone(),
            target_root.clone(),
            target_metadata.clone(),
            target.selection.clone(),
        );
        history_stage("RETAINED_MANIFEST", retained_here.load_joint_manifest())?;
        retained_here = history_stage(
            "RETAINED_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                retained_here,
                &context,
                target.private.wallet,
            ),
        )?;
        history_stage(
            "RETAINED_ANCESTRY",
            retained_here.audit_retained_history_original_closure(),
        )?;
        history_stage(
            "RETAINED_EQUALITY",
            IndexedStore::same_history_effects(&mut retained_here, &mut target.reader),
        )?;
        let head = self
            .store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?;
        let replay = history_stage(
            "REPLAY_CANDIDATE",
            completed.candidate(head).map_err(|_| WalletError::History),
        )?;
        let mut prepared = history_stage(
            "PREPARE_CANDIDATE",
            head.prepare_joint(target.private, replay)
                .map_err(history_joint_error),
        )?;
        if prepared.head_bytes() != target.selection.selected_head
            || prepared.metadata_objects() != target.selection.metadata_objects
        {
            return history_stage("PREPARED_EQUALITY", Err(WalletError::JournalRollback));
        }
        let protected = history_stage(
            "VERIFY_ARCHIVE",
            head.verify_publication_archive(&mut prepared, target.archive.to_vec())
                .map_err(history_joint_error),
        )?;
        if prepared.binding() != &target.binding || target.descriptor.is_empty() {
            return history_stage("BINDING_EQUALITY", Err(WalletError::JournalRollback));
        }
        // The pinned verifier has independently decoded exactly this archive;
        // the transport also compares its descriptor byte-for-byte with the
        // retained descriptor before reconciling the retained statement.
        history_stage(
            "PUBLISH_SELECT",
            head.finish_publication_diagnosed(prepared, Some(protected))
                .map_err(|(stage, error)| {
                    #[cfg(all(test, feature = "pndr-send-candidate"))]
                    eprintln!("S23_HISTORY_NATIVE stage={stage:?} class={error:?}");
                    let _ = stage;
                    joint_error(error)
                }),
        )?;
        self.store.anchor = anchor;
        self.store.root = target_root;
        self.store.metadata = target_metadata;
        self.store.migration_staging = false;
        self.store.staging_source = None;
        self.store.staging_parent = None;
        self.store.staging_generation = None;
        self.store.poisoned = false;
        Ok(generation)
    }
    /// Current-key replacement preserves old encrypted bytes through immutable
    /// prior manifests. Domain-specific append-only rules belong to integration.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.put_retained(key, value)
    }
    pub fn put_retained(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        if key.starts_with(CURRENT_INDEX_PREFIX) {
            return Err(WalletError::Artifact);
        }
        self.put_record(key, value)
    }
    pub fn put_current(&mut self, key: &CurrentIndexKey, value: &[u8]) -> Result<()> {
        self.put_record(key.as_bytes(), value)
    }
    /// Removes one current-index reference. All prior selected roots and their
    /// record bytes remain immutable and reachable through retained ancestry.
    pub fn remove_current(&mut self, key: &CurrentIndexKey) -> Result<bool> {
        self.store.check_current()?;
        let Some(root) = self.root.clone() else {
            return Ok(false);
        };
        self.store.poisoned = true;
        let (mut root, changed) = self.store.remove_index(&root, key.as_bytes(), 0)?;
        // Collapse only the root; sibling merging/redistribution preserves
        // leaf depth underneath it across repeated current-index reuse.
        for _ in 0..MAX_DEPTH {
            let Some(reference) = &root else {
                break;
            };
            match self.store.load_page(reference)? {
                Object::Branch { mut children } if children.len() == 1 => {
                    root = Some(children.remove(0))
                }
                _ => break,
            }
        }
        self.root = root;
        self.store.poisoned = false;
        Ok(changed)
    }
    fn put_record(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.store.check_current()?;
        check_key(key)?;
        if value.len() > MAX_VALUE {
            return Err(WalletError::Limit);
        }
        self.store.poisoned = true;
        let record = self.store.write_object(Object::Record {
            key: key.to_vec(),
            value: value.to_vec(),
        })?;
        let row = Row {
            key: key.to_vec(),
            record,
        };
        let roots = match self.root.clone() {
            Some(root) => self.store.insert(&root, row, 0)?,
            None => vec![self.store.write_page(Object::Leaf { rows: vec![row] })?],
        };
        self.root = Some(if roots.len() == 1 {
            roots[0].clone()
        } else {
            self.store.write_page(Object::Branch { children: roots })?
        });
        self.store.poisoned = false;
        Ok(())
    }
    pub fn set_metadata(&mut self, metadata: &[u8]) -> Result<()> {
        if metadata.len() > MAX_METADATA {
            return Err(WalletError::Limit);
        }
        self.metadata = Zeroizing::new(metadata.to_vec());
        Ok(())
    }
    pub(crate) fn commit_history_overlay(self) -> Result<u64> {
        self.store.check_current()?;
        if self.store.history_overlay.is_none()
            || self.store.export_snapshot.is_none()
            || self.store.joint.is_some()
            || self.store.staging_source.is_none()
        {
            return Err(WalletError::Permissions);
        }
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.poisoned = false;
        Ok(self.store.anchor.generation)
    }
    pub fn commit(self) -> Result<u64> {
        if self.store.history_overlay.is_some() {
            return Err(WalletError::Permissions);
        }
        if self.store.exact_history_resume.is_some() && self.store.staging_source.is_none() {
            self.store.exact_history_resume.take();
            return Err(WalletError::Permissions);
        }
        if self.store.joint.is_some() {
            return self.select_joint(None, None);
        }
        self.store.check_current()?;
        let generation = self
            .store
            .anchor
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.store.poisoned = true;
        let manifest = self.store.write_object(Object::Manifest {
            generation,
            previous: Some(self.store.anchor.manifest),
            root: self.root.clone(),
            metadata: self.metadata.to_vec(),
        })?;
        #[cfg(test)]
        self.store.trip(Failpoint::ManifestDurable)?;
        let anchor = Anchor {
            generation,
            manifest,
            ..self.store.anchor.clone()
        };
        let temporary = self
            .store
            .keyring
            .join(format!(".current-head-{}.tmp", random_name()?));
        write_new(&temporary, &encode_anchor(&anchor)?)?;
        #[cfg(test)]
        self.store.trip(Failpoint::HeadRename)?;
        observed_rename(&temporary, self.store.keyring.join("current-head"))
            .map_err(|_| WalletError::Io)?;
        #[cfg(test)]
        self.store.trip(Failpoint::HeadSync)?;
        sync_dir(&self.store.keyring)?;
        self.store.work.syncs = self.store.work.syncs.saturating_add(3);
        #[cfg(test)]
        self.store.trip(Failpoint::HeadDurable)?;
        self.store.anchor = anchor;
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.migration_staging = false;
        self.store.staging_source = None;
        self.store.staging_parent = None;
        self.store.staging_generation = None;
        self.store.poisoned = false;
        Ok(generation)
    }
}

fn check_key(key: &[u8]) -> Result<()> {
    // Reserved namespaces have no generic writer path. No verified authority
    // may be inferred from caller-owned private keys or metadata.
    if key.is_empty() || key.len() > MAX_KEY || key[0] != b'p' {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn check_upper_bound(key: &[u8]) -> Result<()> {
    // The exclusive successor of the complete private namespace is `q`.
    if key == b"q" { Ok(()) } else { check_key(key) }
}
fn check_reference(reference: &Reference) -> Result<()> {
    check_key(&reference.min)?;
    check_key(&reference.max)?;
    if reference.count == 0 || reference.min > reference.max {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn validate_leaf(rows: &[Row]) -> Result<()> {
    if rows.is_empty() || rows.len() > FANOUT {
        return Err(WalletError::Artifact);
    }
    for row in rows {
        check_key(&row.key)?;
    }
    if rows.windows(2).any(|pair| pair[0].key >= pair[1].key) {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn validate_branch(children: &[Reference]) -> Result<()> {
    // A one-child branch can exist transiently during COW deletion; parent
    // rebalancing or final root collapse happens before selection.
    if children.is_empty() || children.len() > FANOUT {
        return Err(WalletError::Artifact);
    }
    for child in children {
        check_reference(child)?;
    }
    if children.windows(2).any(|pair| pair[0].max >= pair[1].min) {
        return Err(WalletError::Artifact);
    }
    sum_counts(children)?;
    Ok(())
}
fn sum_counts(children: &[Reference]) -> Result<u64> {
    children.iter().try_fold(0u64, |count, child| {
        count.checked_add(child.count).ok_or(WalletError::Limit)
    })
}
fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn encode_anchor(anchor: &Anchor) -> Result<Vec<u8>> {
    let mut raw = HEAD.to_vec();
    raw.extend(serde_json::to_vec(anchor).map_err(|_| WalletError::Artifact)?);
    Ok(raw)
}
fn read_anchor(keyring: &Path) -> Result<(Anchor, usize)> {
    let raw = read_private(&keyring.join("current-head"), 2048)
        .map_err(|_| WalletError::JournalRollback)?;
    let encoded = raw.strip_prefix(HEAD).ok_or(WalletError::JournalRollback)?;
    let anchor: Anchor =
        serde_json::from_slice(encoded).map_err(|_| WalletError::JournalRollback)?;
    if anchor.schema != SCHEMA {
        return Err(WalletError::JournalRollback);
    }
    Ok((anchor, raw.len()))
}
fn private_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn make_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)?;
    private_dir(path)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)
}
fn locations(directory: &Path, keyring: &Path) -> Result<()> {
    let directory = directory.canonicalize().map_err(|_| WalletError::Io)?;
    let keyring = keyring.canonicalize().map_err(|_| WalletError::Io)?;
    if directory.starts_with(&keyring) || keyring.starts_with(&directory) {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn observed_rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[
        from.as_ref(),
        to.as_ref(),
    ])?;
    fs::rename(from, to)
}
fn observed_hard_link(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[
        from.as_ref(),
        to.as_ref(),
    ])?;
    fs::hard_link(from, to)
}
fn observed_remove_file(path: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[path.as_ref()])?;
    fs::remove_file(path)
}
fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::Permissions),
    }
}
fn new_file(path: &Path) -> Result<File> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| WalletError::Io)?;
    new_file_unobserved(path)
}
fn new_file_unobserved(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)
}
fn new_readonly_object(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)
}
fn open_readonly_object(path: &Path, limit: u64) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file()
        || meta.mode() & 0o777 != 0o400
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.len() == 0
        || meta.len() > limit
    {
        return Err(WalletError::Permissions);
    }
    Ok(file)
}
fn open_private_archive(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    Ok(file)
}
fn write_bounded_bytes(output: &mut impl Write, bytes: &[u8], bound: usize) -> Result<()> {
    if bytes.is_empty() || bytes.len() > bound {
        return Err(WalletError::Limit);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?;
    output
        .write_all(&length.to_le_bytes())
        .and_then(|_| output.write_all(bytes))
        .map_err(|_| WalletError::Io)
}
fn read_u32(input: &mut impl Read) -> Result<u32> {
    let mut bytes = [0; 4];
    input
        .read_exact(&mut bytes)
        .map_err(|_| WalletError::Artifact)?;
    Ok(u32::from_le_bytes(bytes))
}
fn read_hash(input: &mut impl Read) -> Result<Hash> {
    let mut hash = [0; 32];
    input
        .read_exact(&mut hash)
        .map_err(|_| WalletError::Artifact)?;
    Ok(hash)
}
fn read_bounded_bytes(input: &mut impl Read, bound: usize) -> Result<Vec<u8>> {
    let length = read_u32(input)? as usize;
    if length == 0 || length > bound {
        return Err(WalletError::Limit);
    }
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|_| WalletError::Artifact)?;
    Ok(bytes)
}
/// DATA decoded only from the actual retained current-head under writer.lock.
/// This local codec has no public replay/private selection constructor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreHead {
    version: u32,
    context: JointContext,
    wallet: Hash,
    generation: u64,
    previous_head: Hash,
    private_closure: Hash,
    private_kind: u8,
    public_record: Hash,
}
struct CheckedArchive {
    anchor: Vec<u8>,
    legacy: Option<Hash>,
    requirement: u64,
}
struct ArchiveReader<'a> {
    file: &'a mut File,
    hash: Sha256,
    length: u64,
    control: &'a (Arc<AtomicBool>, Instant),
}
impl Read for ArchiveReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.control.0.load(Ordering::Acquire) || Instant::now() >= self.control.1 {
            return Err(std::io::Error::other("RESTORE_CANCELLED_OR_DEADLINE"));
        }
        let size = bytes.len().min(MAINTENANCE_QUANTUM);
        let count = self.file.read(&mut bytes[..size])?;
        self.length = self
            .length
            .checked_add(count as u64)
            .ok_or_else(|| std::io::Error::other("RESTORE_LENGTH_LIMIT"))?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
}
fn decode_with_identity(
    identity: &x25519::Identity,
    bytes: &[u8],
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = age::Decryptor::new_buffered(bytes).map_err(|_| WalletError::Encryption)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Encryption)?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut reader)
        .take((bound + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Encryption)?;
    if raw.len() > bound {
        return Err(WalletError::Limit);
    }
    Ok(raw)
}
fn checked_restore_archive(
    input: &mut impl Read,
    actual: &[u8],
    context: &JointContext,
    wallet: Hash,
    identity: &x25519::Identity,
    target: Option<(
        &Path,
        &MaintenanceBudget,
        Option<&cec_ledger::page_store::PublicationBudget>,
    )>,
) -> Result<CheckedArchive> {
    let raw_head = actual
        .strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
        .ok_or(WalletError::JournalRollback)?;
    let selected: RestoreHead =
        serde_json::from_slice(raw_head).map_err(|_| WalletError::Artifact)?;
    if selected.version != 2
        || selected.private_kind != 2
        || selected.context != *context
        || selected.wallet != wallet
    {
        return Err(WalletError::JournalRollback);
    }
    // previous_head remains selected DATA; it is never installed or replaced.
    let _ = selected.previous_head;
    let mut magic = vec![0; JOINT_EXPORT.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| WalletError::Artifact)?;
    if magic != JOINT_EXPORT {
        return Err(WalletError::Artifact);
    }
    if read_bounded_bytes(input, 4096)? != actual {
        return Err(WalletError::JournalRollback);
    }
    if read_u32(input)? != 3 {
        return Err(WalletError::Artifact);
    }
    let mut metadata = Vec::with_capacity(3);
    for _ in 0..3 {
        let hash = read_hash(input)?;
        let bytes = read_bounded_bytes(input, 1024 * 1024)?;
        if digest(&bytes) != hash
            || metadata
                .iter()
                .any(|(prior, _): &(Hash, Vec<u8>)| *prior == hash)
        {
            return Err(WalletError::Artifact);
        }
        if let Some((directory, budget, publication)) = target {
            publish_restore_object_budgeted(
                directory,
                hash,
                &mut std::io::Cursor::new(&bytes),
                bytes.len() as u64,
                budget,
                publication,
            )?;
        }
        metadata.push((hash, bytes));
    }
    let private_bytes = &metadata
        .iter()
        .find(|(hash, _)| *hash == selected.private_closure)
        .ok_or(WalletError::Artifact)?
        .1;
    let private: RootedPrivateSelection =
        serde_json::from_slice(private_bytes).map_err(|_| WalletError::Artifact)?;
    if private.wallet != wallet
        || private.context != *context
        || private.generation != selected.generation
        || private.manifest_cipher_len == 0
        || private.manifest_cipher_len > MAX_CIPHER as u64
    {
        return Err(WalletError::JournalRollback);
    }
    let record = &metadata
        .iter()
        .find(|(hash, _)| *hash == selected.public_record)
        .ok_or(WalletError::Artifact)?
        .1;
    let record: serde_json::Value =
        serde_json::from_slice(record).map_err(|_| WalletError::Artifact)?;
    let closure: Hash =
        serde_json::from_value(record.get("closure").ok_or(WalletError::Artifact)?.clone())
            .map_err(|_| WalletError::Artifact)?;
    if closure == selected.private_closure
        || closure == selected.public_record
        || !metadata.iter().any(|(hash, _)| *hash == closure)
    {
        return Err(WalletError::Artifact);
    }
    let mut flag = [0];
    input
        .read_exact(&mut flag)
        .map_err(|_| WalletError::Artifact)?;
    if flag[0] > 1 {
        return Err(WalletError::Artifact);
    }
    let legacy = if flag[0] == 1 {
        let hash = read_hash(input)?;
        let mut raw = [0; 8];
        input
            .read_exact(&mut raw)
            .map_err(|_| WalletError::Artifact)?;
        let length = u64::from_le_bytes(raw);
        if length == 0 || length > MAX_LEGACY_CIPHER {
            return Err(WalletError::Limit);
        }
        if let Some((directory, budget, publication)) = target {
            publish_restore_object_budgeted(directory, hash, input, length, budget, publication)?;
        } else {
            copy_hashed(input, &mut std::io::sink(), length, hash)?;
        }
        Some(hash)
    } else {
        None
    };
    if legacy != private.legacy_source_cipher_sha {
        return Err(WalletError::JournalRollback);
    }
    let anchor_bytes = read_bounded_bytes(input, 2048)?;
    let anchor: Anchor = serde_json::from_slice(
        anchor_bytes
            .strip_prefix(HEAD)
            .ok_or(WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)?;
    if anchor.schema != SCHEMA
        || anchor.wallet != wallet
        || anchor.context != context_digest(context)?
        || anchor.generation != selected.generation
        || anchor.manifest != private.manifest_cipher_sha
        || digest(&anchor_bytes) != private.rooted_manifest_commitment
    {
        return Err(WalletError::JournalRollback);
    }
    let mut manifest = None;
    loop {
        let hash = read_hash(input)?;
        let length = read_u32(input)? as usize;
        if hash == [0; 32] && length == 0 {
            break;
        }
        if hash == [0; 32] || length == 0 || length > MAX_CIPHER {
            return Err(WalletError::Artifact);
        }
        let mut bytes = vec![0; length];
        input
            .read_exact(&mut bytes)
            .map_err(|_| WalletError::Artifact)?;
        if digest(&bytes) != hash {
            return Err(WalletError::Artifact);
        }
        if hash == private.manifest_cipher_sha {
            if manifest.is_some() || length as u64 != private.manifest_cipher_len {
                return Err(WalletError::Artifact);
            }
            manifest = Some(bytes.clone());
        }
        if let Some((directory, budget, publication)) = target {
            publish_restore_object_budgeted(
                directory,
                hash,
                &mut std::io::Cursor::new(&bytes),
                length as u64,
                budget,
                publication,
            )?;
        }
    }
    let mut tail = [0];
    if input.read(&mut tail).map_err(|_| WalletError::Artifact)? != 0 {
        return Err(WalletError::Artifact);
    }
    let manifest = manifest.ok_or_else(|| {
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        pndr_native::record_missing_manifest(private.manifest_cipher_sha);
        WalletError::Artifact
    })?;
    let raw = decode_with_identity(identity, &manifest, MAX_OBJECT)?;
    let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if envelope.schema != SCHEMA || envelope.wallet != wallet || envelope.context != anchor.context
    {
        return Err(WalletError::JournalRollback);
    }
    let Object::Manifest {
        generation,
        previous,
        metadata,
        ..
    } = envelope.object
    else {
        return Err(WalletError::Artifact);
    };
    let metadata = Zeroizing::new(metadata);
    if generation != selected.generation
        || (generation == 0) != previous.is_none()
        || metadata.len() > MAX_METADATA
    {
        return Err(WalletError::Artifact);
    }
    let requirement = crate::wallet_store::maintenance_space_requirement(&metadata)?;
    Ok(CheckedArchive {
        anchor: anchor_bytes,
        legacy,
        requirement,
    })
}
fn restore_destination(directory: &Path) -> Result<PathBuf> {
    let parent = directory.parent().ok_or(WalletError::Io)?;
    private_dir(parent)?;
    let name = directory.file_name().ok_or(WalletError::Io)?;
    let path = fs::canonicalize(parent)
        .map_err(|_| WalletError::Io)?
        .join(name);
    if directory.exists() {
        private_dir(directory)?;
        if fs::canonicalize(directory).map_err(|_| WalletError::Io)? != path {
            return Err(WalletError::Permissions);
        }
    }
    Ok(path)
}
fn restore_stage_path(directory: &Path, keyring: &Path) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let path = restore_destination(directory)?;
    Ok(keyring.join(format!(
        ".llwr-restore-stage-{}.age",
        hex::encode(digest(path.as_os_str().as_bytes()))
    )))
}
#[cfg(test)]
fn publish_restore_stage(
    directory: &Path,
    final_path: &Path,
    cipher: &[u8],
    budget: &MaintenanceBudget,
) -> Result<()> {
    publish_restore_stage_budgeted(directory, final_path, cipher, budget, None)
}
fn publish_restore_stage_budgeted(
    directory: &Path,
    final_path: &Path,
    cipher: &[u8],
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    if cipher.is_empty() || cipher.len() > 16 * 1024 {
        return Err(WalletError::Limit);
    }
    publish_restore_new(
        directory,
        final_path,
        &mut std::io::Cursor::new(cipher),
        cipher.len() as u64,
        digest(cipher),
        budget,
        publication,
        false,
    )
}
fn verify_restore_stage(
    path: &Path,
    identity: &x25519::Identity,
    expected: &RestoreStage,
) -> Result<()> {
    let cipher = read_private(path, 16 * 1024)?;
    let raw = decode_with_identity(identity, &cipher, 4096)?;
    let actual: RestoreStage = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if actual != *expected {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}
fn publish_restore_object(
    directory: &Path,
    hash: Hash,
    input: &mut impl Read,
    length: u64,
    budget: &MaintenanceBudget,
) -> Result<()> {
    publish_restore_object_budgeted(directory, hash, input, length, budget, None)
}
fn publish_restore_object_budgeted(
    directory: &Path,
    hash: Hash,
    input: &mut impl Read,
    length: u64,
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    if length == 0 || length > MAX_LEGACY_CIPHER {
        return Err(WalletError::Limit);
    }
    let final_path = directory.join(hex::encode(hash));
    match fs::symlink_metadata(&final_path) {
        Ok(_) => {
            let mut existing = open_readonly_object(&final_path, MAX_LEGACY_CIPHER)?;
            if existing.metadata().map_err(|_| WalletError::Io)?.len() != length {
                return Err(WalletError::Artifact);
            }
            let mut left = [0; MAINTENANCE_QUANTUM];
            let mut right = [0; MAINTENANCE_QUANTUM];
            let mut remaining = length;
            let mut sha = Sha256::new();
            while remaining > 0 {
                if budget.control.as_ref().is_some_and(|(cancel, end)| {
                    cancel.load(Ordering::Acquire) || Instant::now() >= *end
                }) {
                    return Err(WalletError::Busy);
                }
                let take = remaining.min(left.len() as u64) as usize;
                input
                    .read_exact(&mut left[..take])
                    .map_err(|_| WalletError::Artifact)?;
                existing
                    .read_exact(&mut right[..take])
                    .map_err(|_| WalletError::Artifact)?;
                if left[..take] != right[..take] {
                    return Err(WalletError::Artifact);
                }
                sha.update(&left[..take]);
                remaining -= take as u64;
            }
            if <Hash>::from(sha.finalize()) != hash {
                return Err(WalletError::Artifact);
            }
            existing.sync_all().map_err(|_| WalletError::Io)?;
            sync_dir(directory)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => publish_restore_new(
            directory,
            &final_path,
            input,
            length,
            hash,
            budget,
            publication,
            true,
        ),
        Err(_) => Err(WalletError::Io),
    }
}
fn publish_restore_new(
    directory: &Path,
    final_path: &Path,
    input: &mut impl Read,
    length: u64,
    hash: Hash,
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
    readonly: bool,
) -> Result<()> {
    let twice = length.checked_mul(2).ok_or(WalletError::Limit)?;
    let permit = publication
        .map(|callback| {
            callback(
                directory,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: twice,
                    files: 2,
                    retained_bytes: i64::try_from(twice).map_err(|_| ())?,
                    retained_files: 2,
                    height: None,
                },
            )
        })
        .transpose()
        .map_err(|_| WalletError::Limit)?;
    let prefix = if readonly {
        ".llwr-restore"
    } else {
        ".llwr-restore-stage"
    };
    let temporary = directory.join(format!("{prefix}-{}.partial", random_name()?));
    let file = {
        let _guard = budget.metadata_guard(directory)?;
        if permit.is_some() {
            new_file_unobserved(&temporary)?
        } else {
            new_file(&temporary)?
        }
    };
    if let Some(p) = &permit {
        p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
    }
    let mut writer = BudgetedWriter {
        file,
        budget: budget.clone(),
        observed_path: if permit.is_some() {
            None
        } else {
            Some(temporary.clone())
        },
        publication: permit,
        written: 0,
        materialized_files: 1,
    };
    copy_hashed_controlled(input, &mut writer, length, hash, budget.control.as_ref())?;
    writer.sync_all().map_err(|_| WalletError::Io)?;
    if readonly {
        writer
            .file
            .set_permissions(fs::Permissions::from_mode(0o400))
            .map_err(|_| WalletError::Io)?;
    }
    writer.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(directory)?;
    {
        let _guard = budget.metadata_guard(directory)?;
        if writer.publication.is_some() {
            fs::hard_link(&temporary, final_path)
        } else {
            observed_hard_link(&temporary, final_path)
        }
        .map_err(|_| WalletError::Io)?;
    }
    if let Some(p) = &writer.publication {
        p.materialized(i64::try_from(twice).map_err(|_| WalletError::Limit)?, 2)
            .map_err(|_| WalletError::Limit)?;
    }
    let mut final_file = if readonly {
        open_readonly_object(final_path, MAX_LEGACY_CIPHER)?
    } else {
        open_private_archive(final_path)?
    };
    copy_hashed_controlled(
        &mut final_file,
        &mut std::io::sink(),
        length,
        hash,
        budget.control.as_ref(),
    )?;
    if final_file.metadata().map_err(|_| WalletError::Io)?.len() != length {
        return Err(WalletError::Artifact);
    }
    final_file.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(directory)?;
    if let Some(p) = writer.publication.take() {
        p.published().map_err(|_| WalletError::Limit)?;
    }
    Ok(())
}
fn remove_publication_file(
    path: &Path,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    let permit = publication
        .map(|callback| {
            let bytes =
                i64::try_from(fs::symlink_metadata(path).map_err(|_| ())?.len()).map_err(|_| ())?;
            callback(
                path.parent().ok_or(())?,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: 0,
                    files: 0,
                    retained_bytes: -bytes,
                    retained_files: -1,
                    height: None,
                },
            )
        })
        .transpose()
        .map_err(|_| WalletError::Limit)?;
    if permit.is_some() {
        fs::remove_file(path)
    } else {
        observed_remove_file(path)
    }
    .map_err(|_| WalletError::Io)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)?;
    if let Some(p) = permit {
        p.published().map_err(|_| WalletError::Limit)?;
    }
    Ok(())
}
/// Finite buffer for an exact ciphertext frame. There is no aggregate archive
/// byte/record ceiling. Truncation, overlong frames and changed bytes fail closed.
fn copy_hashed(
    input: &mut impl Read,
    output: &mut impl Write,
    length: u64,
    expected: Hash,
) -> Result<()> {
    copy_hashed_controlled(input, output, length, expected, None)
}
fn copy_hashed_controlled(
    input: &mut impl Read,
    output: &mut impl Write,
    length: u64,
    expected: Hash,
    control: Option<&(Arc<AtomicBool>, Instant)>,
) -> Result<()> {
    let mut remaining = length;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        if control.is_some_and(|(cancel, deadline)| {
            cancel.load(Ordering::Acquire) || Instant::now() >= *deadline
        }) {
            return Err(WalletError::Busy);
        }
        let take =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| WalletError::Limit)?;
        input
            .read_exact(&mut buffer[..take])
            .map_err(|_| WalletError::Artifact)?;
        digest.update(&buffer[..take]);
        output
            .write_all(&buffer[..take])
            .map_err(|_| WalletError::Io)?;
        remaining -= take as u64;
    }
    let actual: Hash = digest.finalize().into();
    if actual != expected {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn writer_lock_error(error: std::fs::TryLockError) -> WalletError {
    match error {
        std::fs::TryLockError::WouldBlock => WalletError::Busy,
        std::fs::TryLockError::Error(_) => WalletError::Io,
    }
}
fn lock(keyring: &Path, create: bool) -> Result<WriterLock> {
    let path = keyring.join("writer.lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if create {
        options.create_new(true).mode(0o600);
    }
    #[cfg(feature = "local-fault-tests")]
    let measurement = if create {
        Some(
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                .map_err(|_| WalletError::Io)?,
        )
    } else {
        None
    };
    let file = options.open(&path).map_err(|_| WalletError::Io)?;
    #[cfg(feature = "local-fault-tests")]
    drop(measurement);
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::Permissions);
    }
    file.try_lock().map_err(writer_lock_error)?;
    // Failed acquisitions never construct a guard and cannot release another
    // writer's lease. Provisioning failures after acquisition still drop it.
    let lock = WriterLock {
        file,
        creator_pid: unsafe { libc::getpid() },
    };
    if create {
        lock.file.sync_all().map_err(|_| WalletError::Io)?;
        sync_dir(keyring)?;
    }
    Ok(lock)
}
fn read_private(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    if meta.len() > max as u64 {
        return Err(WalletError::Limit);
    }
    let mut bytes = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    if bytes.len() > max {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = new_file(path)?;
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes).map_err(|_| WalletError::Io)?;
    file.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)
}
fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| WalletError::Io)
}
fn random_name() -> Result<String> {
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| WalletError::Entropy)?;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, process::Command};

    // A child which has reached pre_exec still owns every inherited open file
    // description, including CLOEXEC descriptors, until exec closes them.
    // This gate reproduces that interval without timing-dependent sleeps.
    struct InheritedChildGate {
        release: Option<File>,
        worker: Option<std::thread::JoinHandle<std::io::Result<std::process::Child>>>,
    }
    impl InheritedChildGate {
        fn finish(&mut self) -> bool {
            if let Some(mut release) = self.release.take() {
                let _ = release.write_all(&[1]);
            }
            if let Some(worker) = self.worker.take() {
                if let Ok(Ok(mut child)) = worker.join() {
                    let _ = child.kill();
                    return child.wait().is_ok();
                }
                return false;
            }
            true
        }
    }
    impl Drop for InheritedChildGate {
        fn drop(&mut self) {
            let _ = self.finish();
        }
    }
    fn process_generation(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("OWNED_GENERATION_READ");
        stat.rsplit_once(") ")
            .expect("OWNED_GENERATION_FRAME")
            .1
            .split_whitespace()
            .nth(19)
            .expect("OWNED_GENERATION_FIELD")
            .parse()
            .expect("OWNED_GENERATION_INTEGER")
    }
    fn diagnostic_pipe() -> (File, File) {
        use std::os::fd::FromRawFd;
        let mut descriptors = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "OWNED_BARRIER_PIPE"
        );
        unsafe {
            (
                File::from_raw_fd(descriptors[0]),
                File::from_raw_fd(descriptors[1]),
            )
        }
    }
    fn inherited_child_gate(
        lock_fd: std::os::fd::RawFd,
        expected_identity: (u64, u64),
        drop_inherited_guard: bool,
    ) -> (InheritedChildGate, u32) {
        use std::{
            os::fd::{AsRawFd, FromRawFd},
            os::unix::process::CommandExt,
            process::Stdio,
        };
        let (mut ready_reader, ready_writer) = diagnostic_pipe();
        let (release_reader, release_writer) = diagnostic_pipe();
        let creator_pid = unsafe { libc::getpid() };
        let worker = std::thread::spawn(move || {
            let ready_fd = ready_writer.as_raw_fd();
            let release_fd = release_reader.as_raw_fd();
            let mut command = Command::new("/bin/true");
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    // Only async-signal-safe syscalls and stack data before exec.
                    let mut identity: libc::stat = std::mem::zeroed();
                    let flags = libc::fcntl(lock_fd, libc::F_GETFD);
                    if flags < 0 || libc::fstat(lock_fd, &mut identity) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let frame = [
                        libc::getpid() as u64,
                        identity.st_dev as u64,
                        identity.st_ino as u64,
                        flags as u64,
                    ];
                    if libc::write(ready_fd, frame.as_ptr().cast(), 32) != 32 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let mut wait = libc::pollfd {
                        fd: release_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let mut released = [0u8; 1];
                    if libc::poll(&mut wait, 1, 15_000) != 1
                        || libc::read(release_fd, released.as_mut_ptr().cast(), 1) != 1
                        || released[0] != 1
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
                    }
                    if drop_inherited_guard {
                        // dup gives this stack guard a uniquely owned child FD
                        // sharing the inherited OFD. Its drop must only close
                        // that copy, never release the parent's active flock.
                        let duplicate = libc::dup(lock_fd);
                        if duplicate < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        drop(WriterLock {
                            file: File::from_raw_fd(duplicate),
                            creator_pid,
                        });
                    }
                    Ok(())
                });
            }
            let result = command.spawn();
            drop(ready_writer);
            drop(release_reader);
            result
        });
        let gate = InheritedChildGate {
            release: Some(release_writer),
            worker: Some(worker),
        };
        let mut ready = libc::pollfd {
            fd: ready_reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(
            unsafe { libc::poll(&mut ready, 1, 15_000) },
            1,
            "OWNED_CHILD_READY"
        );
        let mut raw = [0u8; 32];
        ready_reader
            .read_exact(&mut raw)
            .expect("OWNED_CHILD_FRAME");
        let fields: Vec<u64> = raw
            .chunks_exact(8)
            .map(|chunk| u64::from_ne_bytes(chunk.try_into().unwrap()))
            .collect();
        let pid = u32::try_from(fields[0]).expect("OWNED_CHILD_PID");
        assert_eq!(
            (fields[1], fields[2]),
            expected_identity,
            "INHERITED_OWNER_IDENTITY"
        );
        assert_ne!(fields[3] & libc::FD_CLOEXEC as u64, 0, "WRITER_CLOEXEC");
        let inherited =
            fs::metadata(format!("/proc/{pid}/fd/{lock_fd}")).expect("OWNED_CHILD_DESCRIPTOR");
        assert_eq!((inherited.dev(), inherited.ino()), (fields[1], fields[2]));
        eprintln!(
            "LLWR_LOCK_DIAGNOSTIC stage=CHILD_INHERITED parent_pid={} parent_generation={} child_pid={} child_generation={} dev={} ino={} cloexec=1",
            std::process::id(),
            process_generation(std::process::id()),
            pid,
            process_generation(pid),
            fields[1],
            fields[2]
        );
        (gate, pid)
    }

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!("cec-llwr-store-{}", random_name().unwrap()));
        make_dir(&root).unwrap();
        root
    }
    fn create(root: &Path) -> IndexedStore {
        IndexedStore::create(&root.join("wallet"), &root.join("keyring"), [7; 32]).unwrap()
    }
    fn history_rows_snapshot(store: &IndexedStore) -> IndexedStore {
        store.history_comparison_reader(
            store.anchor.clone(),
            store.root.clone(),
            store.metadata.clone(),
            ExportSelection {
                selected_head: b"DATA-only-test".to_vec(),
                metadata_objects: vec![],
            },
        )
    }
    #[test]
    fn selected_history_archive_binding_reads_full_history_without_original_writes() {
        let root = fixture();
        let mut store = create(&root);
        let key = CurrentIndexKey::new(b"selected-history-availability").unwrap();
        let mut tx = store.transaction().unwrap();
        tx.put_current(&key, b"old-only").unwrap();
        tx.commit().unwrap();
        let historical = retained_path(&root, &mut store, key.as_bytes());
        let mut tx = store.transaction().unwrap();
        tx.put_current(&key, b"selected").unwrap();
        tx.commit().unwrap();
        let selected = read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap();
        let mut reader = history_rows_snapshot(&store);
        reader.export_snapshot = Some(ExportSelection {
            selected_head: b"DATA-only-selection".to_vec(),
            metadata_objects: (0u8..3)
                .map(|n| {
                    let bytes = vec![n; 16];
                    (digest(&bytes), bytes)
                })
                .collect(),
        });
        let before = fs::read_dir(root.join("wallet")).unwrap().count();
        let usage = export_count(&mut reader);
        let mut frozen = FrozenExport {
            reader,
            selection_hash: [1; 32],
        };
        frozen
            .check_archive_binding(usage.stream_sha256, usage.archive_bytes)
            .unwrap();
        assert!(
            frozen
                .check_archive_binding([9; 32], usage.archive_bytes)
                .is_err()
        );
        assert!(
            frozen
                .check_archive_binding(usage.stream_sha256, usage.archive_bytes + 1)
                .is_err()
        );
        assert_eq!(fs::read_dir(root.join("wallet")).unwrap().count(), before);
        assert_eq!(
            read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap(),
            selected
        );
        // The current image still opens, but a missing historical-only record
        // must refuse the full canonical archive comparison.
        observed_remove_file(&historical).unwrap();
        frozen.reader.audit().unwrap();
        assert!(
            frozen
                .check_archive_binding(usage.stream_sha256, usage.archive_bytes)
                .is_err()
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    fn history_target_data_fixture(store: &IndexedStore) -> RetainedHistoryCandidate {
        RetainedHistoryCandidate {
            reader: Box::new(history_rows_snapshot(store)),
            private: RootedPrivateSelection {
                source_selection_sha: [1; 32],
                manifest_cipher_sha: store.anchor.manifest,
                manifest_cipher_len: 1,
                generation: store.generation(),
                wallet: store.anchor.wallet,
                context: JointContext {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                },
                rooted_manifest_commitment: [5; 32],
                legacy_source_cipher_sha: None,
            },
            binding: cec_core::pndr_publication::NativeBinding {
                parent: [1; 32],
                head: [2; 32],
                private_manifest: store.anchor.manifest,
                public_record: [3; 32],
                command: [4; 32],
                command_kind: 2,
                archive_digest: [5; 32],
                archive_length: 1,
            },
            selection: ExportSelection {
                selected_head: b"DATA-only-test".to_vec(),
                metadata_objects: vec![],
            },
            descriptor: Zeroizing::new(vec![1]),
            archive: Zeroizing::new(vec![2]),
            height: 10,
        }
    }
    #[test]
    fn retained_history_original_closure_rejects_missing_historical_only_object() {
        let root = fixture();
        let metadata_root = root.join("metadata-fixture");
        make_dir(&metadata_root).unwrap();
        let mut wallet = crate::wallet_store::WalletStore::create(
            &metadata_root.join("wallet"),
            &metadata_root.join("keyring"),
            [9; 32],
            [1; 32],
            [2; 32],
            None,
            false,
            crate::wallet_store::Admission {
                ordinary_active: 1,
                recovery_reserve: 1,
            },
        )
        .unwrap();
        let data = serde_json::to_value(wallet.metadata().unwrap()).unwrap();
        let schema = data.get("schema").unwrap().as_str().unwrap().to_owned();
        // Wallet metadata uses the maintained Record{schema,data} envelope,
        // rather than a bare serialized Metadata value.
        let metadata = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({"schema":schema, "data":data})).unwrap(),
        );
        crate::wallet_store::audit_publication_metadata_retention(&metadata, &metadata).unwrap();
        drop(wallet);
        let mut store = create(&root);
        // A bounded DATA fixture with valid generation-zero retention metadata.
        // It creates no native replay/publication or financial authority.
        let manifest = store
            .write_object(Object::Manifest {
                generation: 0,
                previous: None,
                root: None,
                metadata: metadata.to_vec(),
            })
            .unwrap();
        store.anchor.manifest = manifest;
        store.metadata = metadata;
        observed_remove_file(root.join("keyring/current-head")).unwrap();
        write_new(
            &root.join("keyring/current-head"),
            &encode_anchor(&store.anchor).unwrap(),
        )
        .unwrap();
        let key = CurrentIndexKey::new(b"historical-availability").unwrap();
        let mut tx = store.transaction().unwrap();
        tx.put_current(&key, b"old-only").unwrap();
        tx.commit().unwrap();
        let victim = retained_path(&root, &mut store, key.as_bytes());
        let mut tx = store.transaction().unwrap();
        tx.put_current(&key, b"current").unwrap();
        tx.commit().unwrap();
        let selected = read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap();
        let mut original = history_rows_snapshot(&store);
        let mut quarantine = history_rows_snapshot(&store);
        let audit_dir = root.join("quarantine");
        make_dir(&audit_dir).unwrap();
        make_dir(&audit_dir.join("objects")).unwrap();
        for entry in fs::read_dir(root.join("wallet/objects")).unwrap() {
            let entry = entry.unwrap();
            fs::copy(
                entry.path(),
                audit_dir.join("objects").join(entry.file_name()),
            )
            .unwrap();
        }
        quarantine.directory = audit_dir;
        quarantine.audit_retained_ancestry_inner(true).unwrap();
        observed_remove_file(&victim).unwrap();
        // Current rows remain intact, while the independent archive/quarantine
        // still has every historical ciphertext. Publication must nevertheless
        // refuse the incomplete original store before prepare/transport/select.
        original.audit().unwrap();
        quarantine.audit_retained_ancestry_inner(true).unwrap();
        assert!(original.audit_retained_history_original_closure().is_err());
        assert_eq!(
            read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap(),
            selected
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retained_history_target_private_commit_refuses_and_disarms_without_selection() {
        let root = fixture();
        let mut store = create(&root);
        let before = read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap();
        let generation = store.generation();
        // DATA-only test target: no CompletedReplay or native capability is
        // fabricated. A normal private commit must never consume it as success.
        store.exact_history_resume = Some(history_target_data_fixture(&store));
        assert!(matches!(
            store.transaction().unwrap().commit(),
            Err(WalletError::Permissions)
        ));
        assert!(store.exact_history_resume.is_none());
        assert!(!store.disarm_exact_history_resume());
        assert_eq!(store.generation(), generation);
        assert_eq!(
            read_private(&root.join("keyring/current-head"), MAX_OBJECT).unwrap(),
            before
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retained_history_effects_compare_all_decrypted_rows_across_randomized_indexes() {
        let root = fixture();
        let mut store = create(&root);
        for _ in 0..2 {
            let mut tx = store.transaction().unwrap();
            for n in 0u64..97 {
                let mut key = b"p/unknown-future/".to_vec();
                key.extend(n.to_be_bytes());
                tx.put_retained(&key, &n.to_be_bytes()).unwrap();
            }
            tx.set_metadata(b"exact-metadata").unwrap();
            tx.commit().unwrap();
        }
        let mut expected = history_rows_snapshot(&store);
        let old_root = expected.root.as_ref().unwrap().hash;
        let mut tx = store.transaction().unwrap();
        for n in 0u64..97 {
            let mut key = b"p/unknown-future/".to_vec();
            key.extend(n.to_be_bytes());
            tx.put_retained(&key, &n.to_be_bytes()).unwrap();
        }
        tx.commit().unwrap();
        let mut retained = history_rows_snapshot(&store);
        // DATA-only comparator fixture: equality is logical, not randomized
        // object identity. Production generation comes from the audited target.
        expected.anchor.generation = retained.anchor.generation;
        assert_ne!(old_root, retained.root.as_ref().unwrap().hash);
        IndexedStore::same_history_effects(&mut expected, &mut retained).unwrap();
        assert!(expected.transaction().is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retained_history_effects_reject_unknown_row_metadata_generation_and_extras() {
        let root = fixture();
        let mut store = create(&root);
        let mut tx = store.transaction().unwrap();
        for n in 0u64..97 {
            let mut key = b"p/unknown-future/".to_vec();
            key.extend(n.to_be_bytes());
            tx.put_retained(&key, &n.to_be_bytes()).unwrap();
        }
        tx.put_retained(b"p/pending-reservation", b"retained-exact")
            .unwrap();
        tx.set_metadata(b"exact-metadata").unwrap();
        tx.commit().unwrap();
        let mut expected = history_rows_snapshot(&store);
        let mut changed = history_rows_snapshot(&store);
        changed.metadata = Zeroizing::new(b"changed-metadata".to_vec());
        assert!(IndexedStore::same_history_effects(&mut expected, &mut changed).is_err());
        changed = history_rows_snapshot(&store);
        changed.anchor.generation += 1;
        assert!(IndexedStore::same_history_effects(&mut expected, &mut changed).is_err());
        let mut tx = store.transaction().unwrap();
        let mut last = b"p/unknown-future/".to_vec();
        last.extend(96u64.to_be_bytes());
        tx.put_retained(&last, b"changed-last-page").unwrap();
        tx.commit().unwrap();
        changed = history_rows_snapshot(&store);
        expected.anchor.generation = changed.anchor.generation;
        assert!(IndexedStore::same_history_effects(&mut expected, &mut changed).is_err());
        let mut tx = store.transaction().unwrap();
        tx.put_retained(&last, &96u64.to_be_bytes()).unwrap();
        tx.put_retained(b"p/unexpected-obligation", b"extra")
            .unwrap();
        tx.commit().unwrap();
        changed = history_rows_snapshot(&store);
        expected.anchor.generation = changed.anchor.generation;
        assert!(IndexedStore::same_history_effects(&mut expected, &mut changed).is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    // Framing/producer fixtures use real indexed ciphertext and ancestry, but
    // their synthetic selection metadata does not claim genuine native replay.
    fn export_fixture(root: &Path) -> IndexedStore {
        let mut store = create(root);
        for generation in 0..3 {
            let mut tx = store.transaction().unwrap();
            tx.put(&key(0), &vec![generation; MAINTENANCE_QUANTUM * 2])
                .unwrap();
            tx.put(&key(generation as u64 + 1), b"retained-history")
                .unwrap();
            tx.commit().unwrap();
        }
        store.export_snapshot = Some(ExportSelection {
            selected_head: b"fixture-opaque-selection".to_vec(),
            metadata_objects: (0..3)
                .map(|n| {
                    let bytes = vec![n; 17];
                    (digest(&bytes), bytes)
                })
                .collect(),
        });
        store
    }
    fn export_count(store: &mut IndexedStore) -> ArchiveExportUsage {
        store
            .count_export(ArchiveExportLimits {
                max_archive_bytes: 8 * 1024 * 1024,
                max_seen_files: 512,
            })
            .unwrap()
    }
    #[derive(Default)]
    struct ExportPublicationState {
        growth: Vec<cec_ledger::page_store::PublicationGrowth>,
        events: Vec<(i64, i64)>,
        completed: u64,
        active: bool,
        fail: u8,
    }
    struct ExportPermit {
        state: Arc<Mutex<ExportPublicationState>>,
        parent: PathBuf,
        bytes: u64,
        files: u64,
    }
    fn export_physical(parent: &Path) -> (i64, i64) {
        let mut bytes = 0;
        let mut files = 0;
        for entry in fs::read_dir(parent).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                for child in fs::read_dir(entry.path()).unwrap() {
                    let meta = child.unwrap().metadata().unwrap();
                    assert!(meta.is_file());
                    files += 1;
                    bytes += meta.len() as i64;
                }
            } else {
                assert!(meta.is_file());
                files += 1;
                bytes += meta.len() as i64;
            }
        }
        (bytes, files)
    }
    impl cec_ledger::page_store::PublicationPermit for ExportPermit {
        fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
            assert_eq!((bytes, files), export_physical(&self.parent));
            assert!(bytes >= 0 && bytes as u64 <= self.bytes);
            assert!(files >= 0 && files as u64 <= self.files);
            let mut state = self.state.lock().unwrap();
            state.events.push((bytes, files));
            let fail = match state.fail {
                1 => files == 2 && bytes < self.bytes as i64 / 2, // first seen marker
                2 => bytes >= self.bytes as i64 / 4 && bytes < self.bytes as i64 / 2,
                3 => files == self.files as i64 && bytes == self.bytes as i64, // final alias
                4 => files == self.files as i64 - 1 && bytes == self.bytes as i64, // cleanup
                _ => false,
            };
            if fail { Err(()) } else { Ok(()) }
        }
        fn published(self: Box<Self>) -> std::result::Result<(), ()> {
            let mut state = self.state.lock().unwrap();
            assert_eq!(state.events.last(), Some(&(self.bytes as i64, 2)));
            state.completed += 1;
            Ok(())
        }
    }
    impl Drop for ExportPermit {
        fn drop(&mut self) {
            self.state.lock().unwrap().active = false;
        }
    }
    fn export_callback(
        state: &Arc<Mutex<ExportPublicationState>>,
        parent: &Path,
        usage: ArchiveExportUsage,
    ) -> cec_ledger::page_store::PublicationBudget {
        let state = state.clone();
        let parent = parent.to_owned();
        Arc::new(move |path, growth| {
            assert_eq!(path, parent);
            assert_eq!(growth.bytes, 2 * usage.archive_bytes);
            assert_eq!(growth.files, usage.seen_files + 2);
            assert_eq!(growth.retained_bytes, 2 * usage.archive_bytes as i64);
            assert_eq!(growth.retained_files, 2);
            assert_eq!(export_physical(&parent), (0, 0));
            let mut current = state.lock().unwrap();
            assert!(!current.active, "nested export admission/observer");
            current.active = true;
            current.growth.push(growth);
            drop(current);
            Ok(Box::new(ExportPermit {
                state: state.clone(),
                parent: parent.clone(),
                bytes: growth.bytes,
                files: growth.files,
            }))
        })
    }
    #[test]
    fn public_export_future_capture_parent_plans_without_files_then_publishes() {
        let root = fixture();
        let mut store = export_fixture(&root);
        let parent = root.join("fresh-capture");
        let destination = parent.join("native.age");
        let before = fs::read_dir(&root).unwrap().count();
        let parent_binding = ExportParentBinding::prepare(&destination).unwrap();
        assert!(parent_binding.future);
        assert!(!parent.exists());
        assert!(parent_binding.check_current().is_err());
        let usage = export_count(&mut store);
        let selected = store
            .export_snapshot
            .as_ref()
            .unwrap()
            .selected_head
            .clone();
        let plan = PreparedNativeExport {
            frozen: FrozenExport {
                reader: store,
                selection_hash: digest(&selected),
            },
            destination: destination.clone(),
            temporary: parent.join("partial"),
            marker: parent.join("seen"),
            usage,
            parent_binding,
        };
        let commitment = plan.commitment();
        assert!(!parent.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), before);
        assert_eq!(plan.inventory().0, destination);
        // The caller admits its sealed job floor before creating this namespace.
        make_dir(&parent).unwrap();
        assert_eq!(plan.commitment(), commitment);
        let state = Default::default();
        plan.publish(export_callback(&state, &parent, usage))
            .unwrap();
        assert_eq!(state.lock().unwrap().completed, 1);
        assert_eq!(
            export_physical(&parent),
            (2 * usage.archive_bytes as i64, 2)
        );
        assert_eq!(digest(&fs::read(destination).unwrap()), usage.stream_sha256);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_future_capture_rejects_missing_grandparent_and_malformed_paths() {
        let root = fixture();
        for path in [
            root.join("missing-grandparent/capture/native.age"),
            root.join("capture/../capture/native.age"),
            root.join("capture/./native.age"),
            PathBuf::from(format!("{}//capture/native.age", root.display())),
            PathBuf::from("relative/capture/native.age"),
        ] {
            assert!(ExportParentBinding::prepare(&path).is_err());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let anchor = root.join("anchor");
        make_dir(&anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(ExportParentBinding::prepare(&anchor.join("future/native.age")).is_err());
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&anchor, &alias).unwrap();
        assert!(ExportParentBinding::prepare(&alias.join("native.age")).is_err());
        assert!(ExportParentBinding::prepare(&alias.join("future/native.age")).is_err());
        assert!(!anchor.join("future").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_capture_binding_rejects_anchor_replacement_and_parent_symlink() {
        let root = fixture();
        let anchor = root.join("anchor");
        make_dir(&anchor).unwrap();
        let parent = anchor.join("capture");
        let binding = ExportParentBinding::prepare(&parent.join("native.age")).unwrap();
        make_dir(&parent).unwrap();
        binding.check_current().unwrap();
        fs::rename(&anchor, root.join("retained-original-anchor")).unwrap();
        make_dir(&anchor).unwrap();
        make_dir(&parent).unwrap();
        assert!(binding.check_current().is_err());
        // Existing-parent plans bind the original inode too.
        let existing = ExportParentBinding::prepare(&parent.join("native.age")).unwrap();
        assert!(!existing.future);
        existing.check_current().unwrap();
        fs::rename(&parent, anchor.join("retained-original-parent")).unwrap();
        std::os::unix::fs::symlink(anchor.join("retained-original-parent"), &parent).unwrap();
        assert!(existing.check_current().is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_count_is_read_only_exact_and_matches_existing_stream() {
        let root = fixture();
        let mut store = export_fixture(&root);
        let before = fs::read_dir(&root).unwrap().count();
        let usage = export_count(&mut store);
        assert_eq!(fs::read_dir(&root).unwrap().count(), before);
        assert!(usage.seen_files > store.count()); // all previous generations retained
        let exact = ArchiveExportLimits {
            max_archive_bytes: usage.archive_bytes,
            max_seen_files: usage.seen_files,
        };
        assert_eq!(store.count_export(exact).unwrap(), usage);
        assert!(
            store
                .count_export(ArchiveExportLimits {
                    max_archive_bytes: usage.archive_bytes - 1,
                    ..exact
                })
                .is_err()
        );
        assert!(
            store
                .count_export(ArchiveExportLimits {
                    max_seen_files: usage.seen_files - 1,
                    ..exact
                })
                .is_err()
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), before);
        let destination = root.join("ordinary-export");
        store.export(&destination).unwrap();
        let bytes = fs::read(&destination).unwrap();
        assert_eq!(bytes.len() as u64, usage.archive_bytes);
        assert_eq!(digest(&bytes), usage.stream_sha256);
        assert_eq!(fs::read_dir(&root).unwrap().count(), before + 2);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_required_callback_refuses_before_partial_or_seen_paths() {
        let root = fixture();
        let mut store = export_fixture(&root);
        let usage = export_count(&mut store);
        let parent = root.join("capture");
        make_dir(&parent).unwrap();
        let refuse = Arc::new(|_: &Path, _: cec_ledger::page_store::PublicationGrowth| Err(()));
        assert!(matches!(
            store.export_prepared(
                &parent.join("final"),
                &parent.join("partial"),
                &parent.join("seen"),
                usage,
                refuse
            ),
            Err(WalletError::Limit)
        ));
        assert_eq!(export_physical(&parent), (0, 0));
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_group_actual_peak_counts_both_aliases_and_markers() {
        let root = fixture();
        let mut store = export_fixture(&root);
        let usage = export_count(&mut store);
        let parent = root.join("capture");
        make_dir(&parent).unwrap();
        let state = Default::default();
        store
            .export_prepared(
                &parent.join("final"),
                &parent.join("partial"),
                &parent.join("seen"),
                usage,
                export_callback(&state, &parent, usage),
            )
            .unwrap();
        assert_eq!(
            fs::read(parent.join("final")).unwrap(),
            fs::read(parent.join("partial")).unwrap()
        );
        let a = fs::metadata(parent.join("final")).unwrap();
        let b = fs::metadata(parent.join("partial")).unwrap();
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
        assert!(!parent.join("seen").exists());
        assert_eq!(
            digest(&fs::read(parent.join("final")).unwrap()),
            usage.stream_sha256
        );
        let state = state.lock().unwrap();
        assert_eq!(state.growth.len(), 1);
        assert_eq!(state.completed, 1);
        assert!(
            state
                .events
                .contains(&(2 * usage.archive_bytes as i64, usage.seen_files as i64 + 2))
        );
        assert_eq!(
            state.events.last(),
            Some(&(2 * usage.archive_bytes as i64, 2))
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_partial_alias_cleanup_failures_keep_floor_and_no_completion() {
        for fail in 1..=4 {
            let root = fixture();
            let mut store = export_fixture(&root);
            let usage = export_count(&mut store);
            let parent = root.join("capture");
            make_dir(&parent).unwrap();
            let state = Arc::new(Mutex::new(ExportPublicationState {
                fail,
                ..Default::default()
            }));
            assert!(
                store
                    .export_prepared(
                        &parent.join("final"),
                        &parent.join("partial"),
                        &parent.join("seen"),
                        usage,
                        export_callback(&state, &parent, usage)
                    )
                    .is_err()
            );
            let state = state.lock().unwrap();
            assert_eq!(state.growth.len(), 1);
            assert_eq!(state.growth[0].bytes, 2 * usage.archive_bytes);
            assert_eq!(state.growth[0].files, usage.seen_files + 2);
            assert_eq!(state.completed, 0);
            assert!(!state.active);
            assert_eq!(
                state.events.last().copied().unwrap(),
                export_physical(&parent)
            );
            assert!(parent.join("partial").is_file());
            assert!(parent.join("seen").is_dir());
            assert_eq!(parent.join("final").exists(), fail >= 3);
            let generation = store.generation();
            drop(store);
            let reopened = reopen(&root);
            assert_eq!(reopened.generation(), generation);
            drop(reopened);
            // Numerical producer callback has no refund or deletion path.
            assert_eq!(state.growth[0].files, usage.seen_files + 2);
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn public_export_count_transcript_mismatch_refuses_final_alias() {
        let root = fixture();
        let mut store = export_fixture(&root);
        let mut usage = export_count(&mut store);
        usage.stream_sha256[0] ^= 1;
        let parent = root.join("capture");
        make_dir(&parent).unwrap();
        let state = Default::default();
        assert!(matches!(
            store.export_prepared(
                &parent.join("final"),
                &parent.join("partial"),
                &parent.join("seen"),
                usage,
                export_callback(&state, &parent, usage)
            ),
            Err(WalletError::Artifact)
        ));
        assert!(!parent.join("final").exists());
        assert!(parent.join("partial").is_file());
        assert_eq!(state.lock().unwrap().completed, 0);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    fn reopen(root: &Path) -> IndexedStore {
        IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]).unwrap()
    }
    fn key(index: u64) -> Vec<u8> {
        let mut key = vec![b'p'];
        key.extend(index.to_be_bytes());
        key
    }
    fn retained_path(root: &Path, store: &mut IndexedStore, target: &[u8]) -> PathBuf {
        let mut reference = store.root.clone().unwrap();
        loop {
            match store.load_page(&reference).unwrap() {
                Object::Leaf { rows } => {
                    let row = rows.into_iter().find(|r| r.key == target).unwrap();
                    return root.join("wallet/objects").join(hex::encode(row.record));
                }
                Object::Branch { children } => {
                    reference = children
                        .into_iter()
                        .find(|r| target >= r.min.as_slice() && target <= r.max.as_slice())
                        .unwrap()
                }
                _ => unreachable!(),
            }
        }
    }

    // Structural storage/capacity checks only: these tests never mint an opaque
    // observer replay capability or qualify genuine wallet restore acceptance.
    fn maintenance_fixture(root: &Path) -> MaintenanceBudget {
        let dev = fs::metadata(root).unwrap().dev();
        MaintenanceBudget {
            requirement: Arc::new(Mutex::new(0)),
            protected_devices: [dev, dev],
            control: None,
        }
    }
    struct InterruptedFrame {
        bytes: std::io::Cursor<Vec<u8>>,
        calls: usize,
        cancel: Option<Arc<AtomicBool>>,
    }
    impl Read for InterruptedFrame {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls == 2 {
                if let Some(cancel) = &self.cancel {
                    cancel.store(true, Ordering::Release);
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "FIXTURE_TRUNCATED_FRAME",
                    ));
                }
            }
            self.bytes.read(output)
        }
    }
    #[test]
    fn public_restore_publisher_refuses_before_stage_or_object_path() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let bytes = b"public synthetic restore frame";
        let refuse: cec_ledger::page_store::PublicationBudget = Arc::new(|_, _| Err(()));
        let target = root.join("stage.age");
        assert!(matches!(
            publish_restore_stage_budgeted(&root, &target, bytes, &budget, Some(&refuse)),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            publish_restore_object_budgeted(
                &root,
                digest(bytes),
                &mut std::io::Cursor::new(bytes),
                bytes.len() as u64,
                &budget,
                Some(&refuse)
            ),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn public_restore_stream_failure_retains_partial_and_alias_reuse_has_no_new_charge() {
        type Event = (u8, i64, i64);
        struct Permit(Arc<Mutex<Vec<Event>>>);
        impl cec_ledger::page_store::PublicationPermit for Permit {
            fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
                self.0.lock().unwrap().push((1, bytes, files));
                Ok(())
            }
            fn published(self: Box<Self>) -> std::result::Result<(), ()> {
                self.0.lock().unwrap().push((2, 0, 0));
                Ok(())
            }
        }
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let bytes = vec![19; MAINTENANCE_QUANTUM * 3 + 11];
        let hash = digest(&bytes);
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let retained_events = events.clone();
        let publication: cec_ledger::page_store::PublicationBudget = Arc::new(move |_, growth| {
            assert_eq!(growth.retained_bytes, growth.bytes as i64);
            assert_eq!((growth.files, growth.retained_files), (2, 2));
            retained_events
                .lock()
                .unwrap()
                .push((0, growth.bytes as i64, growth.files as i64));
            Ok(Box::new(Permit(retained_events.clone())))
        });
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: None,
        };
        assert!(
            publish_restore_object_budgeted(
                &root,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget,
                Some(&publication)
            )
            .is_err()
        );
        assert!(!root.join(hex::encode(hash)).exists());
        let partials: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(partials.len(), 1);
        assert!(fs::metadata(&partials[0]).unwrap().len() > 0);
        assert!(events.lock().unwrap().iter().all(|e| e.0 != 2));
        publish_restore_object_budgeted(
            &root,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
            Some(&publication),
        )
        .unwrap();
        let events_before_reuse = events.lock().unwrap().clone();
        let final_path = root.join(hex::encode(hash));
        let final_inode = fs::metadata(&final_path).unwrap().ino();
        assert!(fs::read_dir(&root).unwrap().any(|e| {
            let path = e.unwrap().path();
            path != final_path && fs::metadata(path).unwrap().ino() == final_inode
        }));
        assert_eq!(events_before_reuse.iter().filter(|e| e.0 == 0).count(), 2);
        assert_eq!(events_before_reuse.iter().filter(|e| e.0 == 2).count(), 1);
        assert!(events_before_reuse.contains(&(1, (bytes.len() * 2) as i64, 2)));
        let refuse: cec_ledger::page_store::PublicationBudget = Arc::new(|_, _| Err(()));
        publish_restore_object_budgeted(
            &root,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
            Some(&refuse),
        )
        .unwrap();
        assert_eq!(*events.lock().unwrap(), events_before_reuse);
        assert_eq!(fs::metadata(final_path).unwrap().ino(), final_inode);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maintenance_restore_truncated_frame_resumes_same_destination_without_overwrite() {
        let root = fixture();
        let objects = root.join("objects");
        make_dir(&objects).unwrap();
        let budget = maintenance_fixture(&root);
        let bytes = vec![29u8; MAINTENANCE_QUANTUM * 3 + 17];
        let hash = digest(&bytes);
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: None,
        };
        assert!(
            publish_restore_object(
                &objects,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget
            )
            .is_err()
        );
        assert!(!objects.join(hex::encode(hash)).exists());
        assert!(fs::read_dir(&objects).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".partial")
        }));
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        let final_path = objects.join(hex::encode(hash));
        let inode = fs::metadata(&final_path).unwrap().ino();
        assert_eq!(fs::metadata(&final_path).unwrap().mode() & 0o777, 0o400);
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        assert_eq!(fs::metadata(&final_path).unwrap().ino(), inode);
        let mut changed = bytes.clone();
        changed[MAINTENANCE_QUANTUM + 3] ^= 1;
        assert!(matches!(
            publish_restore_object(
                &objects,
                hash,
                &mut std::io::Cursor::new(changed),
                bytes.len() as u64,
                &budget
            ),
            Err(WalletError::Artifact)
        ));
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_restore_cancelled_frame_retains_partial_and_resumes_exact_source() {
        let root = fixture();
        let objects = root.join("objects");
        make_dir(&objects).unwrap();
        let mut budget = maintenance_fixture(&root);
        let cancel = Arc::new(AtomicBool::new(false));
        budget.control = Some((
            cancel.clone(),
            Instant::now() + std::time::Duration::from_secs(30),
        ));
        let bytes = vec![37u8; MAINTENANCE_QUANTUM * 3];
        let hash = digest(&bytes);
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: Some(cancel.clone()),
        };
        assert!(
            publish_restore_object(
                &objects,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget
            )
            .is_err()
        );
        assert!(!objects.join(hex::encode(hash)).exists());
        cancel.store(false, Ordering::Release);
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        assert_eq!(fs::read(objects.join(hex::encode(hash))).unwrap(), bytes);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_restore_encrypted_resume_stage_refuses_changed_archive_or_head() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let identity = x25519::Identity::generate();
        let mut stage = RestoreStage {
            version: 1,
            selected_head_sha: [2; 32],
            archive_sha: [3; 32],
            archive_length: 512,
            wallet: [4; 32],
            context: [5; 32],
            destination: root.join("restored"),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&stage).unwrap());
        let cipher = age::encrypt(&identity.to_public(), &raw).unwrap();
        let path = root.join(RESTORE_STAGE);
        publish_restore_stage(&root, &path, &cipher, &budget).unwrap();
        verify_restore_stage(&path, &identity, &stage).unwrap();
        stage.archive_sha[0] ^= 1;
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        stage.archive_sha[0] ^= 1;
        stage.selected_head_sha[0] ^= 1;
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        stage.selected_head_sha[0] ^= 1;
        stage.destination = root.join("foreign");
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_capacity_refuses_export_but_does_not_gate_selected_completion() {
        // Private-store component durability only. Genuine WalletStore financial
        // completion under an actual joint head requires separate integration.
        let root = fixture();
        let mut store = create(&root);
        store.raise_maintenance_space_requirement(u64::MAX).unwrap();
        assert!(matches!(
            store.export(&root.join("archive")),
            Err(WalletError::Limit)
        ));
        assert!(!root.join("archive").exists());
        assert!(matches!(
            store.check_admission_headroom(u64::MAX - 1, 1),
            Err(WalletError::Limit)
        ));
        let before = store.generation();
        let mut transaction = store.transaction().unwrap();
        transaction
            .put_retained(
                b"p/retained-completion",
                b"actual-durable-write-without-fresh-admission",
            )
            .unwrap();
        transaction.commit().unwrap();
        assert_eq!(store.generation(), before + 1);
        assert!(store.read(b"p/retained-completion").unwrap().is_some());
        assert_eq!(*store.maintenance_space.lock().unwrap(), u64::MAX);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn export_sidejournal_space_refusal_preserves_encrypted_unknown_and_terminal_evidence() {
        // Exercise the actual sidejournal publication path with the established
        // private writer; no decoded DATA is turned into replay authority.
        let root = fixture();
        let mut store = create(&root);
        let base = store.keyring.join("export-jobs-v1");
        make_dir(&base).unwrap();
        let records = base.join("records");
        let active = base.join("active");
        make_dir(&records).unwrap();
        make_dir(&active).unwrap();
        let id = [91; 32];
        let name = hex::encode(id);
        let envelope = JobEnvelope {
            schema: JOB_SCHEMA.into(),
            wallet: store.anchor.wallet,
            context: store.anchor.context,
            id,
            payload: vec![1; 48 * 1024],
        };
        let raw = Zeroizing::new(serde_json::to_vec(&envelope).unwrap());
        assert!(raw.len() <= MAX_JOB_BYTES);
        let ciphertext = age::encrypt(&store.identity.to_public(), &raw).unwrap();
        assert!(ciphertext.len() > MAINTENANCE_QUANTUM);
        let generation = store.generation();
        store.job_atomic(&records, &name, &ciphertext).unwrap();
        store.job_atomic(&active, &name, &[1]).unwrap();
        let terminal_name = hex::encode([92; 32]);
        let terminal_envelope = JobEnvelope {
            schema: JOB_SCHEMA.into(),
            wallet: store.anchor.wallet,
            context: store.anchor.context,
            id: [92; 32],
            payload: b"Complete".to_vec(),
        };
        let terminal_raw = Zeroizing::new(serde_json::to_vec(&terminal_envelope).unwrap());
        let terminal_ciphertext = age::encrypt(&store.identity.to_public(), &terminal_raw).unwrap();
        store
            .job_atomic(&records, &terminal_name, &terminal_ciphertext)
            .unwrap();
        assert_eq!(store.generation(), generation);
        let original = fs::read(records.join(&name)).unwrap();
        let original_inode = fs::metadata(records.join(&name)).unwrap().ino();
        let terminal = fs::read(records.join(&terminal_name)).unwrap();
        let before = store.work();
        assert_eq!(
            before.job_written_bytes,
            ciphertext.len() as u64 + terminal_ciphertext.len() as u64 + 1
        );
        store.raise_maintenance_space_requirement(u64::MAX).unwrap();
        assert!(matches!(
            store.job_atomic(&records, &name, b"replacement-unknown"),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            store.job_atomic(&records, &hex::encode([93; 32]), b"new-job"),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            store.job_atomic(&active, &name, &[1]),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(records.join(&name)).unwrap(), original);
        assert_eq!(
            fs::metadata(records.join(&name)).unwrap().ino(),
            original_inode
        );
        assert_eq!(fs::read(records.join(&terminal_name)).unwrap(), terminal);
        assert_eq!(fs::read(active.join(&name)).unwrap(), [1]);
        assert!(!records.join(hex::encode([93; 32])).exists());
        assert_eq!(store.work().job_files_written, before.job_files_written);
        assert_eq!(store.work().job_written_bytes, before.job_written_bytes);
        // Private-store component durability: the maintenance threshold cannot
        // gate this allowed private-namespace commit. Genuine WalletStore
        // completion/joint financial selection remains separate qualification.
        let mut transaction = store.transaction().unwrap();
        transaction
            .put_retained(
                b"p/retained-completion",
                b"durable-after-sidejournal-refusal",
            )
            .unwrap();
        transaction.commit().unwrap();
        assert_eq!(store.generation(), generation + 1);
        assert!(store.read(b"p/retained-completion").unwrap().is_some());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maintenance_frozen_budget_observes_live_raise_and_quantum_bound() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let inherited = budget.clone();
        let file = new_file(&root.join("backup.partial")).unwrap();
        let mut writer = BudgetedWriter {
            file,
            budget: inherited,
            observed_path: Some(root.join("backup.partial")),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let payload = vec![7u8; MAINTENANCE_QUANTUM * 2];
        assert_eq!(writer.write(&payload).unwrap(), MAINTENANCE_QUANTUM);
        *budget.requirement.lock().unwrap() = u64::MAX;
        assert!(writer.write(&payload).is_err());
        assert_eq!(
            writer.file.metadata().unwrap().len(),
            MAINTENANCE_QUANTUM as u64
        );
        drop(writer);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn indexed_point_pages_reopen_and_retained_versions() {
        let root = fixture();
        let mut store = create(&root);
        {
            let mut tx = store.transaction().unwrap();
            // Reverse inserts exercise splits and lower-bound changes.
            for i in (0..97u64).rev() {
                tx.put(&key(i), &i.to_le_bytes()).unwrap();
            }
            tx.set_metadata(b"counters-and-guards-bound-by-this-generation")
                .unwrap();
            assert_eq!(tx.commit().unwrap(), 1);
        }
        assert_eq!(store.audit().unwrap(), 97);
        let old_path = retained_path(&root, &mut store, &key(42));
        let old_bytes = fs::read(&old_path).unwrap();
        let before = store.work();
        assert_eq!(
            store.read(&key(42)).unwrap().unwrap().as_slice(),
            42u64.to_le_bytes()
        );
        assert!(store.work().objects_read - before.objects_read <= 5);
        assert!(store.read(&key(98)).unwrap().is_none());
        let mut next = None;
        let mut seen = 0u64;
        loop {
            let page = store.page(next.as_ref(), 7).unwrap();
            for (actual, value) in page.rows {
                assert_eq!(actual, key(seen));
                assert_eq!(value.as_slice(), seen.to_le_bytes());
                seen += 1;
            }
            next = page.next;
            if next.is_none() {
                break;
            }
        }
        assert_eq!(seen, 97);
        let stale = store.page(None, 1).unwrap().next.unwrap();
        let mut tx = store.transaction().unwrap();
        tx.put(&key(42), b"revised-state").unwrap();
        tx.commit().unwrap();
        assert_eq!(fs::read(old_path).unwrap(), old_bytes);
        assert!(matches!(
            store.page(Some(&stale), 1),
            Err(WalletError::JournalRollback)
        ));
        store.export(&root.join("complete.age-archive")).unwrap();
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(store.count(), 97);
        assert_eq!(
            store.read(&key(42)).unwrap().unwrap().as_slice(),
            b"revised-state"
        );
        assert_eq!(
            store.metadata().unwrap(),
            b"counters-and-guards-bound-by-this-generation"
        );
        assert_eq!(store.audit().unwrap(), 97);
    }

    #[test]
    fn private_canaries_never_enter_files_or_index_names() {
        let root = fixture();
        let mut store = create(&root);
        let private_key = b"private-owner-nullifier-CEC-CANARY";
        let private_value = b"CEC-CANARY-SEED-AMOUNT-WITNESS-LINEAGE";
        let mut tx = store.transaction().unwrap();
        tx.put(private_key, private_value).unwrap();
        tx.set_metadata(b"CEC-CANARY-PRIVATE-COUNTERS").unwrap();
        tx.commit().unwrap();
        store.export(&root.join("export")).unwrap();
        let mut paths = vec![root.clone()];
        while let Some(path) = paths.pop() {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    paths.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    // Wrapping identity is deliberately plaintext in keyring;
                    // all logical private rows and association indexes encrypt.
                    assert!(!bytes.windows(private_key.len()).any(|w| w == private_key));
                    assert!(
                        !bytes
                            .windows(private_value.len())
                            .any(|w| w == private_value)
                    );
                    assert!(
                        !path
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .contains("CANARY")
                    );
                }
            }
        }
        assert_eq!(
            store.read(private_key).unwrap().unwrap().as_slice(),
            private_value
        );
    }

    #[test]
    fn foreign_same_generation_and_stale_selected_root_cursors_refuse() {
        let first_root = fixture();
        let second_root = fixture();
        let mut first = create(&first_root);
        let mut second = create(&second_root);
        for store in [&mut first, &mut second] {
            let mut transaction = store.transaction().unwrap();
            for index in 0..3 {
                transaction.put(&key(index), b"private-row").unwrap();
            }
            transaction.commit().unwrap();
        }
        assert_eq!(first.generation(), second.generation());
        let foreign = first.page(None, 1).unwrap().next.unwrap();
        assert!(matches!(
            second.page(Some(&foreign), 1),
            Err(WalletError::JournalRollback)
        ));
        // A cursor from a prior selected root remains unusable even if an
        // untrusted codec changes its generation field to the current number.
        let mut stale = foreign;
        let mut transaction = first.transaction().unwrap();
        transaction.put(&key(3), b"new-root-row").unwrap();
        transaction.commit().unwrap();
        stale.generation = first.generation();
        assert!(matches!(
            first.page(Some(&stale), 1),
            Err(WalletError::JournalRollback)
        ));
        let page = first.page(None, 1).unwrap();
        assert_eq!(page.rows[0].0, key(0));
        assert!(first.page(page.next.as_ref(), 1).is_ok());
    }

    #[test]
    fn prefix_and_range_boundaries_gaps_and_byte_limits() {
        let root = fixture();
        let mut store = create(&root);
        let mut transaction = store.transaction().unwrap();
        for key in [b"p/a/0".as_slice(), b"p/a/2", b"p/a/4", b"p/b/0"] {
            transaction.put_retained(key, b"value").unwrap();
        }
        transaction.commit().unwrap();
        let first = store.prefix(b"p/a/", None, 1, MAX_PAGE_BYTES).unwrap();
        assert_eq!(first.rows[0].0, b"p/a/0");
        let second = store
            .prefix(b"p/a/", first.next.as_ref(), 8, MAX_PAGE_BYTES)
            .unwrap();
        assert_eq!(second.rows.len(), 2);
        assert_eq!(second.rows[0].0, b"p/a/2");
        assert_eq!(second.rows[1].0, b"p/a/4");
        assert!(second.next.is_none());
        assert!(matches!(
            store.prefix(b"p/b/", first.next.as_ref(), 8, MAX_PAGE_BYTES),
            Err(WalletError::JournalRollback)
        ));
        let gap = store
            .range(Some(b"p/a/1"), Some(b"p/a/2"), None, 8, MAX_PAGE_BYTES)
            .unwrap();
        assert!(gap.rows.is_empty());
        let exact = store
            .range(Some(b"p/a/2"), Some(b"p/a/4"), None, 8, MAX_PAGE_BYTES)
            .unwrap();
        assert_eq!(exact.rows.len(), 1);
        assert_eq!(exact.rows[0].0, b"p/a/2");
        let short = store.prefix(b"p/a/", None, 8, 10).unwrap();
        assert_eq!(short.rows.len(), 1); // 5 key bytes + 5 value bytes.
        assert!(short.next.is_some());
        assert!(matches!(
            store.prefix(b"p/a/", None, 8, 9),
            Err(WalletError::Limit)
        ));
        assert_eq!(
            store
                .prefix(b"p", None, 8, MAX_PAGE_BYTES)
                .unwrap()
                .rows
                .len(),
            4
        );
    }

    #[test]
    fn current_index_deletion_collapses_first_last_branches_and_keeps_history() {
        let root = fixture();
        let mut store = create(&root);
        let indexes = (0..65u64)
            .map(|index| CurrentIndexKey::new(&index.to_be_bytes()).unwrap())
            .collect::<Vec<_>>();
        let mut transaction = store.transaction().unwrap();
        transaction
            .put_retained(b"p/history/immutable-operation", b"exact-authorized-bytes")
            .unwrap();
        for index in &indexes {
            transaction.put_current(index, b"active").unwrap();
        }
        assert!(
            transaction
                .put_retained(indexes[0].as_bytes(), b"ambiguous-write")
                .is_err()
        );
        transaction.commit().unwrap();
        let old_root = store.root.clone().unwrap();
        let old_first = retained_path(&root, &mut store, indexes[0].as_bytes());
        let old_bytes = fs::read(&old_first).unwrap();
        {
            let mut uncommitted = store.transaction().unwrap();
            assert!(uncommitted.remove_current(&indexes[0]).unwrap());
            // Dropping an unanchored candidate must retain the complete old
            // selection, despite its new immutable COW objects on disk.
        }
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(
            store
                .read(indexes[0].as_bytes())
                .unwrap()
                .unwrap()
                .as_slice(),
            b"active"
        );
        let mut transaction = store.transaction().unwrap();
        // Remove enough keys to eliminate whole boundary leaves/branches.
        for index in indexes.iter().take(32).chain(indexes.iter().skip(48)) {
            assert!(transaction.remove_current(index).unwrap());
            assert!(!transaction.remove_current(index).unwrap());
        }
        transaction.commit().unwrap();
        assert_eq!(store.audit().unwrap(), 17);
        assert!(store.read(indexes[0].as_bytes()).unwrap().is_none());
        assert!(store.read(indexes[64].as_bytes()).unwrap().is_none());
        assert_eq!(fs::read(old_first).unwrap(), old_bytes);
        assert_eq!(store.audit_page(&old_root, 0).unwrap(), 66);
        drop(store);
        let mut store = reopen(&root);
        let current = store
            .prefix(CURRENT_INDEX_PREFIX, None, 128, MAX_PAGE_BYTES)
            .unwrap();
        assert_eq!(current.rows.len(), 16);
        assert_eq!(current.rows[0].0, indexes[32].as_bytes());
        assert_eq!(current.rows[15].0, indexes[47].as_bytes());
        let mut transaction = store.transaction().unwrap();
        for index in indexes.iter().take(48).skip(32) {
            assert!(transaction.remove_current(index).unwrap());
        }
        transaction.commit().unwrap();
        assert_eq!(store.count(), 1);
        assert_eq!(
            store
                .read(b"p/history/immutable-operation")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"exact-authorized-bytes"
        );
    }

    #[test]
    fn range_seek_work_is_bounded_after_large_disjoint_history() {
        let root = fixture();
        let mut store = create(&root);
        let mut transaction = store.transaction().unwrap();
        for index in 0..2051 {
            transaction.put_retained(&key(index), b"archived").unwrap();
        }
        for index in 0..5u64 {
            let key = CurrentIndexKey::new(&index.to_be_bytes()).unwrap();
            transaction.put_current(&key, b"active").unwrap();
        }
        transaction.commit().unwrap();
        drop(store);
        let mut store = reopen(&root);
        let before = store.work();
        let page = store
            .prefix(CURRENT_INDEX_PREFIX, None, 2, MAX_PAGE_BYTES)
            .unwrap();
        let after = store.work();
        assert_eq!(page.rows.len(), 2);
        assert!(page.next.is_some());
        assert_eq!(after.records_decoded - before.records_decoded, 2);
        assert!(after.index_pages_decoded - before.index_pages_decoded <= 5);
        assert_eq!(after.head_reads - before.head_reads, 1);
        assert_eq!(after.encryption_calls - before.encryption_calls, 0);
        assert_eq!(after.objects_written - before.objects_written, 0);
        assert!(after.plaintext_decrypted > before.plaintext_decrypted);
        assert_eq!(store.count(), 2056);
    }

    #[test]
    fn omission_substitution_foreign_context_and_reserved_namespace_refuse() {
        let root = fixture();
        let mut store = create(&root);
        let mut tx = store.transaction().unwrap();
        assert!(tx.put(b"verified/replay", b"forged").is_err());
        for i in 0..40 {
            tx.put(&key(i), b"exact-operation").unwrap();
        }
        tx.commit().unwrap();
        let victim = retained_path(&root, &mut store, &key(23));
        let original = fs::read(&victim).unwrap();
        observed_remove_file(&victim).unwrap();
        assert!(store.read(&key(23)).is_err());
        assert!(store.audit().is_err());
        write_new(&victim, &original).unwrap();
        let foreign_root = fixture();
        let mut foreign = create(&foreign_root);
        let mut tx = foreign.transaction().unwrap();
        tx.put(&key(23), b"foreign-wallet").unwrap();
        tx.commit().unwrap();
        let foreign_record = retained_path(&foreign_root, &mut foreign, &key(23));
        observed_remove_file(&victim).unwrap();
        write_new(&victim, &fs::read(foreign_record).unwrap()).unwrap();
        assert!(store.read(&key(23)).is_err());
        drop(store);
        assert!(matches!(
            IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [8; 32]),
            Err(WalletError::Network)
        ));
    }

    #[test]
    fn stale_selected_manifest_and_unknown_head_fail_closed() {
        let root = fixture();
        let mut store = create(&root);
        let old_manifest = store.anchor.manifest;
        let mut tx = store.transaction().unwrap();
        tx.put(&key(1), b"acknowledged").unwrap();
        tx.commit().unwrap();
        let current_path = store.path(store.anchor.manifest);
        let stale = fs::read(store.path(old_manifest)).unwrap();
        drop(store);
        observed_remove_file(&current_path).unwrap();
        write_new(&current_path, &stale).unwrap();
        assert!(IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]).is_err());
        let head = root.join("keyring/current-head");
        observed_remove_file(&head).unwrap();
        write_new(&head, b"UNKNOWN_SCHEMA").unwrap();
        assert!(matches!(
            IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]),
            Err(WalletError::JournalRollback)
        ));
    }

    #[test]
    fn bounded_payload_page_and_poisoned_write_errors() {
        for boundary in [
            Failpoint::ObjectWrite,
            Failpoint::ObjectSync,
            Failpoint::ManifestDurable,
            Failpoint::HeadRename,
            Failpoint::HeadSync,
            Failpoint::HeadDurable,
        ] {
            let root = fixture();
            let mut store = create(&root);
            let mut tx = store.transaction().unwrap();
            assert!(tx.put(&key(0), &vec![0; MAX_VALUE + 1]).is_err());
            tx.put(&key(0), b"old").unwrap();
            tx.commit().unwrap();
            store.fail_once(boundary);
            let mut tx = store.transaction().unwrap();
            let result = tx.put(&key(1), b"new");
            if result.is_ok() {
                assert!(tx.commit().is_err());
            } else {
                drop(tx);
            }
            assert!(matches!(
                store.read(&key(0)),
                Err(WalletError::PersistenceUncertain)
            ));
            drop(store);
            let mut selected = reopen(&root);
            assert_eq!(selected.read(&key(0)).unwrap().unwrap().as_slice(), b"old");
            let new = selected.read(&key(1)).unwrap();
            if matches!(boundary, Failpoint::HeadSync | Failpoint::HeadDurable) {
                assert_eq!(new.unwrap().as_slice(), b"new");
            } else {
                assert!(new.is_none());
            }
            assert!(selected.page(None, MAX_PAGE_ROWS + 1).is_err());
        }
    }

    #[test]
    fn writer_teardown_releases_lease_while_unrelated_child_inherits_descriptor() {
        use std::os::fd::AsRawFd;
        let root = fixture();
        let mut owner = create(&root);
        let mut tx = owner.transaction().unwrap();
        tx.put(&key(0), b"retained-history").unwrap();
        tx.commit().unwrap();
        let owner_file = &owner._lock.as_ref().unwrap().file;
        let original = owner_file.metadata().unwrap();
        eprintln!(
            "LLWR_LOCK_DIAGNOSTIC stage=OWNER_ACQUIRED dev={} ino={}",
            original.dev(),
            original.ino()
        );
        let (mut child, child_pid) = inherited_child_gate(
            owner_file.as_raw_fd(),
            (original.dev(), original.ino()),
            false,
        );
        let child_generation = process_generation(child_pid);
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join("keyring/writer.lock"))
            .unwrap();
        let identity = contender.metadata().unwrap();
        assert_eq!(
            (original.dev(), original.ino()),
            (identity.dev(), identity.ino())
        );
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        assert!(matches!(
            IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]),
            Err(WalletError::Busy)
        ));
        assert!(
            owner.read(&key(0)).unwrap().unwrap().as_slice() == b"retained-history",
            "ACTIVE_OWNER_HISTORY_MATCH"
        );
        owner.fail_once(Failpoint::ObjectWrite);
        let mut tx = owner.transaction().unwrap();
        assert!(tx.put(&key(1), b"unselected-candidate").is_err());
        drop(tx);
        assert!(matches!(
            owner.read(&key(0)),
            Err(WalletError::PersistenceUncertain)
        ));
        eprintln!(
            "LLWR_LOCK_DIAGNOSTIC stage=OWNER_POISONED category=PERSISTENCE_UNCERTAIN dev={} ino={}",
            original.dev(),
            original.ino()
        );
        drop(owner);
        eprintln!(
            "LLWR_LOCK_DIAGNOSTIC stage=OWNER_DROPPED dev={} ino={}",
            original.dev(),
            original.ino()
        );
        // This is the same open path as bounded_payload's reopen helper. The
        // child remains behind the barrier, never reading or writing the store.
        let reopened = IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]);
        let classification = match &reopened {
            Ok(_) => "OK",
            Err(WalletError::Busy) => "BUSY",
            Err(_) => "OTHER_SAFE_ERROR",
        };
        if reopened.is_err() {
            let (category, raw_errno) = match contender.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => ("WOULD_BLOCK", "UNAVAILABLE".to_owned()),
                Err(std::fs::TryLockError::Error(error)) => (
                    "IO_ERROR",
                    error
                        .raw_os_error()
                        .map(|errno| errno.to_string())
                        .unwrap_or_else(|| "UNAVAILABLE".to_owned()),
                ),
                Ok(()) => {
                    contender.unlock().unwrap();
                    ("OK", "UNAVAILABLE".to_owned())
                }
            };
            eprintln!(
                "LLWR_LOCK_DIAGNOSTIC stage=STD_MATCHING_PROBE category={category} raw_errno={raw_errno} dev={} ino={}",
                identity.dev(),
                identity.ino()
            );
            let result =
                unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            let errno = if result == -1 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            } else {
                0
            };
            eprintln!(
                "LLWR_LOCK_DIAGNOSTIC stage=AFTER_OWNER_DROP category={classification} matching_probe_errno={errno} dev={} ino={} identified_inherited_handles=1",
                identity.dev(),
                identity.ino()
            );
            if result == 0 {
                contender.unlock().unwrap();
            }
        } else {
            eprintln!(
                "LLWR_LOCK_DIAGNOSTIC stage=AFTER_OWNER_DROP category=OK dev={} ino={} identified_inherited_handles=1",
                identity.dev(),
                identity.ino()
            );
        }
        assert!(child.finish(), "OWNED_CHILD_REAP");
        eprintln!(
            "LLWR_LOCK_DIAGNOSTIC stage=CHILD_RELEASED_REAPED child_pid={child_pid} child_generation={child_generation} reaped=1"
        );
        let mut reopened = reopened.expect("LOGICAL_OWNER_TEARDOWN_MUST_RELEASE_WRITER");
        assert!(
            reopened.read(&key(0)).unwrap().unwrap().as_slice() == b"retained-history",
            "REOPENED_HISTORY_MATCH"
        );
        assert!(matches!(
            IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]),
            Err(WalletError::Busy)
        ));
        drop(reopened);
        let mut later = reopen(&root);
        assert!(
            later.read(&key(0)).unwrap().unwrap().as_slice() == b"retained-history",
            "LATER_HISTORY_MATCH"
        );
        assert!(
            later.read(&key(1)).unwrap().is_none(),
            "FAILED_WRITE_NOT_SELECTED"
        );
    }

    #[test]
    fn inherited_nonowner_guard_drop_preserves_active_writer() {
        use std::os::fd::AsRawFd;
        let root = fixture();
        let mut owner = create(&root);
        let mut tx = owner.transaction().unwrap();
        tx.put(&key(0), b"retained-history").unwrap();
        tx.commit().unwrap();
        let owner_file = &owner._lock.as_ref().unwrap().file;
        let identity = owner_file.metadata().unwrap();
        let (mut child, _) = inherited_child_gate(
            owner_file.as_raw_fd(),
            (identity.dev(), identity.ino()),
            true,
        );
        assert!(child.finish(), "NONOWNER_CHILD_REAP");
        assert!(
            matches!(
                IndexedStore::open(&root.join("wallet"), &root.join("keyring"), [7; 32]),
                Err(WalletError::Busy)
            ),
            "NONOWNER_MUST_NOT_UNLOCK_ACTIVE_PARENT"
        );
        assert!(
            owner.read(&key(0)).unwrap().unwrap().as_slice() == b"retained-history",
            "NONOWNER_PARENT_HISTORY_MATCH"
        );
        drop(owner);
        let mut later = reopen(&root);
        assert!(
            later.read(&key(0)).unwrap().unwrap().as_slice() == b"retained-history",
            "NONOWNER_LATER_HISTORY_MATCH"
        );
    }

    #[test]
    fn injected_writer_lock_io_errors_are_not_contention() {
        // These are injected classification cases, not observed OS failures.
        for errno in [libc::ENOLCK, libc::EIO, libc::EINTR, libc::EBADF] {
            assert!(
                matches!(
                    writer_lock_error(std::fs::TryLockError::Error(
                        std::io::Error::from_raw_os_error(errno)
                    )),
                    WalletError::Io
                ),
                "INJECTED_IO_ERROR_CLASSIFICATION"
            );
        }
        assert!(
            matches!(
                writer_lock_error(std::fs::TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::Unsupported
                ))),
                WalletError::Io
            ),
            "INJECTED_UNSUPPORTED_CLASSIFICATION"
        );
        assert!(
            matches!(
                writer_lock_error(std::fs::TryLockError::WouldBlock),
                WalletError::Busy
            ),
            "CONTENTION_CLASSIFICATION"
        );
    }

    #[test]
    fn actual_process_death_selects_complete_old_or_new_generation() {
        for (boundary, expected) in [("data", false), ("before", false), ("after", true)] {
            let root = fixture();
            let mut store = create(&root);
            let mut tx = store.transaction().unwrap();
            tx.put(&key(0), b"durable-original-lock").unwrap();
            tx.commit().unwrap();
            drop(store);
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "indexed_store::tests::process_death_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("CEC_LLWR_STORE_CHILD_DIR", &root)
                .env("CEC_LLWR_STORE_CHILD_BOUNDARY", boundary)
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            let mut store = reopen(&root);
            assert_eq!(
                store.read(&key(0)).unwrap().unwrap().as_slice(),
                b"durable-original-lock"
            );
            assert_eq!(store.read(&key(1)).unwrap().is_some(), expected);
            assert_eq!(store.audit().unwrap(), if expected { 2 } else { 1 });
        }
    }

    #[test]
    #[ignore = "subprocess-only actual SIGKILL boundary"]
    fn process_death_child() {
        let root =
            PathBuf::from(std::env::var_os("CEC_LLWR_STORE_CHILD_DIR").expect("child fixture"));
        let mut store = reopen(&root);
        let boundary = std::env::var("CEC_LLWR_STORE_CHILD_BOUNDARY").unwrap();
        store.fail_once(if boundary == "data" {
            Failpoint::KillObjectDurable
        } else if boundary == "before" {
            Failpoint::KillManifestDurable
        } else {
            Failpoint::KillHeadDurable
        });
        let mut tx = store.transaction().unwrap();
        tx.put(&key(1), b"exact-new-operation-and-counter-lock")
            .unwrap();
        tx.commit().unwrap();
        panic!("boundary did not kill child");
    }

    #[test]
    #[ignore = "structural >2050 rows and >65 MiB actual encrypted I/O; no monetary claim"]
    fn structural_lifetime_volume_and_new_indexed_writes() {
        let root = fixture();
        let mut store = create(&root);
        let payload = Zeroizing::new(vec![0x59; 34 * 1024]);
        let mut tx = store.transaction().unwrap();
        for i in 0..2051u64 {
            tx.put(&key(i), &payload).unwrap();
        }
        tx.commit().unwrap();
        drop(store);
        let mut store = reopen(&root);
        let before = store.work();
        assert_eq!(
            store.read(&key(2050)).unwrap().unwrap().len(),
            payload.len()
        );
        assert!(store.work().objects_read - before.objects_read < 10);
        assert_eq!(store.audit().unwrap(), 2051);
        let bytes = 2051u64 * payload.len() as u64;
        assert!(bytes > 65 * 1024 * 1024);
        let mut tx = store.transaction().unwrap();
        tx.put(&key(2051), b"new-after-archive").unwrap();
        tx.commit().unwrap();
        assert_eq!(store.count(), 2052);
        store.export(&root.join("volume-export")).unwrap();
        assert!(fs::metadata(root.join("volume-export")).unwrap().len() > 65 * 1024 * 1024);
    }
}

pub(crate) fn joint_error(error: cec_abci::joint_head::Error) -> WalletError {
    use cec_abci::joint_head::Error;
    match error {
        Error::Busy => WalletError::Busy,
        Error::Permissions => WalletError::Permissions,
        Error::Foreign => WalletError::Network,
        Error::Stale => WalletError::JournalRollback,
        Error::Poisoned => WalletError::PersistenceUncertain,
        Error::Limit => WalletError::Limit,
        Error::Io => WalletError::Io,
        _ => WalletError::Artifact,
    }
}
fn context_digest(context: &JointContext) -> Result<Hash> {
    let raw = serde_json::to_vec(context).map_err(|_| WalletError::Artifact)?;
    Ok(digest(&raw))
}
fn established_identity(head: &OpenedJointHead) -> Result<x25519::Identity> {
    head.with_identity_reader(parse_identity_reader)
        .map_err(joint_error)
}
fn parse_identity_reader(file: &mut File) -> cec_abci::joint_head::Result<x25519::Identity> {
    let mut raw = Zeroizing::new(Vec::new());
    file.take(257)
        .read_to_end(&mut raw)
        .map_err(|_| cec_abci::joint_head::Error::Io)?;
    if raw.is_empty() || raw.len() > 256 {
        return Err(cec_abci::joint_head::Error::Corrupt);
    }
    std::str::from_utf8(&raw)
        .map_err(|_| cec_abci::joint_head::Error::Corrupt)?
        .parse()
        .map_err(|_| cec_abci::joint_head::Error::Corrupt)
}

#[cfg(test)]
type RuntimeExportHook = Arc<dyn Fn(&Path, u64) -> Result<()> + Send + Sync>;

/// Test-only read-only DATA census. It cannot open a writer, install a head,
/// restore a wallet or confer native/public verification authority.
#[cfg(test)]
#[derive(PartialEq, Eq)]
pub(crate) struct RuntimeExportCensus {
    pub generation: u64,
    pub head: Zeroizing<Vec<u8>>,
    metadata: Zeroizing<Vec<u8>>,
    rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
}
#[cfg(test)]
impl FrozenExport {
    pub(crate) fn runtime_fixture_stream_hook(&mut self, hook: RuntimeExportHook) {
        self.reader.fixture_export_hook = Some(hook);
    }
    pub(crate) fn runtime_fixture_census(&mut self) -> Result<RuntimeExportCensus> {
        let head = Zeroizing::new(
            self.reader
                .export_snapshot
                .as_ref()
                .ok_or(WalletError::Artifact)?
                .selected_head
                .clone(),
        );
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.reader.page(cursor.as_ref(), MAX_PAGE_ROWS)?;
            rows.extend(page.rows);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
            if rows.len() > 8192 {
                return Err(WalletError::Limit);
            }
        }
        Ok(RuntimeExportCensus {
            generation: self.generation(),
            head,
            metadata: self.reader.metadata.clone(),
            rows,
        })
    }
}
#[cfg(test)]
pub(crate) fn runtime_fixture_archive_census(
    archive: &Path,
    keyring: &Path,
    context: JointContext,
    wallet: Hash,
    expected_head: &[u8],
) -> Result<RuntimeExportCensus> {
    // First pass is the unchanged production complete archive validator,
    // bound to the independently captured protected head, with NO destination.
    let raw_identity = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
    let identity: x25519::Identity = std::str::from_utf8(&raw_identity)
        .map_err(|_| WalletError::Encryption)?
        .parse()
        .map_err(|_| WalletError::Encryption)?;
    let mut input = open_private_archive(archive)?;
    if input.metadata().map_err(|_| WalletError::Io)?.len() > 64 * 1024 * 1024 {
        return Err(WalletError::Limit);
    }
    let checked =
        checked_restore_archive(&mut input, expected_head, &context, wallet, &identity, None)?;
    let anchor: Anchor = serde_json::from_slice(
        checked
            .anchor
            .strip_prefix(HEAD)
            .ok_or(WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)?;
    input.rewind().map_err(|_| WalletError::Io)?;
    let mut magic = vec![0; JOINT_EXPORT.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| WalletError::Artifact)?;
    let head = Zeroizing::new(read_bounded_bytes(&mut input, 4096)?);
    let n = read_u32(&mut input)?;
    for _ in 0..n {
        let _ = read_hash(&mut input)?;
        let _ = read_bounded_bytes(&mut input, 1024 * 1024)?;
    }
    let mut flag = [0];
    input
        .read_exact(&mut flag)
        .map_err(|_| WalletError::Artifact)?;
    if flag[0] == 1 {
        let hash = read_hash(&mut input)?;
        let mut length = [0; 8];
        input
            .read_exact(&mut length)
            .map_err(|_| WalletError::Artifact)?;
        copy_hashed(
            &mut input,
            &mut std::io::sink(),
            u64::from_le_bytes(length),
            hash,
        )?;
    }
    let _ = read_bounded_bytes(&mut input, 2048)?;
    let mut objects = std::collections::BTreeMap::new();
    loop {
        let hash = read_hash(&mut input)?;
        let length = read_u32(&mut input)? as usize;
        if hash == [0; 32] && length == 0 {
            break;
        }
        if length > MAX_CIPHER || objects.len() > 8192 {
            return Err(WalletError::Limit);
        }
        let mut cipher = vec![0; length];
        input
            .read_exact(&mut cipher)
            .map_err(|_| WalletError::Artifact)?;
        let raw = decode_with_identity(&identity, &cipher, MAX_OBJECT)?;
        let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if envelope.schema != SCHEMA
            || envelope.wallet != wallet
            || envelope.context != anchor.context
            || objects.insert(hash, envelope.object).is_some()
        {
            return Err(WalletError::Artifact);
        }
    }
    let Object::Manifest {
        generation,
        root,
        metadata,
        ..
    } = objects.get(&anchor.manifest).ok_or(WalletError::Artifact)?
    else {
        return Err(WalletError::Artifact);
    };
    let mut rows = Vec::new();
    let mut pending = Vec::new();
    if let Some(root) = root {
        pending.push((root, 0));
    }
    while let Some((reference, depth)) = pending.pop() {
        if depth >= MAX_DEPTH || rows.len() > 8192 {
            return Err(WalletError::Limit);
        }
        match objects.get(&reference.hash).ok_or(WalletError::Artifact)? {
            Object::Leaf { rows: leaf } => {
                validate_leaf(leaf)?;
                for row in leaf {
                    let Object::Record { key, value } =
                        objects.get(&row.record).ok_or(WalletError::Artifact)?
                    else {
                        return Err(WalletError::Artifact);
                    };
                    if key != &row.key {
                        return Err(WalletError::Artifact);
                    }
                    rows.push((key.clone(), Zeroizing::new(value.clone())));
                }
            }
            Object::Branch { children } => {
                for child in children.iter().rev() {
                    pending.push((child, depth + 1));
                }
            }
            _ => return Err(WalletError::Artifact),
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.windows(2).any(|r| r[0].0 == r[1].0)
        || root.as_ref().is_some_and(|r| r.count != rows.len() as u64)
    {
        return Err(WalletError::Artifact);
    }
    Ok(RuntimeExportCensus {
        generation: *generation,
        head,
        metadata: Zeroizing::new(metadata.clone()),
        rows,
    })
}

/// Inactive PNDR DATA-only capture and quarantine validation. No source write,
/// joint head, identity generation, selector replacement or financial authority.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) mod pndr_native {
    use super::*;
    pub(crate) const CAP: u64 = 128 * 1024 * 1024;
    #[cfg(test)]
    std::thread_local! {
        static DEPENDENCY: std::cell::Cell<(u64, Option<Hash>)> = const { std::cell::Cell::new((0, None)) };
    }
    #[cfg(test)]
    pub(crate) struct DependencyPosition(u64);
    #[cfg(test)]
    pub(crate) fn dependency_position() -> Result<DependencyPosition> {
        DEPENDENCY.with(|d| {
            let (sequence, _) = d.get();
            if sequence == u64::MAX {
                Err(WalletError::Artifact)
            } else {
                Ok(DependencyPosition(sequence))
            }
        })
    }
    #[cfg(test)]
    pub(super) fn record_missing_manifest(hash: Hash) {
        DEPENDENCY.with(|d| {
            let (sequence, _) = d.get();
            match sequence.checked_add(1) {
                Some(next) => d.set((next, Some(hash))),
                None => d.set((u64::MAX, None)),
            }
        });
    }
    #[cfg(test)]
    pub(crate) fn missing_manifest_since(before: DependencyPosition) -> Result<Option<Hash>> {
        DEPENDENCY.with(|d| {
            let (sequence, hash) = d.get();
            if sequence == before.0 {
                return Ok(None);
            }
            if sequence == u64::MAX || before.0.checked_add(1) != Some(sequence) {
                return Err(WalletError::Artifact);
            }
            Ok(hash)
        })
    }
    #[cfg(test)]
    pub(crate) fn selected_parent_manifest(store: &mut IndexedStore) -> Result<Option<Hash>> {
        store.check_current()?;
        match store.read_object(store.anchor.manifest)? {
            Object::Manifest {
                generation,
                previous,
                ..
            } if generation == store.anchor.generation => Ok(previous),
            _ => Err(WalletError::Artifact),
        }
    }
    /// DATA-only malformed fixture. Caller first holds a genuinely history-bound
    /// guarded import; no publication or writer capability is returned here.
    #[cfg(test)]
    pub(crate) fn omit_selected_manifest_frame(
        store: &mut IndexedStore,
        archive: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, u64, u64)> {
        let selection = capture_joint(store)?;
        let mut input = std::io::Cursor::new(archive);
        let mut magic = vec![0; JOINT_EXPORT.len()];
        input
            .read_exact(&mut magic)
            .map_err(|_| WalletError::Artifact)?;
        if magic != JOINT_EXPORT
            || read_bounded_bytes(&mut input, 4096)? != *selection.head
            || read_u32(&mut input)? != 3
        {
            return Err(WalletError::Artifact);
        }
        for _ in 0..3 {
            read_hash(&mut input)?;
            read_bounded_bytes(&mut input, 1024 * 1024)?;
        }
        let mut flag = [0];
        input
            .read_exact(&mut flag)
            .map_err(|_| WalletError::Artifact)?;
        match flag[0] {
            0 => (),
            1 => {
                read_hash(&mut input)?;
                let mut length = [0; 8];
                input
                    .read_exact(&mut length)
                    .map_err(|_| WalletError::Artifact)?;
                let length = u64::from_le_bytes(length);
                if length == 0 || length > MAX_LEGACY_CIPHER {
                    return Err(WalletError::Artifact);
                }
                input.set_position(
                    input
                        .position()
                        .checked_add(length)
                        .ok_or(WalletError::Limit)?,
                );
                if input.position() > archive.len() as u64 {
                    return Err(WalletError::Artifact);
                }
            }
            _ => return Err(WalletError::Artifact),
        }
        read_bounded_bytes(&mut input, 2048)?;
        let mut removed = None;
        loop {
            let begin = input.position();
            let hash = read_hash(&mut input)?;
            let length = read_u32(&mut input)? as usize;
            if hash == [0; 32] && length == 0 {
                break;
            }
            if hash == [0; 32] || length == 0 || length > MAX_CIPHER {
                return Err(WalletError::Artifact);
            }
            let mut bytes = Zeroizing::new(vec![0; length]);
            input
                .read_exact(&mut bytes)
                .map_err(|_| WalletError::Artifact)?;
            if digest(&bytes) != hash {
                return Err(WalletError::Artifact);
            }
            if hash == store.anchor.manifest {
                if removed.is_some() {
                    return Err(WalletError::Artifact);
                }
                removed = Some((begin, input.position()));
            }
        }
        if input.position() != archive.len() as u64 {
            return Err(WalletError::Artifact);
        }
        let (begin, end) = removed.ok_or(WalletError::Artifact)?;
        let mut altered =
            Zeroizing::new(Vec::with_capacity(archive.len() - (end - begin) as usize));
        altered.extend_from_slice(&archive[..begin as usize]);
        altered.extend_from_slice(&archive[end as usize..]);
        Ok((altered, begin, end - begin))
    }
    pub(crate) struct Selection {
        pub wallet: Hash,
        pub context: Hash,
        pub generation: u64,
        pub head: Zeroizing<Vec<u8>>,
        pub identity: Zeroizing<Vec<u8>>,
    }
    impl Selection {
        pub(crate) fn same(&self, other: &Self) -> bool {
            self.wallet == other.wallet
                && self.context == other.context
                && self.generation == other.generation
                && self.head == other.head
                && self.identity == other.identity
        }
    }
    pub(crate) fn capture(store: &mut IndexedStore) -> Result<Selection> {
        store.check_current()?;
        if store.joint.is_some()
            || store.coherent_update_pending()
            || store.export_snapshot.is_some()
            || store._lock.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let head = Zeroizing::new(read_private(&store.keyring.join("current-head"), 2048)?);
        if head.as_slice() != encode_anchor(&store.anchor)?.as_slice() {
            return Err(WalletError::JournalRollback);
        }
        let identity = Zeroizing::new(read_private(&store.keyring.join("identity.txt"), 256)?);
        if identity.as_slice() != store.identity.to_string().expose_secret().as_bytes() {
            return Err(WalletError::Encryption);
        }
        store.check_current()?;
        Ok(Selection {
            wallet: store.anchor.wallet,
            context: store.anchor.context,
            generation: store.anchor.generation,
            head,
            identity,
        })
    }
    /// Joint recovery material is captured under the actual owned head. It is
    /// DATA for the owner-authenticated recovery capsule, never a replay seal.
    pub(crate) fn capture_joint(store: &mut IndexedStore) -> Result<Selection> {
        store.check_current()?;
        if store.coherent_update_pending() || store.export_snapshot.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let head = store.joint_head()?;
        let selected = Zeroizing::new(head.selected_head_bytes().map_err(joint_error)?);
        let identity = head
            .with_identity_reader(|file| {
                let mut raw = Zeroizing::new(Vec::new());
                file.take(257)
                    .read_to_end(&mut raw)
                    .map_err(|_| cec_abci::joint_head::Error::Io)?;
                if raw.is_empty() || raw.len() > 256 {
                    return Err(cec_abci::joint_head::Error::Corrupt);
                }
                Ok(raw)
            })
            .map_err(joint_error)?;
        if identity.as_slice() != store.identity.to_string().expose_secret().as_bytes() {
            return Err(WalletError::Encryption);
        }
        let result = Selection {
            wallet: head.wallet_identity().map_err(joint_error)?,
            context: store.anchor.context,
            generation: head.generation().map_err(joint_error)?,
            head: selected,
            identity,
        };
        if result.generation != store.anchor.generation {
            return Err(WalletError::JournalRollback);
        }
        store.check_current()?;
        Ok(result)
    }
    /// New lost-device destination only. No original source path or current
    /// keyring is an input. The maintained two-pass joint grammar and durable
    /// restore journal remain responsible for the complete archive closure.
    pub(crate) fn reconstruct_joint(
        root: &Path,
        archive: &Path,
        selection: &Selection,
        context: JointContext,
    ) -> Result<IndexedStore> {
        require_absent(root)?;
        let parent = root.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        restore_destination(root)?;
        make_dir(root)?;
        sync_dir(parent)?;
        let keyring = root.join("keyring");
        make_dir(&keyring)?;
        let owner = lock(&keyring, true)?;
        OpenedJointHead::initialize_recovery_guard(&keyring).map_err(joint_error)?;
        write_new(&keyring.join("identity.txt"), &selection.identity)?;
        write_new(&keyring.join("current-head"), &selection.head)?;
        sync_dir(&keyring)?;
        sync_dir(root)?;
        drop(owner);
        let mut store = IndexedStore::restore_joint_with_control_inner(
            &root.join("data"),
            &keyring,
            archive,
            context,
            selection.wallet,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(480),
            None,
            true,
        )?;
        if !capture_joint(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(store)
    }
    fn anchor(selection: &Selection) -> Result<Anchor> {
        if selection.head.len() > 2048 || selection.identity.len() > 256 {
            return Err(WalletError::Limit);
        }
        let parsed: Anchor = serde_json::from_slice(
            selection
                .head
                .strip_prefix(HEAD)
                .ok_or(WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        if parsed.schema != SCHEMA
            || parsed.wallet != selection.wallet
            || parsed.context != selection.context
            || parsed.generation != selection.generation
            || encode_anchor(&parsed)?.as_slice() != selection.head.as_slice()
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(parsed)
    }
    // Native grammar and native DTOs, without conversion to a joint envelope.
    // Each pass allocates at most one MAX_CIPHER object, never the archive.
    fn pass(
        input: &mut File,
        selection: &Selection,
        target: Option<(&Path, &MaintenanceBudget)>,
    ) -> Result<(Hash, u64)> {
        let anchor = anchor(selection)?;
        let identity: x25519::Identity = std::str::from_utf8(&selection.identity)
            .map_err(|_| WalletError::Encryption)?
            .parse()
            .map_err(|_| WalletError::Encryption)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let control = (cancel, Instant::now() + std::time::Duration::from_secs(120));
        let mut reader = ArchiveReader {
            file: input,
            hash: Sha256::new(),
            length: 0,
            control: &control,
        };
        let mut magic = [0; EXPORT.len()];
        // The maintained standalone magic has a fixed exact length.
        if magic.len() != EXPORT.len() {
            return Err(WalletError::Artifact);
        }
        reader
            .read_exact(&mut magic)
            .map_err(|_| WalletError::Artifact)?;
        if magic != EXPORT {
            return Err(WalletError::Artifact);
        }
        if read_bounded_bytes(&mut reader, 2048)? != *selection.head {
            return Err(WalletError::JournalRollback);
        }
        let mut requirement = None;
        loop {
            let hash = read_hash(&mut reader)?;
            let length = read_u32(&mut reader)? as usize;
            if hash == [0; 32] && length == 0 {
                break;
            }
            if hash == [0; 32]
                || length == 0
                || length > MAX_CIPHER
                || reader
                    .length
                    .checked_add(length as u64)
                    .is_none_or(|n| n > CAP)
            {
                return Err(WalletError::Limit);
            }
            let mut bytes = Zeroizing::new(vec![0; length]);
            reader
                .read_exact(&mut bytes)
                .map_err(|_| WalletError::Artifact)?;
            if digest(&bytes) != hash {
                return Err(WalletError::Artifact);
            }
            if hash == anchor.manifest {
                if requirement.is_some() {
                    return Err(WalletError::Artifact);
                }
                let raw = decode_with_identity(&identity, &bytes, MAX_OBJECT)?;
                let envelope: Envelope =
                    serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
                if envelope.schema != SCHEMA
                    || envelope.wallet != anchor.wallet
                    || envelope.context != anchor.context
                {
                    return Err(WalletError::JournalRollback);
                }
                let Object::Manifest {
                    generation,
                    previous,
                    metadata,
                    ..
                } = envelope.object
                else {
                    return Err(WalletError::Artifact);
                };
                if generation != anchor.generation || (generation == 0) != previous.is_none() {
                    return Err(WalletError::JournalRollback);
                }
                requirement = Some(crate::wallet_store::maintenance_space_requirement(
                    &metadata,
                )?);
            }
            if let Some((objects, budget)) = target {
                // Duplicate native frames are noncanonical, including identical ones.
                require_absent(&objects.join(hex::encode(hash)))?;
                publish_restore_object_budgeted(
                    objects,
                    hash,
                    &mut std::io::Cursor::new(&bytes),
                    length as u64,
                    budget,
                    None,
                )?;
            }
        }
        let mut tail = [0];
        if reader.read(&mut tail).map_err(|_| WalletError::Artifact)? != 0 || reader.length > CAP {
            return Err(WalletError::Artifact);
        }
        Ok((
            reader.hash.finalize().into(),
            requirement.ok_or(WalletError::Artifact)?,
        ))
    }
    /// The root must be absent. The only writable tree is that new quarantine.
    /// Exact recovered key/head bytes are parser inputs, never a freshness claim.
    pub(crate) fn reconstruct(root: &Path, archive: &Path, selection: &Selection) -> Result<()> {
        require_absent(root)?;
        let parent = root.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        restore_destination(root)?;
        let mut input = open_private_archive(archive)?;
        let original = input.metadata().map_err(|_| WalletError::Io)?;
        if original.len() == 0 || original.len() > CAP {
            return Err(WalletError::Limit);
        }
        let first = pass(&mut input, selection, None)?;
        let dev = fs::metadata(parent).map_err(|_| WalletError::Io)?.dev();
        let budget = MaintenanceBudget {
            requirement: Arc::new(Mutex::new(first.1)),
            protected_devices: [dev, dev],
            control: None,
        };
        {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(root)?;
        }
        let data = root.join("data");
        let keyring = root.join("keyring");
        {
            let _guard = budget.metadata_guard(root)?;
            make_dir(&data)?;
            make_dir(&keyring)?;
        }
        let objects = data.join("objects");
        {
            let _guard = budget.metadata_guard(&data)?;
            make_dir(&objects)?;
        }
        let owner = lock(&keyring, true)?;
        {
            let _guard = budget.metadata_guard(&keyring)?;
            write_new(&keyring.join("identity.txt"), &selection.identity)?;
            write_new(&keyring.join("current-head"), &selection.head)?;
        }
        input.rewind().map_err(|_| WalletError::Io)?;
        if pass(&mut input, selection, Some((&objects, &budget)))? != first {
            return Err(WalletError::JournalRollback);
        }
        let after = input.metadata().map_err(|_| WalletError::Io)?;
        if after.ino() != original.ino()
            || after.dev() != original.dev()
            || after.len() != original.len()
        {
            return Err(WalletError::Artifact);
        }
        sync_dir(&objects)?;
        sync_dir(&data)?;
        sync_dir(&keyring)?;
        sync_dir(root)?;
        drop(owner);
        let mut store = IndexedStore::open(&data, &keyring, selection.context)?;
        store.set_maintenance_space_requirement(first.1)?;
        if !capture(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        store.audit_retained_ancestry()?;
        crate::wallet_store::audit_export_engine(&mut store)?;
        if !capture(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        drop(store);
        Ok(())
    }
    pub(crate) fn ancestry(store: &mut IndexedStore) -> Result<()> {
        store.audit_retained_ancestry()
    }
    pub(crate) fn publication_retention(store: &mut IndexedStore) -> Result<()> {
        store.audit_retained_ancestry_inner(true)
    }
    /// Bind the decrypted candidate's actual manifest edge to the private
    /// descriptor captured by the parent's already owned native head. A valid
    /// unrelated generation chain is not an authorized parent transition.
    pub(crate) fn publication_parent(
        store: &mut IndexedStore,
        source: &RootedPrivateSelection,
        bootstrap: bool,
    ) -> Result<()> {
        store.check_current()?;
        let source_anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: source.wallet,
            context: context_digest(&source.context)?,
            generation: source.generation,
            manifest: source.manifest_cipher_sha,
        };
        if source.wallet != store.anchor.wallet
            || source_anchor.context != store.anchor.context
            || digest(&encode_anchor(&source_anchor)?) != source.rooted_manifest_commitment
            || source.legacy_source_cipher_sha != store.legacy_source
            || store.read_cipher(source.manifest_cipher_sha)?.len() as u64
                != source.manifest_cipher_len
        {
            return Err(WalletError::JournalRollback);
        }
        let Object::Manifest { generation, .. } = store.read_object(source.manifest_cipher_sha)?
        else {
            return Err(WalletError::Artifact);
        };
        if generation != source.generation {
            return Err(WalletError::JournalRollback);
        }
        let Object::Manifest {
            generation,
            previous,
            ..
        } = store.read_object(store.anchor.manifest)?
        else {
            return Err(WalletError::Artifact);
        };
        if bootstrap {
            if store.anchor.manifest != source.manifest_cipher_sha
                || generation != source.generation
            {
                return Err(WalletError::JournalRollback);
            }
        } else if generation != source.generation.checked_add(1).ok_or(WalletError::Limit)?
            || previous != Some(source.manifest_cipher_sha)
        {
            return Err(WalletError::JournalRollback);
        }
        store.check_current()
    }
    pub(crate) fn archive_digest(path: &Path) -> Result<(Hash, u64)> {
        let mut file = open_private_archive(path)?;
        let length = file.metadata().map_err(|_| WalletError::Io)?.len();
        if length == 0 || length > CAP {
            return Err(WalletError::Limit);
        }
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let mut buffer = Zeroizing::new([0; 65536]);
        loop {
            let n = file.read(&mut *buffer).map_err(|_| WalletError::Io)?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or(WalletError::Limit)?;
            if total > CAP {
                return Err(WalletError::Limit);
            }
            hash.update(&buffer[..n]);
        }
        if total != length {
            return Err(WalletError::Artifact);
        }
        Ok((hash.finalize().into(), total))
    }
    pub(crate) fn export_bounded(store: &mut IndexedStore, destination: &Path) -> Result<()> {
        let selected = capture(store)?;
        export_bounded_inner(store, destination, selected, false)
    }
    pub(crate) fn export_joint_bounded(store: &mut IndexedStore, destination: &Path) -> Result<()> {
        let selected = capture_joint(store)?;
        export_bounded_inner(store, destination, selected, true)
    }
    fn export_bounded_inner(
        store: &mut IndexedStore,
        destination: &Path,
        selected: Selection,
        joint: bool,
    ) -> Result<()> {
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        require_absent(destination)?;
        let budget = store.maintenance_budget()?;
        let temporary = parent.join(format!(".pndr-native-{}.partial", random_name()?));
        let marker = parent.join(format!(".pndr-native-seen-{}", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(&marker)?;
            new_file(&temporary)?
        };
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        // On-disk deduplication; no history-sized count-pass collection.
        let mut output = ExportStream::output(
            writer,
            marker.clone(),
            ArchiveExportLimits {
                max_archive_bytes: CAP,
                max_seen_files: CAP / 36,
            },
        );
        if store.stream_export(&mut output)?.is_some() != joint {
            return Err(WalletError::Artifact);
        }
        let writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        drop(writer);
        let current = if joint {
            capture_joint(store)?
        } else {
            capture(store)?
        };
        if !current.same(&selected) {
            return Err(WalletError::JournalRollback);
        }
        {
            let _guard = budget.metadata_guard(parent)?;
            observed_hard_link(&temporary, destination).map_err(|_| WalletError::Io)?;
        }
        sync_dir(parent)?;
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            observed_remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(marker).map_err(|_| WalletError::Io)?;
        Ok(())
    }
}

/// Fixed labels only, at the test executable's existing private-capture boundary.
/// Preserve the typed product result, including the original failure if a later
/// conservative abort also fails. Never format an error payload or private DATA.
pub(crate) fn history_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    if let Err(error) = &result {
        history_failure(stage, error);
    }
    result
}

pub(crate) fn history_failure(stage: &'static str, error: &WalletError) {
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    {
        let class = match error {
            WalletError::History => "HISTORY",
            WalletError::JournalRollback => "JOURNAL",
            WalletError::RecoveryGuarded => "GUARDED",
            WalletError::PersistenceUncertain => "PERSISTENCE",
            WalletError::Limit => "CAPACITY",
            WalletError::Io => "IO",
            WalletError::Permissions => "PERMISSIONS",
            WalletError::Artifact => "ARTIFACT",
            WalletError::NotSynchronized => "NOT_SYNCHRONIZED",
            WalletError::Busy => "BUSY",
            _ => "OTHER",
        };
        eprintln!("S23_HISTORY_STAGE stage={stage} class={class}");
    }
    #[cfg(not(all(test, feature = "pndr-send-candidate")))]
    let _ = (stage, error);
}

pub(crate) struct HistoryTiming {
    stage: &'static str,
    started: std::time::Instant,
}
impl HistoryTiming {
    pub(crate) fn new(stage: &'static str) -> Self {
        Self {
            stage,
            started: std::time::Instant::now(),
        }
    }
}
impl Drop for HistoryTiming {
    fn drop(&mut self) {
        #[cfg(all(test, feature = "pndr-send-candidate"))]
        {
            let now = std::time::Instant::now();
            let deadline = cec_abci::pndr_transport::current_request_deadline();
            eprintln!(
                "S23_HISTORY_BUDGET stage={} elapsed_ms={} scoped={} remaining_ms={}",
                self.stage,
                now.duration_since(self.started).as_millis(),
                deadline.is_some(),
                deadline
                    .map(|end| end.saturating_duration_since(now).as_millis())
                    .unwrap_or(0)
            );
        }
        #[cfg(not(all(test, feature = "pndr-send-candidate")))]
        let _ = (self.stage, self.started);
    }
}

fn history_joint_error(error: cec_abci::joint_head::Error) -> WalletError {
    // The joint error enum has unit variants only; never format private data.
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    eprintln!("S23_HISTORY_JOINT class={error:?}");
    joint_error(error)
}
