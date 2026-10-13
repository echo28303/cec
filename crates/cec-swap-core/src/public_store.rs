//! Public ETH payload v2. Historical local journal/archive formats are unchanged.
//! Observations are bounded deltas; complete audit history remains in the linked
//! encrypted stream. Capacity limits are policy constants, never configuration.
use crate::{Error, Hash, Result, hash, public_policy::PolicyVersion, store::EncryptedJournal};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

pub const DOMAIN: &str = "CEC-ETH-PUBLIC-JOURNAL-v2";
pub const GIB: u64 = 1024 * 1024 * 1024;
pub const MAX_OBSERVATION_CIPHER: usize = 64 * 1024;
pub const MAX_SNAPSHOT_CIPHER: usize = 4 * 1024 * 1024;
pub const MAX_AUDIT: u64 = 131072;
pub const MAX_MANIFEST: u64 = 32 * 1024 * 1024;
pub const MAX_CHUNK: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub observation_bytes: u64,
    pub snapshot_bytes: u64,
    pub native_bytes: u64,
    pub metadata_bytes: u64,
    pub observation_records: u64,
    pub snapshots: u64,
    pub audit_entries: u64,
    pub files: u64,
    pub chunks: u64,
    pub native_heights: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteClass {
    Routine,
    EssentialRecovery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watermark {
    Normal,
    Warning,
    RecoveryOnly,
}
impl Usage {
    pub fn total_bytes(&self) -> Result<u64> {
        self.observation_bytes
            .checked_add(self.snapshot_bytes)
            .and_then(|n| n.checked_add(self.native_bytes))
            .and_then(|n| n.checked_add(self.metadata_bytes))
            .ok_or(Error::Limit)
    }
    pub fn checked_add(self, other: Self) -> Result<Self> {
        macro_rules! add { ($($f:ident),*) => { Ok(Self { $($f: self.$f.checked_add(other.$f).ok_or(Error::Limit)?),* }) }; }
        add!(
            observation_bytes,
            snapshot_bytes,
            native_bytes,
            metadata_bytes,
            observation_records,
            snapshots,
            audit_entries,
            files,
            chunks,
            native_heights
        )
    }
    /// A forecast includes the already retained prefix and describes the
    /// complete projected bundle; it is not added again as unspent growth.
    pub fn projected(self, forecast: Self) -> Self {
        Self {
            observation_bytes: self.observation_bytes.max(forecast.observation_bytes),
            snapshot_bytes: self.snapshot_bytes.max(forecast.snapshot_bytes),
            native_bytes: self.native_bytes.max(forecast.native_bytes),
            metadata_bytes: self.metadata_bytes.max(forecast.metadata_bytes),
            observation_records: self.observation_records.max(forecast.observation_records),
            snapshots: self.snapshots.max(forecast.snapshots),
            audit_entries: self.audit_entries.max(forecast.audit_entries),
            files: self.files.max(forecast.files),
            chunks: self.chunks.max(forecast.chunks),
            native_heights: self.native_heights.max(forecast.native_heights),
        }
    }
    pub fn measured_projection(
        self,
        baseline: Self,
        elapsed_seconds: u64,
        remaining_seconds: u64,
    ) -> Result<Self> {
        if elapsed_seconds == 0 {
            return Err(Error::Observation);
        }
        fn project(current: u64, baseline: u64, elapsed: u64, remaining: u64) -> Result<u64> {
            let delta = current.checked_sub(baseline).ok_or(Error::Rollback)?;
            let future = (u128::from(delta) * u128::from(remaining)).div_ceil(u128::from(elapsed));
            u64::try_from(u128::from(current) + future).map_err(|_| Error::Limit)
        }
        let financial = self
            .snapshots
            .checked_sub(baseline.snapshots)
            .ok_or(Error::Rollback)?;
        let mut periodic = self;
        periodic.snapshot_bytes = baseline.snapshot_bytes;
        periodic.snapshots = baseline.snapshots;
        periodic.audit_entries = periodic
            .audit_entries
            .checked_sub(financial)
            .ok_or(Error::Rollback)?;
        periodic.files = periodic
            .files
            .checked_sub(financial.checked_mul(2).ok_or(Error::Limit)?)
            .ok_or(Error::Rollback)?;
        macro_rules! rate {($($field:ident),*)=>{Self {$($field:project(periodic.$field,baseline.$field,elapsed_seconds,remaining_seconds)?),*}};}
        let mut result = rate!(
            observation_bytes,
            snapshot_bytes,
            native_bytes,
            metadata_bytes,
            observation_records,
            snapshots,
            audit_entries,
            files,
            chunks,
            native_heights
        );
        result.snapshot_bytes = self.snapshot_bytes;
        result.snapshots = self.snapshots;
        result.audit_entries = result
            .audit_entries
            .checked_add(financial)
            .ok_or(Error::Limit)?;
        result.files = result
            .files
            .checked_add(financial.checked_mul(2).ok_or(Error::Limit)?)
            .ok_or(Error::Limit)?;
        Ok(result)
    }
    /// Both live retention and portable export debit every applicable counter.
    pub fn validate(&self, class: WriteClass) -> Result<()> {
        self.validate_for_policy(class, PolicyVersion::V1)
    }
    pub fn validate_for_policy(&self, class: WriteClass, version: PolicyVersion) -> Result<()> {
        let recovery = class == WriteClass::EssentialRecovery;
        let ceilings = [4 * GIB, 2 * GIB, 8 * GIB, 2 * GIB];
        let bytes = [
            self.observation_bytes,
            self.snapshot_bytes,
            self.native_bytes,
            self.metadata_bytes,
        ];
        if bytes.into_iter().zip(ceilings).any(|(n, max)| n > max)
            || self.total_bytes()? > if recovery { 16 * GIB } else { 15 * GIB }
            || self.metadata_bytes > if recovery { 2 * GIB } else { GIB }
            || self.observation_records > if recovery { 65536 } else { 61440 }
            || self.snapshots > if recovery { 384 } else { 256 }
            || self.audit_entries
                > if recovery {
                    MAX_AUDIT
                } else {
                    MAX_AUDIT - 8192
                }
            || self.files
                > if recovery {
                    version.max_files()
                } else {
                    version.routine_files()
                }
            || self.chunks > if recovery { 2048 } else { 1920 }
            || self.native_heights > 65536
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    pub fn admission(&self) -> Result<()> {
        self.admission_for_policy(PolicyVersion::V1)
    }
    pub fn admission_for_policy(&self, version: PolicyVersion) -> Result<()> {
        self.validate_for_policy(WriteClass::Routine, version)?;
        // Watermarks apply to domain byte budgets, excluding the metadata reserve.
        // Explicit count partitions remain independently binding, including the
        // reviewed <=256 admission snapshot forecast (128 additional recovery).
        if self.observation_bytes > 2 * GIB
            || self.snapshot_bytes > GIB
            || self.native_bytes > 4 * GIB
            || self.metadata_bytes > GIB / 2
            || self.total_bytes()? > 15 * GIB / 2
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    pub fn watermark(&self) -> Result<Watermark> {
        self.watermark_for_policy(PolicyVersion::V1)
    }
    pub fn watermark_for_policy(&self, version: PolicyVersion) -> Result<Watermark> {
        self.validate_for_policy(WriteClass::EssentialRecovery, version)?;
        let pairs = [
            (self.observation_bytes, 4 * GIB),
            (self.snapshot_bytes, 2 * GIB),
            (self.native_bytes, 8 * GIB),
            (self.metadata_bytes, GIB),
            (self.total_bytes()?, 15 * GIB),
        ];
        if pairs
            .iter()
            .any(|(n, max)| u128::from(*n) * 100 >= u128::from(*max) * 75)
            || self.observation_records >= 61440
            || self.snapshots >= 256
            || self.audit_entries >= 122880
            || self.files >= version.routine_files()
            || self.chunks >= 1920
            || self.native_heights >= 65536
        {
            return Ok(Watermark::RecoveryOnly);
        }
        if pairs
            .iter()
            .any(|(n, max)| u128::from(*n) * 100 >= u128::from(*max) * 60)
        {
            return Ok(Watermark::Warning);
        }
        Ok(Watermark::Normal)
    }
    pub fn check_disk(&self, directory: &Path) -> Result<()> {
        self.check_disk_for_policy(directory, PolicyVersion::V1)
    }
    pub fn check_disk_for_policy(&self, directory: &Path, version: PolicyVersion) -> Result<()> {
        let path = CString::new(directory.as_os_str().as_bytes()).map_err(|_| Error::Io)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(Error::Io);
        }
        let stat = unsafe { stat.assume_init() };
        let free = (stat.f_bavail as u128) * (stat.f_frsize as u128);
        let need = u128::from(self.total_bytes()?) * 2 + u128::from(4 * GIB);
        // Check the remaining logical envelope independently of byte headroom.
        if free < need || stat.f_favail < version.max_files().saturating_sub(self.files) {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
/// Sealed, process-wide role ownership. Every directory for an EOA shares the
/// same persistent lock inode; relocation cannot create a second signer owner.
#[derive(Clone)]
pub struct RoleLease(std::sync::Arc<RoleLeaseInner>);
struct RoleLeaseInner {
    chain: u64,
    address: [u8; 20],
    _file: std::fs::File,
    anchor: PathBuf,
}
impl RoleLease {
    pub fn acquire(chain: u64, address: [u8; 20]) -> Result<Self> {
        Self::acquire_inner(chain, address, None, true)
    }
    /// Existing-only host ownership for historical inspection. Missing names
    /// refuse without creating a directory, lock or budget anchor.
    pub fn acquire_existing(chain: u64, address: [u8; 20]) -> Result<Self> {
        Self::acquire_inner(chain, address, None, false)
    }
    pub fn acquire_for_role_root(chain: u64, address: [u8; 20], root: &Path) -> Result<Self> {
        Self::acquire_inner(chain, address, Some(root), true)
    }
    fn acquire_inner(
        chain: u64,
        address: [u8; 20],
        role_root: Option<&Path>,
        create: bool,
    ) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if chain != 11155111 || address == [0; 20] {
            return Err(Error::Network);
        }
        let directory = Path::new("/tmp").join(format!("cec-eth-account-ownership-{}", unsafe {
            libc::geteuid()
        }));
        if create {
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(Error::Io),
            }
        }
        let metadata = fs::symlink_metadata(&directory).map_err(|_| Error::Io)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o777 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Permissions);
        }
        let path = directory.join(format!("account-{chain}-{}.lock", hex::encode(address)));
        let anchor = directory.join(format!("account-{chain}-{}.budget", hex::encode(address)));
        #[cfg(feature = "local-fault-tests")]
        if let Some(root) = role_root {
            crate::store::retention_measurement::join_registered_role(root, &path)
                .map_err(|_| Error::Io)?;
            crate::store::retention_measurement::join_registered_role(root, &anchor)
                .map_err(|_| Error::Io)?;
        }
        #[cfg(not(feature = "local-fault-tests"))]
        let _ = role_root;
        #[cfg(feature = "local-fault-tests")]
        let measurement = crate::store::retention_measurement::PathMutation::begin(&[&path])
            .map_err(|_| Error::Io)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| Error::Io)?;
        #[cfg(feature = "local-fault-tests")]
        drop(measurement);
        let metadata = file.metadata().map_err(|_| Error::Io)?;
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o600
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Permissions);
        }
        file.try_lock().map_err(|_| Error::Busy)?;
        Ok(Self(std::sync::Arc::new(RoleLeaseInner {
            chain,
            address,
            _file: file,
            anchor,
        })))
    }
    fn bind_budget(&self, agreement: Hash, policy: Hash, origin: Hash) -> Result<()> {
        use std::io::Read;
        let mut expected = b"CEC-ETH-PUBLIC-ROLE-BUDGET-v1\0".to_vec();
        expected.extend(agreement);
        expected.extend(policy);
        expected.extend(origin);
        match crate::store::open_private(&self.0.anchor) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take((expected.len() + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|_| Error::Io)?;
                if bytes != expected {
                    return Err(Error::Rollback);
                }
            }
            Err(Error::Io) if !self.0.anchor.exists() => {
                crate::store::write_new(&self.0.anchor, &expected)?
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }
    fn lock_inventory(&self) -> Result<RoleAuthorityMember> {
        let path = self.0.anchor.with_extension("lock");
        let named = fs::symlink_metadata(&path).map_err(|_| Error::Io)?;
        let held = self.0._file.metadata().map_err(|_| Error::Io)?;
        if !named.is_file()
            || named.file_type().is_symlink()
            || named.dev() != held.dev()
            || named.ino() != held.ino()
            || named.mode() & 0o777 != 0o600
            || named.uid() != unsafe { libc::geteuid() }
            || named.nlink() != 1
            || named.len() != 0
        {
            return Err(Error::Permissions);
        }
        Ok(RoleAuthorityMember {
            kind: RoleAuthorityKind::Lock,
            path,
            bytes: 0,
            digest: hash(&[]),
        })
    }
    fn budget_binding_bytes(&self, agreement: Hash, policy: Hash, origin: Hash) -> Vec<u8> {
        let mut bytes = b"CEC-ETH-PUBLIC-ROLE-BUDGET-v1\0".to_vec();
        bytes.extend(agreement);
        bytes.extend(policy);
        bytes.extend(origin);
        bytes
    }
    fn prepared_authority_usage(&self, agreement: Hash, policy: Hash) -> Result<Usage> {
        let lock = self.lock_inventory()?;
        match fs::symlink_metadata(&self.0.anchor) {
            Ok(_) => return Err(Error::Rollback),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
        Ok(Usage {
            metadata_bytes: lock
                .bytes
                .checked_add(self.budget_binding_bytes(agreement, policy, [0; 32]).len() as u64)
                .ok_or(Error::Limit)?,
            files: 2,
            ..Usage::default()
        })
    }
    fn authority_inventory(
        &self,
        agreement: Hash,
        policy: Hash,
        origin: Hash,
    ) -> Result<RoleAuthorityInventory> {
        use std::io::Read;
        let lock = self.lock_inventory()?;
        let expected = self.budget_binding_bytes(agreement, policy, origin);
        let file = crate::store::open_private(&self.0.anchor)?;
        let held = file.metadata().map_err(|_| Error::Io)?;
        let named = fs::symlink_metadata(&self.0.anchor).map_err(|_| Error::Io)?;
        if held.nlink() != 1
            || named.dev() != held.dev()
            || named.ino() != held.ino()
            || held.len() != expected.len() as u64
        {
            return Err(Error::Permissions);
        }
        let mut bytes = Vec::new();
        file.take(expected.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        if bytes != expected {
            return Err(Error::Rollback);
        }
        let anchor = RoleAuthorityMember {
            kind: RoleAuthorityKind::BudgetAnchor,
            path: self.0.anchor.clone(),
            bytes: bytes.len() as u64,
            digest: hash(&bytes),
        };
        Ok(RoleAuthorityInventory {
            usage: Usage {
                metadata_bytes: lock.bytes.checked_add(anchor.bytes).ok_or(Error::Limit)?,
                files: 2,
                ..Usage::default()
            },
            members: [lock, anchor],
        })
    }
    pub fn chain(&self) -> u64 {
        self.0.chain
    }
    pub fn address(&self) -> [u8; 20] {
        self.0.address
    }
    pub fn same_owner(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleAuthorityKind {
    Lock,
    BudgetAnchor,
}
pub struct RoleAuthorityMember {
    kind: RoleAuthorityKind,
    path: PathBuf,
    bytes: u64,
    digest: Hash,
}
impl RoleAuthorityMember {
    pub fn kind(&self) -> RoleAuthorityKind {
        self.kind
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn digest(&self) -> Hash {
        self.digest
    }
}
pub struct RoleAuthorityInventory {
    members: [RoleAuthorityMember; 2],
    usage: Usage,
}
impl RoleAuthorityInventory {
    pub fn members(&self) -> &[RoleAuthorityMember; 2] {
        &self.members
    }
    pub fn usage(&self) -> Usage {
        self.usage
    }
}
/// One durable authority for every per-role public journal and retained object.
/// Tickets precede effects. A failed effect retains its conservative debit;
/// neither restart nor export creates fresh capacity. Ledger ciphertext and
/// file counts are themselves debited, using the measured prepared ciphertext.
#[derive(Clone)]
pub struct SharedRoleBudget(std::sync::Arc<std::sync::Mutex<RoleBudget>>);
struct RoleBudget {
    journal: EncryptedJournal,
    root: PathBuf,
    directory: PathBuf,
    keyring: PathBuf,
    role: RoleLease,
    agreement: Hash,
    policy: Hash,
    origin: Hash,
    role_authority: Option<RoleAuthorityAccounting>,
    historical: bool,
    version: PolicyVersion,
    usage: Usage,
    forecast: Usage,
    tickets: std::collections::BTreeMap<(String, u64, Hash), Usage>,
    max_snapshot: u64,
    financial_metadata: std::collections::BTreeMap<u64, u64>,
    forecast_bookkeeping: std::collections::BTreeMap<u64, Usage>,
    last_projection_source: Usage,
    native_census: Option<NativeCensusRecord>,
    native_reservation: Option<NativeCensusRecord>,
    external_reservations: std::collections::BTreeMap<String, Usage>,
    export_jobs: std::collections::BTreeMap<Hash, ExportJobRecord>,
    export_freeze: Option<Hash>,
}
impl RoleBudget {
    fn check_mutation(&self) -> Result<()> {
        self.check_current()?;
        if self.historical || self.export_freeze.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }
    fn check_current(&self) -> Result<()> {
        self.journal.check_current()?;
        if !self.historical {
            if let Some(accounted) = &self.role_authority {
                if self
                    .role
                    .authority_inventory(self.agreement, self.policy, self.origin)?
                    .usage()
                    != accounted.allocation
                {
                    return Err(Error::Rollback);
                }
            }
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetRecord {
    // Fresh corrected v1.1 only. Earlier unmarked candidate histories remain
    // bound to their old readers; they are never reinterpreted or upgraded.
    #[serde(
        default,
        deserialize_with = "present_accounting_revision",
        skip_serializing_if = "Option::is_none"
    )]
    accounting_revision: Option<u16>,
    #[serde(
        default,
        deserialize_with = "present_reservation",
        skip_serializing_if = "Option::is_none"
    )]
    role_authority: Option<RoleAuthorityAccounting>,
    domain: String,
    chain: u64,
    address: [u8; 20],
    agreement: Hash,
    policy: Hash,
    forecast: Usage,
    ticket: Option<AllocationTicket>,
    // Omitted by every earlier ledger writer; absent fields retain v1 semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_census: Option<NativeCensusRecord>,
    // Authenticated predicted floor; never a measured physical census.
    #[serde(
        default,
        deserialize_with = "present_reservation",
        skip_serializing_if = "Option::is_none"
    )]
    native_reservation: Option<NativeCensusRecord>,
    #[serde(
        default,
        deserialize_with = "present_reservation",
        skip_serializing_if = "Option::is_none"
    )]
    external_reservation: Option<ExternalReservationRecord>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleAuthorityAccounting {
    revision: u16,
    allocation: Usage,
}
/// Sealed historical replay keeps recorded accounting and never lends writer
/// authority or creates a missing host budget anchor.
pub struct HistoricalRoleBudget {
    inner: SharedRoleBudget,
}
impl HistoricalRoleBudget {
    pub fn usage(&self) -> Result<Usage> {
        self.inner.usage()
    }
    pub fn forecast(&self) -> Result<Usage> {
        self.inner.forecast()
    }
    pub fn authenticated_origin(&self) -> Result<Hash> {
        self.inner.authenticated_origin()
    }
    pub fn head(&self) -> Result<(u64, Hash)> {
        self.inner.head()
    }
    pub fn role_authority_inventory(&self) -> Result<RoleAuthorityInventory> {
        self.inner.role_authority_inventory()
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalReservationRecord {
    member: String,
    high_water: Usage,
    class: WriteClass,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocationTicket {
    member: String,
    sequence: u64,
    digest: Hash,
    allocation: Usage,
    class: WriteClass,
}
/// Mutable native state is measured under its original native writer lease.
/// These domain labels classify physical files, not immutable hash tickets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeCensusDomain {
    Native,
    Metadata,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCensusRoot {
    pub member: String,
    pub domain: NativeCensusDomain,
}
/// Complete physical file census. Paths name roots relative to the original
/// role directory; per-root values are (files, bytes), excluding nested roots.
/// Hard-link aliases consume separate file/byte quota, while their inode count
/// remains available as a diagnostic. Caller holds the native writer lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveNativeCensus {
    pub usage: Usage,
    pub roots: Vec<NativeCensusRoot>,
    pub domains: std::collections::BTreeMap<String, (u64, u64)>,
    pub unique_file_inodes: u64,
}
pub fn measure_live_native_census(
    role_root: &Path,
    roots: &[NativeCensusRoot],
    verified_height: u64,
) -> Result<LiveNativeCensus> {
    use std::collections::{BTreeMap, BTreeSet};
    fn census_metadata(path: &Path, boundary: bool) -> Result<fs::Metadata> {
        let metadata = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
        if metadata.file_type().is_symlink()
            || (!metadata.is_dir() && !metadata.is_file())
            || metadata.uid() != unsafe { libc::geteuid() }
            || (boundary && metadata.mode() & 0o077 != 0)
            || (metadata.is_dir() && metadata.mode() & 0o002 != 0)
            || (metadata.is_file() && metadata.mode() & 0o022 != 0)
        {
            return Err(Error::Permissions);
        }
        Ok(metadata)
    }
    // Reject symlink ancestors before resolving a relocatable role directory.
    for ancestor in role_root.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if fs::symlink_metadata(ancestor)
            .map_err(|_| Error::Io)?
            .file_type()
            .is_symlink()
        {
            return Err(Error::Permissions);
        }
    }
    let role_root = role_root.canonicalize().map_err(|_| Error::Io)?;
    if !census_metadata(&role_root, true)?.is_dir() {
        return Err(Error::Permissions);
    }
    let roots = normalize_census_roots(roots)?;
    let mut domains: BTreeMap<_, _> = roots
        .iter()
        .map(|root| (root.member.clone(), (0u64, 0u64)))
        .collect();
    let mut stack = Vec::new();
    for root in &roots {
        let mut path = role_root.clone();
        for component in Path::new(&root.member).components() {
            path.push(component);
            census_metadata(&path, false)?;
        }
        if !census_metadata(&path, true)?.is_dir() {
            return Err(Error::Permissions);
        }
        stack.push(path);
    }
    let mut seen = BTreeSet::new();
    let mut inodes = BTreeSet::new();
    let mut usage = Usage {
        native_heights: verified_height,
        ..Usage::default()
    };
    while let Some(path) = stack.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let metadata = census_metadata(&path, false)?;
        if metadata.is_dir() {
            for child in fs::read_dir(&path).map_err(|_| Error::Io)? {
                stack.push(child.map_err(|_| Error::Io)?.path());
            }
            continue;
        }
        let member = path
            .strip_prefix(&role_root)
            .map_err(|_| Error::Permissions)?
            .to_str()
            .ok_or(Error::Permissions)?;
        if !valid_member(member) {
            return Err(Error::Permissions);
        }
        let owner = roots
            .iter()
            .filter(|root| {
                member == root.member
                    || member
                        .strip_prefix(&root.member)
                        .is_some_and(|tail| tail.starts_with('/'))
            })
            .max_by_key(|root| root.member.len())
            .ok_or(Error::Permissions)?;
        // Opening without following links also verifies the private file after
        // the directory walk. A changed physical identity is not a valid sample.
        let current = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| Error::Io)?
            .metadata()
            .map_err(|_| Error::Io)?;
        if (current.dev(), current.ino(), current.len())
            != (metadata.dev(), metadata.ino(), metadata.len())
            || !current.is_file()
            || current.uid() != unsafe { libc::geteuid() }
            || current.mode() & 0o022 != 0
        {
            return Err(Error::Rollback);
        }
        inodes.insert((metadata.dev(), metadata.ino()));
        let bytes = match owner.domain {
            NativeCensusDomain::Native => &mut usage.native_bytes,
            NativeCensusDomain::Metadata => &mut usage.metadata_bytes,
        };
        *bytes = bytes.checked_add(metadata.len()).ok_or(Error::Limit)?;
        usage.files = usage.files.checked_add(1).ok_or(Error::Limit)?;
        let totals = domains.get_mut(&owner.member).ok_or(Error::Persistence)?;
        totals.0 = totals.0.checked_add(1).ok_or(Error::Limit)?;
        totals.1 = totals.1.checked_add(metadata.len()).ok_or(Error::Limit)?;
    }
    Ok(LiveNativeCensus {
        usage,
        roots,
        domains,
        unique_file_inodes: u64::try_from(inodes.len()).map_err(|_| Error::Limit)?,
    })
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeCensusRecord {
    binding: Hash,
    roots: Vec<NativeCensusRoot>,
    high_water: Usage,
    class: WriteClass,
}
fn validate_census_usage(usage: Usage) -> Result<()> {
    if usage.observation_bytes != 0
        || usage.snapshot_bytes != 0
        || usage.observation_records != 0
        || usage.snapshots != 0
        || usage.audit_entries != 0
        || usage.chunks != 0
    {
        return Err(Error::Limit);
    }
    usage.total_bytes()?;
    Ok(())
}
fn projection_source(usage: Usage, bookkeeping: Usage) -> Result<Usage> {
    Ok(Usage {
        metadata_bytes: usage
            .metadata_bytes
            .checked_sub(bookkeeping.metadata_bytes)
            .ok_or(Error::Rollback)?,
        files: usage
            .files
            .checked_sub(bookkeeping.files)
            .ok_or(Error::Rollback)?,
        ..usage
    })
}
fn native_coverage(
    census: Option<&NativeCensusRecord>,
    reservation: Option<&NativeCensusRecord>,
) -> Result<Option<NativeCensusRecord>> {
    match (census, reservation) {
        (Some(c), Some(r)) => {
            if c.binding != r.binding || c.roots != r.roots {
                return Err(Error::Rollback);
            }
            Ok(Some(NativeCensusRecord {
                high_water: c.high_water.projected(r.high_water),
                ..c.clone()
            }))
        }
        (Some(c), None) => Ok(Some(c.clone())),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(Error::Rollback),
    }
}
fn census_domain(member: &str, roots: &[NativeCensusRoot]) -> Option<NativeCensusDomain> {
    roots
        .iter()
        .filter(|r| {
            member == r.member
                || member
                    .strip_prefix(&r.member)
                    .is_some_and(|tail| tail.starts_with('/'))
        })
        .max_by_key(|r| r.member.len())
        .map(|r| r.domain)
}
fn normalize_census_roots(roots: &[NativeCensusRoot]) -> Result<Vec<NativeCensusRoot>> {
    if roots.is_empty() || roots.len() > 128 {
        return Err(Error::Limit);
    }
    let mut sorted = roots.to_vec();
    sorted.sort_by(|a, b| a.member.cmp(&b.member));
    for root in &sorted {
        if !valid_member(&root.member) {
            return Err(Error::Permissions);
        }
    }
    for pair in sorted.windows(2) {
        if pair[0].member == pair[1].member && pair[0].domain != pair[1].domain {
            return Err(Error::Terms);
        }
    }
    sorted.dedup();
    Ok(sorted)
}
fn census_registered(
    tickets: &std::collections::BTreeMap<(String, u64, Hash), Usage>,
    roots: &[NativeCensusRoot],
) -> Result<Usage> {
    let mut covered = Usage::default();
    for ((member, seq, _), allocation) in tickets {
        if *seq != 0 {
            continue;
        }
        if let Some(domain) = census_domain(member, roots) {
            validate_census_usage(*allocation)?;
            if (domain == NativeCensusDomain::Native && allocation.metadata_bytes != 0)
                || (domain == NativeCensusDomain::Metadata
                    && (allocation.native_bytes != 0 || allocation.native_heights != 0))
            {
                return Err(Error::Terms);
            }
            covered = covered.checked_add(*allocation)?;
        }
    }
    Ok(covered)
}
fn census_delta(old: Usage, new: Usage, registered: Usage) -> Usage {
    Usage {
        native_bytes: new.native_bytes.max(registered.native_bytes)
            - old.native_bytes.max(registered.native_bytes),
        metadata_bytes: new.metadata_bytes.max(registered.metadata_bytes)
            - old.metadata_bytes.max(registered.metadata_bytes),
        files: new.files.max(registered.files) - old.files.max(registered.files),
        native_heights: new.native_heights.max(registered.native_heights)
            - old.native_heights.max(registered.native_heights),
        ..Usage::default()
    }
}
fn validate_external_usage(usage: Usage) -> Result<()> {
    if usage
        != (Usage {
            metadata_bytes: usage.metadata_bytes,
            files: usage.files,
            ..Usage::default()
        })
    {
        return Err(Error::Terms);
    }
    Ok(())
}
fn external_registered(
    tickets: &std::collections::BTreeMap<(String, u64, Hash), Usage>,
    member: &str,
) -> Result<Usage> {
    tickets
        .iter()
        .filter(|((m, seq, _), _)| m == member && *seq == 0)
        .try_fold(Usage::default(), |total, (_, allocation)| {
            validate_external_usage(*allocation)?;
            total.checked_add(*allocation)
        })
}
fn public_ticket_debit(
    census: Option<&NativeCensusRecord>,
    tickets: &std::collections::BTreeMap<(String, u64, Hash), Usage>,
    reservations: &std::collections::BTreeMap<String, Usage>,
    member: &str,
    sequence: u64,
    allocation: Usage,
) -> Result<Usage> {
    if sequence == 0 {
        if let Some(floor) = reservations.get(member) {
            validate_external_usage(allocation)?;
            let registered = external_registered(tickets, member)?;
            return Ok(census_delta(
                registered.projected(*floor),
                registered.checked_add(allocation)?.projected(*floor),
                Usage::default(),
            ));
        }
    }
    census_ticket_debit(census, tickets, member, sequence, allocation)
}
fn census_ticket_debit(
    census: Option<&NativeCensusRecord>,
    tickets: &std::collections::BTreeMap<(String, u64, Hash), Usage>,
    member: &str,
    sequence: u64,
    allocation: Usage,
) -> Result<Usage> {
    let Some(census) = census else {
        return Ok(allocation);
    };
    if sequence != 0 || census_domain(member, &census.roots).is_none() {
        return Ok(allocation);
    }
    validate_census_usage(allocation)?;
    let domain = census_domain(member, &census.roots).ok_or(Error::Terms)?;
    if (domain == NativeCensusDomain::Native && allocation.metadata_bytes != 0)
        || (domain == NativeCensusDomain::Metadata
            && (allocation.native_bytes != 0 || allocation.native_heights != 0))
    {
        return Err(Error::Terms);
    }
    let registered = census_registered(tickets, &census.roots)?;
    let high = census.high_water;
    Ok(Usage {
        native_bytes: allocation
            .native_bytes
            .saturating_sub(high.native_bytes.saturating_sub(registered.native_bytes)),
        metadata_bytes: allocation.metadata_bytes.saturating_sub(
            high.metadata_bytes
                .saturating_sub(registered.metadata_bytes),
        ),
        files: allocation
            .files
            .saturating_sub(high.files.saturating_sub(registered.files)),
        native_heights: allocation.native_heights.saturating_sub(
            high.native_heights
                .saturating_sub(registered.native_heights),
        ),
        ..Usage::default()
    })
}
/// The quota AGE/head replacement precedes dependent publication. Validate
/// their distinct simultaneous peaks; do not add sequential head temporaries or
/// persist a successful temporary as retained usage. Failed AGE ciphertext is
/// counted by inspect_orphans; uncertain retained keyring temps fail closed.
fn validate_quota_publication_peak(
    prior: Usage,
    retained: Usage,
    cipher_bytes: usize,
    dependent_head: bool,
    forecast: Usage,
    class: WriteClass,
    version: PolicyVersion,
    root: &Path,
) -> Result<()> {
    validate_quota_publication_peak_with_staging(
        prior,
        retained,
        cipher_bytes,
        dependent_head,
        forecast,
        class,
        version,
        root,
        Usage::default(),
    )
}
fn validate_staging_usage(staging: Usage) -> Result<()> {
    if staging
        != (Usage {
            observation_bytes: staging.observation_bytes,
            snapshot_bytes: staging.snapshot_bytes,
            native_bytes: staging.native_bytes,
            metadata_bytes: staging.metadata_bytes,
            files: staging.files,
            ..Usage::default()
        })
    {
        return Err(Error::Terms);
    }
    staging.total_bytes()?;
    Ok(())
}
fn validate_quota_publication_peak_with_staging(
    prior: Usage,
    retained: Usage,
    cipher_bytes: usize,
    dependent_head: bool,
    forecast: Usage,
    class: WriteClass,
    version: PolicyVersion,
    root: &Path,
    staging: Usage,
) -> Result<()> {
    validate_staging_usage(staging)?;
    if version != PolicyVersion::V1_1 && staging != Usage::default() {
        return Err(Error::Terms);
    }
    let peak = if version == PolicyVersion::V1_1 {
        let head = Usage {
            metadata_bytes: crate::store::JOURNAL_HEAD_BYTES,
            files: 1,
            ..Usage::default()
        };
        let quota_phase = prior
            .checked_add(Usage {
                metadata_bytes: u64::try_from(cipher_bytes).map_err(|_| Error::Limit)?,
                files: 1,
                ..Usage::default()
            })?
            .checked_add(head)?;
        let dependent_phase = if dependent_head {
            retained.checked_add(head)?
        } else {
            retained
        };
        quota_phase.projected(dependent_phase)
    } else {
        retained
    };
    let peak = peak.checked_add(staging)?;
    peak.validate_for_policy(class, version)?;
    peak.projected(forecast)
        .check_disk_for_policy(root, version)
}
const BUDGET_DOMAIN: &str = "CEC-ETH-PUBLIC-BUDGET-v1";
const COMPACT_NATIVE_MAGIC: &[u8] = b"CEC-ETH-PUBLIC-NATIVE-RESERVATION\0";
const COMPACT_NATIVE_LEN: usize = COMPACT_NATIVE_MAGIC.len() + 2 + 3 * 32 + 4 * 8 + 1;
fn compact_context(
    chain: u64,
    address: [u8; 20],
    agreement: Hash,
    policy: Hash,
    origin: Hash,
) -> Hash {
    let mut bytes = b"CEC-ETH-PUBLIC-NATIVE-RESERVATION-CONTEXT-v1\0".to_vec();
    bytes.extend(chain.to_be_bytes());
    bytes.extend(address);
    bytes.extend(agreement);
    bytes.extend(policy);
    bytes.extend(origin);
    hash(&bytes)
}
fn compact_census_digest(census: &NativeCensusRecord) -> Result<Hash> {
    let mut bytes = b"CEC-ETH-PUBLIC-NATIVE-RESERVATION-CENSUS-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(census).map_err(|_| Error::Limit)?);
    Ok(hash(&bytes))
}
fn compact_forecast_digest(forecast: Usage) -> Result<Hash> {
    let mut bytes = b"CEC-ETH-PUBLIC-NATIVE-RESERVATION-FORECAST-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(&forecast).map_err(|_| Error::Limit)?);
    Ok(hash(&bytes))
}
fn encode_compact_native(
    chain: u64,
    address: [u8; 20],
    agreement: Hash,
    policy: Hash,
    origin: Hash,
    census: &NativeCensusRecord,
    forecast: Usage,
    reservation: &NativeCensusRecord,
) -> Result<Zeroizing<Vec<u8>>> {
    if PolicyVersion::from_digest(policy)? != PolicyVersion::V1_1 || origin == [0; 32] {
        return Err(Error::Rollback);
    }
    validate_census_usage(reservation.high_water)?;
    if census.binding != reservation.binding || census.roots != reservation.roots {
        return Err(Error::Rollback);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(COMPACT_NATIVE_LEN));
    bytes.extend(COMPACT_NATIVE_MAGIC);
    bytes.extend(1u16.to_be_bytes());
    bytes.extend(compact_context(chain, address, agreement, policy, origin));
    bytes.extend(compact_census_digest(census)?);
    bytes.extend(compact_forecast_digest(forecast)?);
    for value in [
        reservation.high_water.native_bytes,
        reservation.high_water.metadata_bytes,
        reservation.high_water.files,
        reservation.high_water.native_heights,
    ] {
        bytes.extend(value.to_be_bytes());
    }
    bytes.push(match reservation.class {
        WriteClass::Routine => 0,
        WriteClass::EssentialRecovery => 1,
    });
    Ok(bytes)
}
fn decode_compact_native(
    bytes: &[u8],
    chain: u64,
    address: [u8; 20],
    agreement: Hash,
    policy: Hash,
    origin: Hash,
    census: &NativeCensusRecord,
    forecast: Usage,
) -> Result<NativeCensusRecord> {
    if PolicyVersion::from_digest(policy)? != PolicyVersion::V1_1
        || origin == [0; 32]
        || bytes.len() != COMPACT_NATIVE_LEN
        || !bytes.starts_with(COMPACT_NATIVE_MAGIC)
    {
        return Err(Error::Rollback);
    }
    let mut offset = COMPACT_NATIVE_MAGIC.len();
    let revision = u16::from_be_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .map_err(|_| Error::Rollback)?,
    );
    offset += 2;
    if revision != 1 {
        return Err(Error::Rollback);
    }
    for expected in [
        compact_context(chain, address, agreement, policy, origin),
        compact_census_digest(census)?,
        compact_forecast_digest(forecast)?,
    ] {
        if bytes[offset..offset + 32] != expected {
            return Err(Error::Rollback);
        }
        offset += 32;
    }
    let mut values = [0u64; 4];
    for value in &mut values {
        *value = u64::from_be_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| Error::Rollback)?,
        );
        offset += 8;
    }
    let class = match bytes[offset] {
        0 => WriteClass::Routine,
        1 => WriteClass::EssentialRecovery,
        _ => return Err(Error::Rollback),
    };
    let high_water = Usage {
        native_bytes: values[0],
        metadata_bytes: values[1],
        files: values[2],
        native_heights: values[3],
        ..Usage::default()
    };
    validate_census_usage(high_water)?;
    Ok(NativeCensusRecord {
        binding: census.binding,
        roots: census.roots.clone(),
        high_water,
        class,
    })
}
/// Live named export outputs, separate from logical members inside an archive.
/// Every alias consumes a file and its own domain bytes. No monetary facts are
/// added by making another representation of an already authenticated prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum ExportOutputKind {
    NativeArchive,
    NativePartial,
    NativeSeenMarkers,
    NativeCensusDiagnostic,
    WrappingIdentity,
    CodecChunks,
    Manifest,
    CodecCompletion,
    OuterCompletion,
}
#[derive(Clone)]
pub struct ExportJobNamespaces {
    output: PathBuf,
    capture: PathBuf,
    keyring: PathBuf,
}
// No creation or canonicalization through a symlink. Only the nearest existing
// ancestor must be private; mount/host ancestors are checked for symlinks too.
fn export_private_ancestor(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(Error::Permissions);
    }
    let mut nearest = None;
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err(Error::Permissions);
                }
                if nearest.is_none() {
                    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
                        return Err(Error::Permissions);
                    }
                    nearest = Some(ancestor.to_path_buf());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
    }
    nearest.ok_or(Error::Permissions)
}
// Accounted future outputs still require actual currently free inodes.
// Seven covers the finite five typed directories and simultaneous quota AGE /
// head temporary, conservatively on every destination filesystem.
fn export_inode_peak(output_files: u64) -> Result<u64> {
    output_files.checked_add(7).ok_or(Error::Limit)
}
fn validate_export_inode_capacity(available: u64, required: u64) -> Result<()> {
    if available < required {
        return Err(Error::Limit);
    }
    Ok(())
}
fn check_export_inodes(parent: &Path, required: u64) -> Result<()> {
    let cpath = CString::new(parent.as_os_str().as_bytes()).map_err(|_| Error::Io)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(Error::Io);
    }
    let available = unsafe { stat.assume_init() }.f_favail;
    validate_export_inode_capacity(available, required)
}
fn export_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Error::Permissions),
        Err(_) => Err(Error::Io),
    }
}
fn export_usage_valid(usage: Usage) -> Result<()> {
    if usage.observation_records != 0
        || usage.snapshots != 0
        || usage.audit_entries != 0
        || usage.native_heights != 0
        || usage.files == 0
        || usage.chunks > usage.files
    {
        return Err(Error::Limit);
    }
    usage.validate_for_policy(WriteClass::EssentialRecovery, PolicyVersion::V1_1)
}
impl ExportJobNamespaces {
    pub fn new(output_root: &Path, capture_root: &Path, keyring_root: &Path) -> Result<Self> {
        for root in [output_root, capture_root, keyring_root] {
            export_private_ancestor(root)?;
            let parent = root.parent().ok_or(Error::Permissions)?;
            if export_private_ancestor(parent)? != parent {
                return Err(Error::Permissions);
            }
            export_absent(root)?;
        }
        let roots = [output_root, capture_root, keyring_root];
        for (index, root) in roots.iter().enumerate() {
            for other in roots.iter().skip(index + 1) {
                if root.starts_with(other) || other.starts_with(root) {
                    return Err(Error::Permissions);
                }
            }
        }
        Ok(Self {
            output: output_root.into(),
            capture: capture_root.into(),
            keyring: keyring_root.into(),
        })
    }
    fn digest(&self) -> Result<Hash> {
        Ok(hash(
            &serde_json::to_vec(&(
                "CEC-ETH-PUBLIC-EXPORT-NAMESPACES-v1",
                &self.output,
                &self.capture,
                &self.keyring,
            ))
            .map_err(|_| Error::Limit)?,
        ))
    }
    fn codec(&self) -> PathBuf {
        self.output.join("v4")
    }
}
#[derive(Clone)]
pub struct ExportOutputGroup {
    kind: ExportOutputKind,
    path: PathBuf,
    bound: Usage,
}
impl ExportOutputGroup {
    pub fn new(kind: ExportOutputKind, path: &Path, bound: Usage) -> Result<Self> {
        export_private_ancestor(path.parent().ok_or(Error::Permissions)?)?;
        export_absent(path)?;
        export_usage_valid(bound)?;
        match kind {
            ExportOutputKind::NativeArchive | ExportOutputKind::NativePartial => {
                if bound.files != 1
                    || bound.native_bytes == 0
                    || bound.total_bytes()? != bound.native_bytes
                    || bound.chunks != 0
                {
                    return Err(Error::Limit);
                }
            }
            ExportOutputKind::NativeSeenMarkers => {
                if bound.total_bytes()? != 0 || bound.chunks != 0 {
                    return Err(Error::Limit);
                }
            }
            ExportOutputKind::CodecChunks => {
                if bound.chunks != bound.files
                    || bound.chunks > 2048
                    || bound.total_bytes()?
                        > bound.files.checked_mul(MAX_CHUNK).ok_or(Error::Limit)?
                {
                    return Err(Error::Limit);
                }
            }
            _ => {
                if bound.files != 1
                    || bound.chunks != 0
                    || bound.total_bytes()? != bound.metadata_bytes
                {
                    return Err(Error::Limit);
                }
            }
        }
        Ok(Self {
            kind,
            path: path.into(),
            bound,
        })
    }
}
#[derive(Clone)]
pub struct ExportJobPlan {
    job_id: Hash,
    source_binding: Hash,
    expected_head: (u64, Hash),
    namespaces: ExportJobNamespaces,
    groups: Vec<ExportOutputGroup>,
}
fn export_hex(name: &str, size: usize) -> bool {
    name.len() == size
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl ExportJobPlan {
    pub fn new(
        job_id: Hash,
        source_binding: Hash,
        expected_budget_head: (u64, Hash),
        namespaces: ExportJobNamespaces,
        mut groups: Vec<ExportOutputGroup>,
    ) -> Result<Self> {
        if job_id == [0; 32]
            || source_binding == [0; 32]
            || expected_budget_head.0 == 0
            || expected_budget_head.1 == [0; 32]
            || groups.len() > 9
        {
            return Err(Error::Terms);
        }
        groups.sort_by_key(|g| g.kind);
        let mut kinds = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        for group in &groups {
            if !kinds.insert(group.kind) || !paths.insert(group.path.clone()) {
                return Err(Error::Terms);
            }
            let expected = match group.kind {
                ExportOutputKind::NativeArchive => namespaces.capture.join("native.age"),
                ExportOutputKind::NativeCensusDiagnostic => {
                    namespaces.capture.join("native-live-census.json")
                }
                ExportOutputKind::WrappingIdentity => namespaces.keyring.join("identity.txt"),
                ExportOutputKind::CodecChunks => namespaces.codec(),
                ExportOutputKind::Manifest => namespaces.codec().join("manifest.age"),
                ExportOutputKind::CodecCompletion => namespaces.codec().join("complete.json"),
                ExportOutputKind::OuterCompletion => namespaces.output.join("complete.json"),
                ExportOutputKind::NativePartial | ExportOutputKind::NativeSeenMarkers => {
                    let name = group
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .ok_or(Error::Permissions)?;
                    let token = match group.kind {
                        ExportOutputKind::NativePartial => name
                            .strip_prefix(".llwr-export-")
                            .and_then(|s| s.strip_suffix(".partial")),
                        _ => name.strip_prefix(".llwr-export-seen-"),
                    }
                    .ok_or(Error::Permissions)?;
                    if !export_hex(token, 32) {
                        return Err(Error::Permissions);
                    }
                    namespaces.capture.join(name)
                }
            };
            if group.path != expected {
                return Err(Error::Permissions);
            }
        }
        for required in [
            ExportOutputKind::WrappingIdentity,
            ExportOutputKind::CodecChunks,
            ExportOutputKind::Manifest,
            ExportOutputKind::CodecCompletion,
            ExportOutputKind::OuterCompletion,
        ] {
            if !kinds.contains(&required) {
                return Err(Error::Terms);
            }
        }
        let native = kinds.contains(&ExportOutputKind::NativeArchive);
        if kinds.contains(&ExportOutputKind::NativePartial) != native
            || kinds.contains(&ExportOutputKind::NativeSeenMarkers) && !native
            || kinds.contains(&ExportOutputKind::NativeCensusDiagnostic) && !native
        {
            return Err(Error::Terms);
        }
        if native {
            let a = groups
                .iter()
                .find(|g| g.kind == ExportOutputKind::NativeArchive)
                .ok_or(Error::Terms)?;
            let b = groups
                .iter()
                .find(|g| g.kind == ExportOutputKind::NativePartial)
                .ok_or(Error::Terms)?;
            if a.bound != b.bound {
                return Err(Error::Terms);
            }
        }
        let plan = Self {
            job_id,
            source_binding,
            expected_head: expected_budget_head,
            namespaces,
            groups,
        };
        export_usage_valid(plan.output_usage()?)?;
        Ok(plan)
    }
    pub fn digest(&self) -> Result<Hash> {
        let inventory: Vec<_> = self
            .groups
            .iter()
            .map(|g| (g.kind, &g.path, g.bound))
            .collect();
        Ok(hash(
            &serde_json::to_vec(&(
                "CEC-ETH-PUBLIC-EXPORT-PLAN-v1",
                self.job_id,
                self.source_binding,
                self.expected_head,
                self.namespaces.digest()?,
                inventory,
            ))
            .map_err(|_| Error::Limit)?,
        ))
    }
    pub fn output_usage(&self) -> Result<Usage> {
        self.groups
            .iter()
            .try_fold(Usage::default(), |usage, g| usage.checked_add(g.bound))
    }
    fn native_groups(&self) -> impl Iterator<Item = &ExportOutputGroup> {
        self.groups.iter().filter(|g| {
            matches!(
                g.kind,
                ExportOutputKind::NativeArchive
                    | ExportOutputKind::NativePartial
                    | ExportOutputKind::NativeSeenMarkers
            )
        })
    }
    fn native_inventory_commitment(&self) -> Result<Hash> {
        let inventory: Vec<_> = self
            .native_groups()
            .map(|g| (g.kind, &g.path, g.bound))
            .collect();
        if inventory.len() < 2 {
            return Err(Error::Terms);
        }
        Ok(hash(
            &serde_json::to_vec(&(
                "CEC-ETH-PUBLIC-EXPORT-NATIVE-INVENTORY-v1",
                self.namespaces.digest()?,
                inventory,
            ))
            .map_err(|_| Error::Limit)?,
        ))
    }
}
const EXPORT_JOB_MAGIC: &[u8] = b"CEC-ETH-PUBLIC-EXPORT-JOB\0";
const EXPORT_JOB_LEN: usize = EXPORT_JOB_MAGIC.len() + 2 + 7 * 32 + 8 + 6 * 8;
#[derive(Clone)]
struct ExportJobRecord {
    context: Hash,
    previous: (u64, Hash),
    job: Hash,
    plan: Hash,
    source: Hash,
    namespace: Hash,
    forecast: Hash,
    output: Usage,
}
impl ExportJobRecord {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        export_usage_valid(self.output)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(EXPORT_JOB_LEN));
        bytes.extend(EXPORT_JOB_MAGIC);
        bytes.extend(1u16.to_be_bytes());
        for value in [
            self.context,
            self.previous.1,
            self.job,
            self.plan,
            self.source,
            self.namespace,
            self.forecast,
        ] {
            bytes.extend(value);
        }
        bytes.extend(self.previous.0.to_be_bytes());
        for value in [
            self.output.observation_bytes,
            self.output.snapshot_bytes,
            self.output.native_bytes,
            self.output.metadata_bytes,
            self.output.files,
            self.output.chunks,
        ] {
            bytes.extend(value.to_be_bytes());
        }
        Ok(bytes)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EXPORT_JOB_LEN || !bytes.starts_with(EXPORT_JOB_MAGIC) {
            return Err(Error::Rollback);
        }
        let mut offset = EXPORT_JOB_MAGIC.len();
        if bytes[offset..offset + 2] != 1u16.to_be_bytes() {
            return Err(Error::Rollback);
        }
        offset += 2;
        let mut hashes = [[0u8; 32]; 7];
        for value in &mut hashes {
            value.copy_from_slice(&bytes[offset..offset + 32]);
            offset += 32;
            if *value == [0; 32] {
                return Err(Error::Rollback);
            }
        }
        let sequence = u64::from_be_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| Error::Rollback)?,
        );
        offset += 8;
        let mut counters = [0u64; 6];
        for value in &mut counters {
            *value = u64::from_be_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| Error::Rollback)?,
            );
            offset += 8;
        }
        let output = Usage {
            observation_bytes: counters[0],
            snapshot_bytes: counters[1],
            native_bytes: counters[2],
            metadata_bytes: counters[3],
            files: counters[4],
            chunks: counters[5],
            ..Usage::default()
        };
        export_usage_valid(output)?;
        Ok(Self {
            context: hashes[0],
            previous: (sequence, hashes[1]),
            job: hashes[2],
            plan: hashes[3],
            source: hashes[4],
            namespace: hashes[5],
            forecast: hashes[6],
            output,
        })
    }
}
/// One future quota member in the portable source selection. This is a bound,
/// not a padding allocation: the ledger still debits its actual prepared AGE.
pub struct ExportJobRecordBound {
    max_cipher: u64,
}
impl ExportJobRecordBound {
    pub fn max_cipher_bytes(&self) -> u64 {
        self.max_cipher
    }
    pub fn filename_bytes(&self) -> u64 {
        68
    }
    pub fn archive_usage(&self) -> Usage {
        Usage {
            metadata_bytes: self.max_cipher,
            files: 1,
            ..Usage::default()
        }
    }
}
pub fn export_job_record_bound() -> Result<ExportJobRecordBound> {
    #[derive(Serialize)]
    struct EntryBound {
        domain: &'static str,
        sequence: u64,
        previous: Hash,
        payload: Vec<u8>,
    }
    let entry = EntryBound {
        domain: BUDGET_DOMAIN,
        sequence: u64::MAX,
        previous: [255; 32],
        payload: vec![255; EXPORT_JOB_LEN],
    };
    let plaintext = serde_json::to_vec(&entry).map_err(|_| Error::Limit)?.len() as u64;
    if plaintext > crate::store::MAX_PLAINTEXT as u64 {
        return Err(Error::Limit);
    }
    // age 0.12.1 + age-core 0.12.0: single X25519 stanza 98B,
    // magic22 + bounded GREASE190 + MAC48 + nonce16 = 374B prefix.
    // STREAM emits at least one 16B tag and one per <=65536B payload.
    let tags = plaintext
        .div_ceil(65536)
        .max(1)
        .checked_mul(16)
        .ok_or(Error::Limit)?;
    Ok(ExportJobRecordBound {
        max_cipher: plaintext
            .checked_add(tags)
            .and_then(|n| n.checked_add(374))
            .ok_or(Error::Limit)?,
    })
}
#[derive(Clone)]
pub struct ExportJobAuthority(std::sync::Arc<ExportJobAuthorityInner>);
struct ExportJobAuthorityInner {
    budget: SharedRoleBudget,
    plan: ExportJobPlan,
    head: (u64, Hash),
    consumed: std::sync::Mutex<ExportConsumption>,
}
#[derive(Default)]
struct ExportConsumption {
    named: std::collections::BTreeMap<PathBuf, Usage>,
    markers: u64,
    native_mode: u8, // 1 exact names, 2 typed producer aggregate, never both
    native_group: Usage,
}
impl Drop for ExportJobAuthorityInner {
    fn drop(&mut self) {
        // Drop releases a capture freeze, never any durable byte/file debit.
        if let Ok(mut budget) = self.budget.0.lock() {
            if budget.export_freeze == Some(self.plan.job_id) {
                budget.export_freeze = None;
            }
        }
    }
}
impl ExportJobAuthority {
    pub fn source_head(&self) -> (u64, Hash) {
        self.0.head
    }
    pub fn check_captured_source(&self, head: (u64, Hash)) -> Result<()> {
        let inner = self.0.budget.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        if head != self.0.head
            || (inner.journal.sequence(), inner.journal.head()) != head
            || inner.export_freeze != Some(self.0.plan.job_id)
        {
            return Err(Error::Rollback);
        }
        Ok(())
    }
    pub fn native_inventory_commitment(&self) -> Result<Hash> {
        self.0.plan.native_inventory_commitment()
    }
    /// Aggregate adapter for the opaque native producer, whose own fixed plan
    /// proves the exact partial/final/seen namespace. This is not path telemetry.
    pub fn authorize_native_group(
        &self,
        inventory: Hash,
        absolute_alias_and_marker_usage: Usage,
    ) -> Result<()> {
        self.check_captured_source(self.0.head)?;
        if inventory != self.native_inventory_commitment()? {
            return Err(Error::Terms);
        }
        if absolute_alias_and_marker_usage != Usage::default() {
            export_usage_valid(absolute_alias_and_marker_usage)?;
        }
        if absolute_alias_and_marker_usage.total_bytes()?
            != absolute_alias_and_marker_usage.native_bytes
            || absolute_alias_and_marker_usage.chunks != 0
        {
            return Err(Error::Limit);
        }
        let bound = self
            .0
            .plan
            .native_groups()
            .try_fold(Usage::default(), |u, g| u.checked_add(g.bound))?;
        if absolute_alias_and_marker_usage.projected(bound) != bound {
            return Err(Error::Limit);
        }
        let mut used = self.0.consumed.lock().map_err(|_| Error::Persistence)?;
        if used.native_mode == 1 {
            return Err(Error::Terms);
        }
        let next = used.native_group.projected(absolute_alias_and_marker_usage);
        if next.projected(bound) != bound {
            return Err(Error::Limit);
        }
        self.output_disk_check(&self.0.plan.namespaces.capture)?;
        used.native_mode = 2;
        used.native_group = next;
        Ok(())
    }
    fn output_disk_check(&self, path: &Path) -> Result<()> {
        let parent = export_private_ancestor(path)?;
        let budget = self.0.budget.0.lock().map_err(|_| Error::Persistence)?;
        // Check each actual destination filesystem, not only the source root.
        budget
            .usage
            .projected(budget.forecast)
            .check_disk_for_policy(&parent, budget.version)
    }
    pub fn authorize_directory(&self, path: &Path) -> Result<()> {
        self.check_captured_source(self.0.head)?;
        let ns = &self.0.plan.namespaces;
        if ![&ns.output, &ns.capture, &ns.keyring, &ns.codec()]
            .iter()
            .any(|p| p.as_path() == path)
            && !self
                .0
                .plan
                .groups
                .iter()
                .any(|g| g.kind == ExportOutputKind::NativeSeenMarkers && g.path == path)
        {
            return Err(Error::Permissions);
        }
        self.output_disk_check(path.parent().ok_or(Error::Permissions)?)?;
        // Directories do not masquerade as regular Usage.files. Their small
        // finite inode peak is checked separately before creation.
        let parent = export_private_ancestor(path.parent().ok_or(Error::Permissions)?)?;
        let cpath = CString::new(parent.as_os_str().as_bytes()).map_err(|_| Error::Io)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(Error::Io);
        }
        if unsafe { stat.assume_init() }.f_favail < 5 {
            return Err(Error::Limit);
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.is_dir()
                || meta.file_type().is_symlink()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o777 != 0o700
            {
                return Err(Error::Permissions);
            }
        }
        Ok(())
    }
    pub fn authorize_output(&self, path: &Path, absolute_named_usage: Usage) -> Result<()> {
        self.check_captured_source(self.0.head)?;
        export_usage_valid(absolute_named_usage)?;
        if absolute_named_usage.files != 1 {
            return Err(Error::Limit);
        }
        let mut marker = false;
        let group = self
            .0
            .plan
            .groups
            .iter()
            .find(|g| {
                if g.kind == ExportOutputKind::CodecChunks {
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        return false;
                    };
                    let Some(number) = name
                        .strip_prefix("chunk-")
                        .and_then(|n| n.strip_suffix(".age"))
                    else {
                        return false;
                    };
                    number.len() == 4
                        && number.bytes().all(|b| b.is_ascii_digit())
                        && number.parse::<u64>().is_ok_and(|n| n < g.bound.chunks)
                        && path.parent() == Some(g.path.as_path())
                } else if g.kind == ExportOutputKind::NativeSeenMarkers {
                    let valid = path.parent() == Some(g.path.as_path())
                        && path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| export_hex(n, 64));
                    if valid {
                        marker = true;
                    }
                    valid
                } else {
                    g.path == path
                }
            })
            .ok_or(Error::Permissions)?;
        if group.kind == ExportOutputKind::CodecChunks {
            if absolute_named_usage.chunks != 1 || absolute_named_usage.total_bytes()? > MAX_CHUNK {
                return Err(Error::Limit);
            }
        } else if absolute_named_usage.chunks != 0 {
            return Err(Error::Limit);
        }
        if marker {
            if absolute_named_usage.total_bytes()? != 0 {
                return Err(Error::Limit);
            }
            export_absent(path)?;
        }
        // No symlink/name-type substitution after planning. Existing files can
        // be the exact growing partial/codec member, never an arbitrary target.
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                let links = if matches!(
                    group.kind,
                    ExportOutputKind::NativeArchive | ExportOutputKind::NativePartial
                ) {
                    2
                } else {
                    1
                };
                if !meta.is_file()
                    || meta.file_type().is_symlink()
                    || meta.uid() != unsafe { libc::geteuid() }
                    || meta.mode() & 0o777 != 0o600
                    || meta.nlink() > links
                    || meta.len() > absolute_named_usage.total_bytes()?
                {
                    return Err(Error::Permissions);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
        self.output_disk_check(path.parent().ok_or(Error::Permissions)?)?;
        let mut used = self.0.consumed.lock().map_err(|_| Error::Persistence)?;
        let native = matches!(
            group.kind,
            ExportOutputKind::NativeArchive
                | ExportOutputKind::NativePartial
                | ExportOutputKind::NativeSeenMarkers
        );
        if native && used.native_mode == 2 {
            return Err(Error::Terms);
        }
        if marker {
            let count = used.markers.checked_add(1).ok_or(Error::Limit)?;
            if count > group.bound.files {
                return Err(Error::Limit);
            }
            // Every create-new attempt costs a slot; failure never refunds it.
            used.markers = count;
        } else {
            let old = used.named.get(path).copied().unwrap_or_default();
            let next = old.projected(absolute_named_usage);
            let mut aggregate = Usage::default();
            for (name, value) in &used.named {
                let belongs = if group.kind == ExportOutputKind::CodecChunks {
                    name.parent() == Some(group.path.as_path())
                } else {
                    name == &group.path
                };
                if belongs && name != path {
                    aggregate = aggregate.checked_add(*value)?;
                }
            }
            aggregate = aggregate.checked_add(next)?;
            if aggregate.projected(group.bound) != group.bound {
                return Err(Error::Limit);
            }
            used.named.insert(path.into(), next);
        }
        if native {
            used.native_mode = 1;
        }
        Ok(())
    }
}

// Absent fields preserve historical bytes. A present reservation must be its
// concrete record: explicit null cannot turn a new field into old forecast-only
// accounting and thereby widen the legacy deny-unknown-fields acceptance set.
fn present_reservation<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
fn present_accounting_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u16>, D::Error> {
    u16::deserialize(deserializer).map(Some)
}
fn accounting_revision(version: PolicyVersion) -> Option<u16> {
    match version {
        PolicyVersion::V1 => None,
        PolicyVersion::V1_1 => Some(1),
    }
}
fn create_accounted_journal(
    version: PolicyVersion,
    directory: &Path,
    keyring: &Path,
    initial: &[u8],
    domain: &str,
    mut preflight: impl FnMut(u64, &[u8], u64) -> Result<()>,
) -> Result<EncryptedJournal> {
    match version {
        PolicyVersion::V1 => {
            EncryptedJournal::create_domain(directory, keyring, initial, domain, |seq, cipher| {
                preflight(seq, cipher, 0)
            })
        }
        PolicyVersion::V1_1 => EncryptedJournal::create_domain_accounted(
            directory, keyring, initial, domain, preflight,
        ),
    }
}
fn open_accounted_journal(
    version: PolicyVersion,
    directory: &Path,
    keyring: &Path,
    domain: &str,
    mut visit: impl FnMut(u64, &[u8], usize, Hash, u64) -> Result<()>,
) -> Result<EncryptedJournal> {
    match version {
        PolicyVersion::V1 => {
            EncryptedJournal::open_replay(directory, keyring, domain, |seq, raw, cipher, digest| {
                visit(seq, raw, cipher, digest, 0)
            })
        }
        PolicyVersion::V1_1 => {
            EncryptedJournal::open_replay_accounted(directory, keyring, domain, visit)
        }
    }
}
impl SharedRoleBudget {
    /// Clones share one locked ledger authority; independently opened handles
    /// must never be substituted for the original signing/recovery budget.
    pub fn same_budget(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn create(
        role_root: &Path,
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        forecast: Usage,
        role: RoleLease,
        agreement: Hash,
    ) -> Result<Self> {
        let version = PolicyVersion::from_digest(policy)?;
        if agreement == [0; 32] {
            return Err(Error::Terms);
        }
        forecast.admission_for_policy(version)?;
        let root = role_root.canonicalize().map_err(|_| Error::Io)?;
        if !directory
            .parent()
            .ok_or(Error::Io)?
            .canonicalize()
            .map_err(|_| Error::Io)?
            .starts_with(&root)
        {
            return Err(Error::Permissions);
        }
        forecast.check_disk_for_policy(&root, version)?;
        let role_authority = if version == PolicyVersion::V1_1 {
            Some(RoleAuthorityAccounting {
                revision: 1,
                allocation: role.prepared_authority_usage(agreement, policy)?,
            })
        } else {
            None
        };
        let record = BudgetRecord {
            accounting_revision: accounting_revision(version),
            role_authority: role_authority.clone(),
            domain: BUDGET_DOMAIN.into(),
            chain: role.chain(),
            address: role.address(),
            agreement,
            policy,
            forecast,
            ticket: None,
            native_census: None,
            native_reservation: None,
            external_reservation: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let mut usage = Usage {
            files: 3,
            ..Usage::default()
        }
        .checked_add(
            role_authority
                .as_ref()
                .map_or(Usage::default(), |r| r.allocation),
        )?;
        let mut companions = 0;
        let journal = create_accounted_journal(
            version,
            directory,
            keyring,
            &raw,
            BUDGET_DOMAIN,
            |_, cipher, companion_bytes| {
                companions = companion_bytes;
                usage = usage.checked_add(Usage {
                    metadata_bytes: (cipher.len() as u64)
                        .checked_add(companions)
                        .ok_or(Error::Limit)?,
                    files: 1,
                    ..Usage::default()
                })?;
                usage.validate_for_policy(WriteClass::Routine, version)?;
                usage
                    .projected(forecast)
                    .check_disk_for_policy(&root, version)
            },
        )?;
        let origin = journal.head();
        role.bind_budget(agreement, policy, origin)?;
        if let Some(accounted) = &role_authority {
            if role.authority_inventory(agreement, policy, origin)?.usage() != accounted.allocation
            {
                return Err(Error::Rollback);
            }
        }
        let static_metadata = companions
            .checked_add(
                role_authority
                    .as_ref()
                    .map_or(0, |r| r.allocation.metadata_bytes),
            )
            .ok_or(Error::Limit)?;
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(
            RoleBudget {
                journal,
                root,
                directory: directory.into(),
                keyring: keyring.into(),
                role,
                agreement,
                policy,
                origin,
                role_authority,
                historical: false,
                version,
                usage,
                forecast,
                tickets: Default::default(),
                max_snapshot: 0,
                financial_metadata: std::collections::BTreeMap::from([(0, 0)]),
                forecast_bookkeeping: std::collections::BTreeMap::from([
                    (0, Usage::default()),
                    (
                        usage.files,
                        Usage {
                            metadata_bytes: usage
                                .metadata_bytes
                                .checked_sub(static_metadata)
                                .ok_or(Error::Rollback)?,
                            files: 1,
                            ..Usage::default()
                        },
                    ),
                ]),
                last_projection_source: projection_source(
                    usage,
                    Usage {
                        metadata_bytes: usage
                            .metadata_bytes
                            .checked_sub(static_metadata)
                            .ok_or(Error::Rollback)?,
                        files: 1,
                        ..Usage::default()
                    },
                )?,
                native_census: None,
                native_reservation: None,
                external_reservations: Default::default(),
                export_jobs: Default::default(),
                export_freeze: None,
            },
        ))))
    }
    pub fn open(
        role_root: &Path,
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        role: RoleLease,
        agreement: Hash,
    ) -> Result<Self> {
        Self::open_inner(
            role_root, directory, keyring, policy, role, agreement, false,
        )
    }
    pub fn open_historical_reader(
        role_root: &Path,
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        role: RoleLease,
        agreement: Hash,
    ) -> Result<HistoricalRoleBudget> {
        Ok(HistoricalRoleBudget {
            inner: Self::open_inner(role_root, directory, keyring, policy, role, agreement, true)?,
        })
    }
    fn open_inner(
        role_root: &Path,
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        role: RoleLease,
        agreement: Hash,
        historical: bool,
    ) -> Result<Self> {
        let version = PolicyVersion::from_digest(policy)?;
        if agreement == [0; 32] {
            return Err(Error::Terms);
        }
        let root = role_root.canonicalize().map_err(|_| Error::Io)?;
        if !directory
            .canonicalize()
            .map_err(|_| Error::Io)?
            .starts_with(&root)
        {
            return Err(Error::Permissions);
        }
        let mut usage = Usage {
            files: 3,
            ..Usage::default()
        };
        let mut forecast: Option<Usage> = None;
        let mut tickets = std::collections::BTreeMap::new();
        let mut origin = [0; 32];
        let mut max_snapshot = 0u64;
        let mut financial_metadata = std::collections::BTreeMap::from([(0u64, 0u64)]);
        let mut forecast_bookkeeping = std::collections::BTreeMap::from([(0, Usage::default())]);
        let mut last_projection_source = Usage::default();
        let mut native_census: Option<NativeCensusRecord> = None;
        let mut native_reservation: Option<NativeCensusRecord> = None;
        let mut role_authority: Option<RoleAuthorityAccounting> = None;
        let mut external_reservations = std::collections::BTreeMap::new();
        let mut export_jobs: std::collections::BTreeMap<Hash, ExportJobRecord> = Default::default();
        let mut previous_digest = [0; 32];
        let journal = open_accounted_journal(
            version,
            directory,
            keyring,
            BUDGET_DOMAIN,
            |seq, raw, cipher, digest, companions| {
                if seq == 1 {
                    origin = digest;
                }
                if raw.starts_with(EXPORT_JOB_MAGIC) {
                    if seq == 1 || version != PolicyVersion::V1_1 || role_authority.is_none() {
                        return Err(Error::Rollback);
                    }
                    let record = ExportJobRecord::decode(raw)?;
                    if record.context
                        != compact_context(role.chain(), role.address(), agreement, policy, origin)
                        || record.previous
                            != (seq.checked_sub(1).ok_or(Error::Rollback)?, previous_digest)
                        || record.forecast
                            != compact_forecast_digest(forecast.ok_or(Error::Rollback)?)?
                        || export_jobs.contains_key(&record.job)
                        || export_jobs
                            .values()
                            .any(|job| job.namespace == record.namespace)
                        || cipher as u64 > export_job_record_bound()?.max_cipher_bytes()
                    {
                        return Err(Error::Rollback);
                    }
                    usage = usage.checked_add(record.output)?.checked_add(Usage {
                        metadata_bytes: cipher as u64,
                        files: 1,
                        ..Usage::default()
                    })?;
                    usage.validate_for_policy(WriteClass::EssentialRecovery, version)?;
                    export_jobs.insert(record.job, record);
                    previous_digest = digest;
                    return Ok(());
                }
                let record: BudgetRecord = if raw.starts_with(COMPACT_NATIVE_MAGIC) {
                    if seq == 1 || version != PolicyVersion::V1_1 || role_authority.is_none() {
                        return Err(Error::Rollback);
                    }
                    let inherited = forecast.ok_or(Error::Rollback)?;
                    let reservation = decode_compact_native(
                        raw,
                        role.chain(),
                        role.address(),
                        agreement,
                        policy,
                        origin,
                        native_census.as_ref().ok_or(Error::Rollback)?,
                        inherited,
                    )?;
                    BudgetRecord {
                        accounting_revision: accounting_revision(version),
                        role_authority: None,
                        domain: BUDGET_DOMAIN.into(),
                        chain: role.chain(),
                        address: role.address(),
                        agreement,
                        policy,
                        forecast: inherited,
                        ticket: None,
                        native_census: None,
                        native_reservation: Some(reservation),
                        external_reservation: None,
                    }
                } else {
                    serde_json::from_slice(raw).map_err(|_| Error::Rollback)?
                };
                if record.accounting_revision != accounting_revision(version)
                    || record.domain != BUDGET_DOMAIN
                    || record.policy != policy
                    || record.chain != role.chain()
                    || record.address != role.address()
                    || record.agreement != agreement
                {
                    return Err(Error::Rollback);
                }
                if seq == 1 {
                    if version == PolicyVersion::V1 && record.role_authority.is_some()
                        || version == PolicyVersion::V1_1
                            && !historical
                            && record.role_authority.is_none()
                    {
                        return Err(Error::Rollback);
                    }
                    if let Some(accounted) = &record.role_authority {
                        let lock = role.lock_inventory()?;
                        let expected = Usage {
                            metadata_bytes: lock
                                .bytes
                                .checked_add(
                                    role.budget_binding_bytes(agreement, policy, origin).len()
                                        as u64,
                                )
                                .ok_or(Error::Limit)?,
                            files: 2,
                            ..Usage::default()
                        };
                        if version != PolicyVersion::V1_1
                            || accounted.revision != 1
                            || accounted.allocation != expected
                        {
                            return Err(Error::Rollback);
                        }
                        usage = usage.checked_add(accounted.allocation)?;
                    }
                    role_authority = record.role_authority.clone();
                    usage = usage.checked_add(Usage {
                        metadata_bytes: companions,
                        ..Usage::default()
                    })?;
                    record.forecast.admission_for_policy(version)?;
                } else {
                    if record.role_authority.is_some() {
                        return Err(Error::Rollback);
                    }
                    record.forecast.total_bytes()?;
                }
                if let Some(f) = forecast {
                    if f.projected(record.forecast) != record.forecast {
                        return Err(Error::Rollback);
                    }
                }
                forecast = Some(record.forecast);
                let mut debit = Usage {
                    metadata_bytes: cipher as u64,
                    files: 1,
                    ..Usage::default()
                };
                let forecast_only = record.ticket.is_none()
                    && record.native_census.is_none()
                    && record.native_reservation.is_none()
                    && record.external_reservation.is_none();
                if usize::from(record.ticket.is_some())
                    + usize::from(record.native_census.is_some())
                    + usize::from(record.native_reservation.is_some())
                    + usize::from(record.external_reservation.is_some())
                    > 1
                {
                    return Err(Error::Rollback);
                }
                let class = if let Some(ticket) = record.ticket {
                    if seq == 1 || !valid_member(&ticket.member) {
                        return Err(Error::Rollback);
                    }
                    debit = debit.checked_add(public_ticket_debit(
                        native_coverage(native_census.as_ref(), native_reservation.as_ref())?
                            .as_ref(),
                        &tickets,
                        &external_reservations,
                        &ticket.member,
                        ticket.sequence,
                        ticket.allocation,
                    )?)?;
                    if ticket.allocation.snapshots > 0 {
                        max_snapshot = max_snapshot.max(ticket.allocation.snapshot_bytes);
                        let total = financial_metadata
                            .last_key_value()
                            .ok_or(Error::Rollback)?
                            .1
                            .checked_add(cipher as u64)
                            .ok_or(Error::Limit)?;
                        let count = usage
                            .snapshots
                            .checked_add(ticket.allocation.snapshots)
                            .ok_or(Error::Limit)?;
                        financial_metadata.insert(count, total);
                    }
                    if ticket.sequence == 0
                        && measure_object(
                            &root.join(&ticket.member),
                            ticket.allocation.total_bytes()?,
                        )? != ticket.digest
                    {
                        return Err(Error::Rollback);
                    }
                    if tickets
                        .insert(
                            (ticket.member, ticket.sequence, ticket.digest),
                            ticket.allocation,
                        )
                        .is_some()
                    {
                        return Err(Error::Rollback);
                    }
                    ticket.class
                } else if let Some(census) = record.native_census {
                    if seq == 1
                        || census.binding == [0; 32]
                        || normalize_census_roots(&census.roots)? != census.roots
                    {
                        return Err(Error::Rollback);
                    }
                    validate_census_usage(census.high_water)?;
                    if external_reservations
                        .keys()
                        .any(|m| census_domain(m, &census.roots).is_some())
                    {
                        return Err(Error::Rollback);
                    }
                    let old = if let Some(previous) = &native_census {
                        if previous.binding != census.binding
                            || previous.roots != census.roots
                            || previous.high_water.projected(census.high_water) != census.high_water
                        {
                            return Err(Error::Rollback);
                        }
                        previous.high_water
                    } else {
                        Usage::default()
                    };
                    let registered = census_registered(&tickets, &census.roots)?;
                    let reservation = native_reservation
                        .as_ref()
                        .map_or(Usage::default(), |r| r.high_water);
                    if let Some(r) = &native_reservation {
                        if r.binding != census.binding || r.roots != census.roots {
                            return Err(Error::Rollback);
                        }
                    }
                    debit = debit.checked_add(census_delta(
                        old.projected(reservation),
                        census.high_water.projected(reservation),
                        registered,
                    ))?;
                    let class = census.class;
                    native_census = Some(census);
                    class
                } else if let Some(reservation) = record.native_reservation {
                    if seq == 1 || version != PolicyVersion::V1_1 {
                        return Err(Error::Rollback);
                    }
                    validate_census_usage(reservation.high_water)?;
                    let census = native_census.as_ref().ok_or(Error::Rollback)?;
                    if reservation.binding != census.binding || reservation.roots != census.roots {
                        return Err(Error::Rollback);
                    }
                    let old = native_reservation.as_ref().map_or(census.high_water, |r| {
                        r.high_water.projected(census.high_water)
                    });
                    if old.projected(reservation.high_water) != reservation.high_water {
                        return Err(Error::Rollback);
                    }
                    let registered = census_registered(&tickets, &reservation.roots)?;
                    debit =
                        debit.checked_add(census_delta(old, reservation.high_water, registered))?;
                    let class = reservation.class;
                    native_reservation = Some(reservation);
                    class
                } else if let Some(reservation) = record.external_reservation {
                    if seq == 1
                        || version != PolicyVersion::V1_1
                        || !valid_member(&reservation.member)
                        || native_census
                            .as_ref()
                            .is_some_and(|c| census_domain(&reservation.member, &c.roots).is_some())
                    {
                        return Err(Error::Rollback);
                    }
                    validate_external_usage(reservation.high_water)?;
                    // A reservation authenticates capacity, not the dependent file's
                    // existence. Immutable seq0 tickets still verify exact bytes above.
                    let registered = external_registered(&tickets, &reservation.member)?;
                    let old = external_reservations
                        .get(&reservation.member)
                        .copied()
                        .unwrap_or_default()
                        .projected(registered);
                    if old.projected(reservation.high_water) != reservation.high_water {
                        return Err(Error::Rollback);
                    }
                    debit = debit.checked_add(census_delta(
                        old,
                        reservation.high_water,
                        Usage::default(),
                    ))?;
                    let class = reservation.class;
                    external_reservations.insert(reservation.member, reservation.high_water);
                    class
                } else {
                    if seq == 1 {
                        WriteClass::Routine
                    } else {
                        WriteClass::EssentialRecovery
                    }
                };
                usage = usage.checked_add(debit)?;
                if forecast_only {
                    let cumulative = forecast_bookkeeping
                        .last_key_value()
                        .ok_or(Error::Rollback)?
                        .1
                        .checked_add(Usage {
                            metadata_bytes: cipher as u64,
                            files: 1,
                            ..Usage::default()
                        })?;
                    last_projection_source = projection_source(usage, cumulative)?;
                    forecast_bookkeeping.insert(usage.files, cumulative);
                }
                usage.validate_for_policy(class, version)?;
                previous_digest = digest;
                Ok(())
            },
        )?;
        journal.inspect_orphans(|_, cipher| {
            usage = usage.checked_add(Usage {
                metadata_bytes: cipher as u64,
                files: 1,
                ..Usage::default()
            })?;
            usage.validate_for_policy(WriteClass::EssentialRecovery, version)
        })?;
        if !historical {
            role.bind_budget(agreement, policy, origin)?;
            if let Some(accounted) = &role_authority {
                if role.authority_inventory(agreement, policy, origin)?.usage()
                    != accounted.allocation
                {
                    return Err(Error::Rollback);
                }
            }
        }
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(
            RoleBudget {
                journal,
                root,
                directory: directory.into(),
                keyring: keyring.into(),
                role,
                agreement,
                policy,
                origin,
                role_authority,
                historical,
                version,
                usage,
                forecast: forecast.ok_or(Error::Rollback)?,
                tickets,
                max_snapshot,
                financial_metadata,
                forecast_bookkeeping,
                last_projection_source,
                native_census,
                native_reservation,
                external_reservations,
                export_jobs,
                export_freeze: None,
            },
        ))))
    }
    fn member(&self, directory: &Path) -> Result<String> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        let path = directory.canonicalize().map_err(|_| Error::Io)?;
        let relative = path
            .strip_prefix(&inner.root)
            .map_err(|_| Error::Permissions)?;
        let name = relative.to_str().ok_or(Error::Permissions)?;
        if !valid_member(name) {
            return Err(Error::Permissions);
        }
        Ok(name.into())
    }
    fn charge(
        &self,
        member: &str,
        sequence: u64,
        digest: Hash,
        allocation: Usage,
        class: WriteClass,
    ) -> Result<()> {
        self.charge_with_staging(
            member,
            sequence,
            digest,
            allocation,
            class,
            Usage::default(),
        )
    }
    fn charge_with_staging(
        &self,
        member: &str,
        sequence: u64,
        digest: Hash,
        allocation: Usage,
        class: WriteClass,
        staging: Usage,
    ) -> Result<()> {
        validate_staging_usage(staging)?;
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        if inner.version != PolicyVersion::V1_1 && staging != Usage::default() {
            return Err(Error::Terms);
        }
        if !valid_member(member)
            || inner
                .tickets
                .contains_key(&(member.into(), sequence, digest))
        {
            return Err(Error::Cas);
        }
        if class == WriteClass::Routine
            && inner.usage.watermark_for_policy(inner.version)? == Watermark::RecoveryOnly
        {
            return Err(Error::Limit);
        }
        let record = BudgetRecord {
            accounting_revision: accounting_revision(inner.version),
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast: inner.forecast,
            ticket: Some(AllocationTicket {
                member: member.into(),
                sequence,
                digest,
                allocation,
                class,
            }),
            native_census: None,
            native_reservation: None,
            external_reservation: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let allocation_debit = public_ticket_debit(
            native_coverage(
                inner.native_census.as_ref(),
                inner.native_reservation.as_ref(),
            )?
            .as_ref(),
            &inner.tickets,
            &inner.external_reservations,
            member,
            sequence,
            allocation,
        )?;
        let prior = inner.usage;
        let forecast = inner.forecast;
        let version = inner.version;
        let root = inner.root.clone();
        let sequence_now = inner.journal.sequence();
        let mut next = prior;
        let ledger_bytes = inner
            .journal
            .append_checked(sequence_now, &raw, |_, cipher| {
                next = prior.checked_add(allocation_debit)?.checked_add(Usage {
                    metadata_bytes: cipher.len() as u64,
                    files: 1,
                    ..Usage::default()
                })?;
                validate_quota_publication_peak_with_staging(
                    prior,
                    next,
                    cipher.len(),
                    sequence != 0,
                    forecast,
                    class,
                    version,
                    &root,
                    staging,
                )
            })?;
        if allocation.snapshots > 0 {
            inner.max_snapshot = inner.max_snapshot.max(allocation.snapshot_bytes);
            let total = inner
                .financial_metadata
                .last_key_value()
                .ok_or(Error::Rollback)?
                .1
                .checked_add(ledger_bytes as u64)
                .ok_or(Error::Limit)?;
            inner.financial_metadata.insert(next.snapshots, total);
        }
        inner.usage = next;
        inner
            .tickets
            .insert((member.into(), sequence, digest), allocation);
        Ok(())
    }
    fn verify_ticket(
        &self,
        member: &str,
        sequence: u64,
        digest: Hash,
        allocation: Usage,
    ) -> Result<()> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        if inner.tickets.get(&(member.into(), sequence, digest)) != Some(&allocation) {
            return Err(Error::Rollback);
        }
        Ok(())
    }
    /// Persist a complete physical native census taken under the ORIGINAL native
    /// writer lease. Caller authenticates the native head/generation separately;
    /// binding fixes original role/genesis/profile and normalized relative roots,
    /// never mutable current heights or head hashes. No mutable file hash ticket
    /// is created. Measured maxima and all independent counters survive restart.
    /// Root Metadata covers native keyrings; the quota ledger's own ciphertext
    /// and file are charged in addition. Immutable covered seq0 tickets overlap
    /// this physical census once; immutable objects outside roots stay charged.
    pub fn observe_live_native_census(
        &self,
        census: Usage,
        binding: Hash,
        roots: &[NativeCensusRoot],
        class: WriteClass,
    ) -> Result<()> {
        validate_census_usage(census)?;
        if binding == [0; 32] {
            return Err(Error::Terms);
        }
        let roots = normalize_census_roots(roots)?;
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        // Censuses may not relabel this quota authority or its private anchor.
        for own in [&inner.directory, &inner.keyring] {
            let canonical = own.canonicalize().map_err(|_| Error::Io)?;
            if roots.iter().any(|r| {
                let measured = inner.root.join(&r.member);
                canonical.starts_with(&measured) || measured.starts_with(&canonical)
            }) {
                return Err(Error::Terms);
            }
        }
        if inner
            .external_reservations
            .keys()
            .any(|m| census_domain(m, &roots).is_some())
        {
            return Err(Error::Terms);
        }
        let old = if let Some(previous) = &inner.native_census {
            if previous.binding != binding || previous.roots != roots {
                return Err(Error::Rollback);
            }
            previous.high_water
        } else {
            Usage::default()
        };
        let high_water = old.projected(census);
        if inner.native_census.is_some() && high_water == old {
            return Ok(());
        }
        if class == WriteClass::Routine
            && inner.usage.watermark_for_policy(inner.version)? == Watermark::RecoveryOnly
        {
            return Err(Error::Limit);
        }
        let registered = census_registered(&inner.tickets, &roots)?;
        let reserved = inner
            .native_reservation
            .as_ref()
            .map_or(Usage::default(), |r| r.high_water);
        if inner
            .native_reservation
            .as_ref()
            .is_some_and(|r| r.binding != binding || r.roots != roots)
        {
            return Err(Error::Rollback);
        }
        let delta = census_delta(
            old.projected(reserved),
            high_water.projected(reserved),
            registered,
        );
        let observation = NativeCensusRecord {
            binding,
            roots,
            high_water,
            class,
        };
        let record = BudgetRecord {
            accounting_revision: accounting_revision(inner.version),
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast: inner.forecast,
            ticket: None,
            native_census: Some(observation.clone()),
            native_reservation: None,
            external_reservation: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let prior = inner.usage;
        let forecast = inner.forecast;
        let version = inner.version;
        let root = inner.root.clone();
        let seq = inner.journal.sequence();
        let mut next = prior;
        inner.journal.append_checked(seq, &raw, |_, cipher| {
            next = prior.checked_add(delta)?.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            validate_quota_publication_peak(
                prior,
                next,
                cipher.len(),
                false,
                forecast,
                class,
                version,
                &root,
            )
        })?;
        inner.usage = next;
        inner.native_census = Some(observation);
        Ok(())
    }
    /// Prepublication predicted floor under the original native writer/storage
    /// lease. `current` is the producer's tracked physical usage; `peak` covers
    /// every temporary and alias before durable completion. Actual census stays
    /// separate. Failed reservations are never refunded; replay preserves them.
    pub fn reserve_native_growth(
        &self,
        current: Usage,
        peak: Usage,
        binding: Hash,
        roots: &[NativeCensusRoot],
        class: WriteClass,
    ) -> Result<()> {
        self.reserve_native_growth_with_staging(
            current,
            peak,
            Usage::default(),
            binding,
            roots,
            class,
        )
    }
    /// Storage-only finite concurrent staging is admitted in both publication
    /// phases, never persisted as a retained floor. Every retry supplies actual
    /// retained S again; failed native floors are preserved independently.
    pub fn reserve_native_growth_with_staging(
        &self,
        current: Usage,
        peak: Usage,
        concurrent_staging: Usage,
        binding: Hash,
        roots: &[NativeCensusRoot],
        class: WriteClass,
    ) -> Result<()> {
        validate_staging_usage(concurrent_staging)?;
        validate_census_usage(current)?;
        validate_census_usage(peak)?;
        let roots = normalize_census_roots(roots)?;
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        if inner.version != PolicyVersion::V1_1 {
            return Err(Error::Terms);
        }
        let census = inner.native_census.as_ref().ok_or(Error::Observation)?;
        if binding == [0; 32] || census.binding != binding || census.roots != roots {
            return Err(Error::Rollback);
        }
        let old = native_coverage(
            inner.native_census.as_ref(),
            inner.native_reservation.as_ref(),
        )?
        .ok_or(Error::Observation)?
        .high_water;
        let high_water = old.projected(current.checked_add(peak)?);
        // Routine may never reuse a recovery-only floor to bypass its partition.
        inner.usage.validate_for_policy(class, inner.version)?;
        if class == WriteClass::Routine
            && inner.usage.watermark_for_policy(inner.version)? == Watermark::RecoveryOnly
        {
            return Err(Error::Limit);
        }
        if high_water == old {
            let concurrent = inner.usage.checked_add(concurrent_staging)?;
            concurrent.validate_for_policy(class, inner.version)?;
            return concurrent
                .projected(inner.forecast)
                .check_disk_for_policy(&inner.root, inner.version);
        }
        let reservation = NativeCensusRecord {
            binding,
            roots,
            high_water,
            class,
        };
        let registered = census_registered(&inner.tickets, &reservation.roots)?;
        let delta = census_delta(old, high_water, registered);
        if inner.role_authority.is_none() {
            return Err(Error::Rollback);
        }
        let raw = encode_compact_native(
            inner.role.chain(),
            inner.role.address(),
            inner.agreement,
            inner.policy,
            inner.origin,
            inner.native_census.as_ref().ok_or(Error::Observation)?,
            inner.forecast,
            &reservation,
        )?;
        let prior = inner.usage;
        let version = inner.version;
        let forecast = inner.forecast;
        let root = inner.root.clone();
        let sequence = inner.journal.sequence();
        let mut next = prior;
        inner.journal.append_checked(sequence, &raw, |_, cipher| {
            next = prior.checked_add(delta)?.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            validate_quota_publication_peak_with_staging(
                prior,
                next,
                cipher.len(),
                false,
                forecast,
                class,
                version,
                &root,
                concurrent_staging,
            )
        })?;
        inner.usage = next;
        inner.native_reservation = Some(reservation);
        Ok(())
    }
    /// Reserve an exact external metadata member before publishing it. The
    /// supplied peak includes the retained old member and every temporary alias.
    /// Missing/failed publication never refunds this authenticated floor.
    pub fn reserve_external_metadata(
        &self,
        path: &Path,
        peak_bytes: u64,
        peak_files: u64,
        class: WriteClass,
    ) -> Result<()> {
        self.reserve_external_metadata_with_staging(
            path,
            peak_bytes,
            peak_files,
            Usage::default(),
            class,
        )
    }
    /// Same exact member floor while independently authenticated temporary S
    /// remains concurrently on disk. S is not retained or refunded by this API.
    pub fn reserve_external_metadata_with_staging(
        &self,
        path: &Path,
        peak_bytes: u64,
        peak_files: u64,
        concurrent_staging: Usage,
        class: WriteClass,
    ) -> Result<()> {
        validate_staging_usage(concurrent_staging)?;
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        if inner.version != PolicyVersion::V1_1 {
            return Err(Error::Terms);
        }
        if !path.is_absolute()
            || path.components().any(|c| {
                !matches!(
                    c,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return Err(Error::Permissions);
        }
        let parent = path.parent().ok_or(Error::Permissions)?;
        // Reject every symlink ancestor before deriving the original role member.
        for ancestor in parent.ancestors() {
            if !ancestor.as_os_str().is_empty()
                && std::fs::symlink_metadata(ancestor)
                    .map_err(|_| Error::Io)?
                    .file_type()
                    .is_symlink()
            {
                return Err(Error::Permissions);
            }
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Permissions)?;
        if name == "." || name == ".." {
            return Err(Error::Permissions);
        }
        let candidate = parent.canonicalize().map_err(|_| Error::Io)?.join(name);
        let member = candidate
            .strip_prefix(&inner.root)
            .map_err(|_| Error::Permissions)?
            .to_str()
            .ok_or(Error::Permissions)?
            .to_owned();
        if !valid_member(&member) || peak_files == 0 {
            return Err(Error::Permissions);
        }
        if inner
            .native_census
            .as_ref()
            .is_some_and(|c| census_domain(&member, &c.roots).is_some())
        {
            return Err(Error::Terms);
        }
        for own in [&inner.directory, &inner.keyring] {
            if candidate.starts_with(own.canonicalize().map_err(|_| Error::Io)?) {
                return Err(Error::Terms);
            }
        }
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(Error::Permissions);
            }
        }
        let registered = external_registered(&inner.tickets, &member)?;
        let old = inner
            .external_reservations
            .get(&member)
            .copied()
            .unwrap_or_default()
            .projected(registered);
        let high_water = old.projected(Usage {
            metadata_bytes: peak_bytes,
            files: peak_files,
            ..Usage::default()
        });
        inner.usage.validate_for_policy(class, inner.version)?;
        if class == WriteClass::Routine
            && inner.usage.watermark_for_policy(inner.version)? == Watermark::RecoveryOnly
        {
            return Err(Error::Limit);
        }
        if old == high_water {
            let concurrent = inner.usage.checked_add(concurrent_staging)?;
            concurrent.validate_for_policy(class, inner.version)?;
            return concurrent
                .projected(inner.forecast)
                .check_disk_for_policy(&inner.root, inner.version);
        }
        let reservation = ExternalReservationRecord {
            member: member.clone(),
            high_water,
            class,
        };
        let record = BudgetRecord {
            accounting_revision: accounting_revision(inner.version),
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast: inner.forecast,
            ticket: None,
            native_census: None,
            native_reservation: None,
            external_reservation: Some(reservation),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let prior = inner.usage;
        let version = inner.version;
        let root = inner.root.clone();
        let forecast = inner.forecast;
        let sequence = inner.journal.sequence();
        let delta = census_delta(old, high_water, Usage::default());
        let mut next = prior;
        inner.journal.append_checked(sequence, &raw, |_, cipher| {
            next = prior.checked_add(delta)?.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            validate_quota_publication_peak_with_staging(
                prior,
                next,
                cipher.len(),
                false,
                forecast,
                class,
                version,
                &root,
                concurrent_staging,
            )
        })?;
        inner.usage = next;
        inner.external_reservations.insert(member, high_water);
        Ok(())
    }
    /// Admit the complete live export footprint once, before source capture or
    /// any dependent output. The floor remains after failures and after Drop.
    pub fn reserve_export_job(&self, plan: ExportJobPlan) -> Result<ExportJobAuthority> {
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        if inner.version != PolicyVersion::V1_1 || inner.role_authority.is_none() {
            return Err(Error::Terms);
        }
        if (inner.journal.sequence(), inner.journal.head()) != plan.expected_head {
            return Err(Error::Cas);
        }
        let namespace = plan.namespaces.digest()?;
        if inner.export_jobs.contains_key(&plan.job_id)
            || inner.export_jobs.values().any(|j| j.namespace == namespace)
        {
            return Err(Error::Cas);
        }
        for root in [
            &plan.namespaces.output,
            &plan.namespaces.capture,
            &plan.namespaces.keyring,
        ] {
            export_absent(root)?;
            export_private_ancestor(root)?;
            let parent = root.parent().ok_or(Error::Permissions)?;
            if export_private_ancestor(parent)? != parent {
                return Err(Error::Permissions);
            }
            // Export roots must not overlap the original retained role roots.
            if root.starts_with(&inner.root) || inner.root.starts_with(root) {
                return Err(Error::Permissions);
            }
        }
        let record = ExportJobRecord {
            context: compact_context(
                inner.role.chain(),
                inner.role.address(),
                inner.agreement,
                inner.policy,
                inner.origin,
            ),
            previous: plan.expected_head,
            job: plan.job_id,
            plan: plan.digest()?,
            source: plan.source_binding,
            namespace,
            forecast: compact_forecast_digest(inner.forecast)?,
            output: plan.output_usage()?,
        };
        let raw = record.encode()?;
        let descriptor = export_job_record_bound()?;
        let prior = inner.usage;
        let version = inner.version;
        let forecast = inner.forecast;
        let root = inner.root.clone();
        let quota_directory = inner.directory.clone();
        let output_inodes = export_inode_peak(record.output.files)?;
        let mut next = prior;
        inner
            .journal
            .append_checked(plan.expected_head.0, &raw, |_, cipher| {
                if cipher.len() as u64 > descriptor.max_cipher_bytes() {
                    return Err(Error::Limit);
                }
                next = prior.checked_add(record.output)?.checked_add(Usage {
                    metadata_bytes: cipher.len() as u64,
                    files: 1,
                    ..Usage::default()
                })?;
                validate_quota_publication_peak_with_staging(
                    prior,
                    next,
                    cipher.len(),
                    false,
                    forecast,
                    WriteClass::EssentialRecovery,
                    version,
                    &root,
                    Usage::default(),
                )?;
                for destination in [
                    &plan.namespaces.output,
                    &plan.namespaces.capture,
                    &plan.namespaces.keyring,
                ] {
                    let parent =
                        export_private_ancestor(destination.parent().ok_or(Error::Permissions)?)?;
                    next.projected(forecast)
                        .check_disk_for_policy(&parent, version)?;
                    check_export_inodes(&parent, output_inodes)?;
                }
                check_export_inodes(&quota_directory, 2)?;
                Ok(())
            })?;
        inner.usage = next;
        inner.export_jobs.insert(plan.job_id, record);
        inner.export_freeze = Some(plan.job_id);
        let head = (inner.journal.sequence(), inner.journal.head());
        drop(inner);
        Ok(ExportJobAuthority(std::sync::Arc::new(
            ExportJobAuthorityInner {
                budget: self.clone(),
                plan,
                head,
                consumed: std::sync::Mutex::new(ExportConsumption::default()),
            },
        )))
    }

    /// Verify inclusive archive accounting against the latest authenticated
    /// export-job reservation. This is a read-only history check, not a way to
    /// recover an output capability or authorize native/financial operations.
    pub fn verify_imported_export_job(
        &self,
        head: (u64, Hash),
        retained_usage: Usage,
    ) -> Result<()> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        if inner.version != PolicyVersion::V1_1
            || inner.role_authority.is_none()
            || (inner.journal.sequence(), inner.journal.head()) != head
            || inner.usage != retained_usage
        {
            return Err(Error::Rollback);
        }
        let context = compact_context(
            inner.role.chain(),
            inner.role.address(),
            inner.agreement,
            inner.policy,
            inner.origin,
        );
        if !inner
            .export_jobs
            .values()
            .any(|job| job.context == context && job.previous.0.checked_add(1) == Some(head.0))
        {
            return Err(Error::Rollback);
        }
        Ok(())
    }
    pub fn native_reservation_floor(&self) -> Result<Option<Usage>> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner.native_reservation.as_ref().map(|r| r.high_water))
    }
    pub fn live_native_census(&self) -> Result<Option<(Hash, Vec<NativeCensusRoot>, Usage)>> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner
            .native_census
            .as_ref()
            .map(|c| (c.binding, c.roots.clone(), c.high_water)))
    }
    /// Common binding for live signing and recovery capture. Mutable heights,
    /// generation and head hashes are authenticated by the native writer lease,
    /// and deliberately do not change this original context/root identity.
    pub fn native_census_binding(
        &self,
        agreement: &crate::terms::Agreement,
        roots: &[NativeCensusRoot],
    ) -> Result<Hash> {
        let digest = agreement.digest()?;
        let (chain, address, expected, policy) = self.identity()?;
        if digest != expected || policy != PolicyVersion::from_agreement(agreement)?.digest() {
            return Err(Error::Terms);
        }
        match agreement.external {
            crate::terms::ExternalNetwork::EthereumEth { chain_id, .. } if chain_id == chain => {}
            _ => return Err(Error::Network),
        }
        let roots: Vec<_> = normalize_census_roots(roots)?
            .into_iter()
            .map(|root| (root.member, root.domain == NativeCensusDomain::Metadata))
            .collect();
        Ok(hash(
            &serde_json::to_vec(&(
                digest,
                Some(address),
                policy,
                agreement.cec_genesis,
                agreement.cec_network,
                agreement.cec_configuration,
                agreement.native_profile,
                roots,
            ))
            .map_err(|_| Error::Limit)?,
        ))
    }
    /// A greater observed workload may freeze new exposure. This changes only
    /// the projected demand; immutable byte/count authorization never changes.
    pub fn increase_forecast(&self, projection: Usage) -> Result<()> {
        self.increase_forecast_source(projection, None)
    }
    fn increase_forecast_source(
        &self,
        projection: Usage,
        expected_source: Option<Usage>,
    ) -> Result<()> {
        projection.total_bytes()?;
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        let bookkeeping = *inner
            .forecast_bookkeeping
            .last_key_value()
            .ok_or(Error::Rollback)?
            .1;
        let source = projection_source(inner.usage, bookkeeping)?;
        if expected_source.is_some_and(|expected| expected != source) {
            return Err(Error::Cas);
        }
        let forecast = inner.forecast.projected(projection);
        if forecast == inner.forecast {
            inner.last_projection_source = source;
            return Ok(());
        }
        let record = BudgetRecord {
            accounting_revision: accounting_revision(inner.version),
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast,
            ticket: None,
            native_census: None,
            native_reservation: None,
            external_reservation: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let prior = inner.usage;
        let version = inner.version;
        let root = inner.root.clone();
        let sequence = inner.journal.sequence();
        let mut next = prior;
        inner.journal.append_checked(sequence, &raw, |_, cipher| {
            next = prior.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            validate_quota_publication_peak(
                prior,
                next,
                cipher.len(),
                false,
                forecast,
                WriteClass::EssentialRecovery,
                version,
                &root,
            )
        })?;
        inner.usage = next;
        let cumulative = bookkeeping.checked_add(Usage {
            metadata_bytes: next
                .metadata_bytes
                .checked_sub(prior.metadata_bytes)
                .ok_or(Error::Rollback)?,
            files: 1,
            ..Usage::default()
        })?;
        inner.forecast_bookkeeping.insert(next.files, cumulative);
        inner.last_projection_source = source;
        inner.forecast = forecast;
        Ok(())
    }
    /// Derive complete demand from real, authenticated retained counters. The
    /// caller binds the baseline and times to the accepted swap and C+24h.
    /// Counts and bytes use the same greater declared/measured-rate rule.
    pub fn update_measured_projection(
        &self,
        baseline: Usage,
        elapsed_seconds: u64,
        remaining_seconds: u64,
    ) -> Result<()> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_mutation()?;
        if elapsed_seconds == 0 {
            return Err(Error::Observation);
        }
        let current_bookkeeping = *inner
            .forecast_bookkeeping
            .last_key_value()
            .ok_or(Error::Rollback)?
            .1;
        let source = projection_source(inner.usage, current_bookkeeping)?;
        // A forecast record is bookkeeping, not a new periodic workload sample.
        // The latest source basis is reconstructed from authenticated records.
        if source == inner.last_projection_source {
            return Ok(());
        }
        let baseline_bookkeeping = *inner
            .forecast_bookkeeping
            .range(..=baseline.files)
            .next_back()
            .ok_or(Error::Rollback)?
            .1;
        let mut current = inner.usage;
        let mut periodic_baseline = baseline;
        current = projection_source(current, current_bookkeeping)?;
        periodic_baseline = projection_source(periodic_baseline, baseline_bookkeeping)?;
        let baseline_financial = *inner
            .financial_metadata
            .get(&baseline.snapshots)
            .ok_or(Error::Rollback)?;
        let current_financial = *inner
            .financial_metadata
            .last_key_value()
            .ok_or(Error::Rollback)?
            .1;
        current.metadata_bytes = current
            .metadata_bytes
            .checked_sub(current_financial)
            .ok_or(Error::Rollback)?;
        periodic_baseline.metadata_bytes = periodic_baseline
            .metadata_bytes
            .checked_sub(baseline_financial)
            .ok_or(Error::Rollback)?;
        let mut projection =
            current.measured_projection(periodic_baseline, elapsed_seconds, remaining_seconds)?;
        projection.metadata_bytes = projection
            .metadata_bytes
            .checked_add(current_financial)
            .and_then(|bytes| bytes.checked_add(current_bookkeeping.metadata_bytes))
            .ok_or(Error::Limit)?;
        projection.files = projection
            .files
            .checked_add(current_bookkeeping.files)
            .ok_or(Error::Limit)?;
        let remaining_financial = inner
            .forecast
            .snapshots
            .saturating_sub(inner.usage.snapshots);
        projection.snapshots = inner.usage.snapshots.max(inner.forecast.snapshots);
        projection.snapshot_bytes = inner
            .usage
            .snapshot_bytes
            .checked_add(
                remaining_financial
                    .checked_mul(inner.max_snapshot)
                    .ok_or(Error::Limit)?,
            )
            .ok_or(Error::Limit)?;
        #[cfg(any(test, feature = "local-fault-tests"))]
        let (mut diagnostic, admission_error) = {
            let candidate = inner.usage.projected(inner.forecast.projected(projection));
            (
                serde_json::json!({
                    "schema":"cec-public-measured-projection-diagnostic-v1",
                    "stage":"update_measured_projection",
                    "baseline":baseline,"periodic_baseline":periodic_baseline,
                    "current_periodic":current,"retained_usage":inner.usage,
                    "persisted_forecast":inner.forecast,"measured_projection":projection,
                    "candidate":candidate,"elapsed_seconds":elapsed_seconds,
                    "remaining_seconds":remaining_seconds,
                    "current_bookkeeping":current_bookkeeping,
                    "baseline_bookkeeping":baseline_bookkeeping,
                    "current_financial_metadata_bytes":current_financial,
                    "baseline_financial_metadata_bytes":baseline_financial,
                    "max_snapshot_cipher_bytes":inner.max_snapshot,
                    "remaining_financial_snapshots":remaining_financial
                }),
                candidate.admission_for_policy(inner.version).err(),
            )
        };
        drop(inner);
        let result = self.increase_forecast_source(projection, Some(source));
        #[cfg(any(test, feature = "local-fault-tests"))]
        if result.is_err() || admission_error.is_some() {
            // Error Display contains only this crate's fixed error codes. The
            // diagnostic contains aggregate counters, never role/store IDs or
            // journal payloads. Admission is observed, not enforced here: the
            // existing exposure-capacity predicate remains the execution gate.
            diagnostic["forecast_update_result"] =
                serde_json::json!(result.as_ref().err().map(|error| error.to_string()));
            diagnostic["candidate_admission_error"] =
                serde_json::json!(admission_error.map(|error| error.to_string()));
            eprintln!("{diagnostic}");
        }
        result
    }
    /// Admission of funding/first disclosure is stricter than retaining a
    /// routine observation. Forecast failure never grants reserve consumption.
    pub fn exposure_capacity(&self) -> Result<bool> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        let version = inner.version;
        inner.check_current()?;
        Ok(inner.native_census.is_some()
            && inner.usage.watermark_for_policy(inner.version)? != Watermark::RecoveryOnly
            && inner
                .usage
                .projected(inner.forecast)
                .admission_for_policy(version)
                .is_ok())
    }
    /// Synthetic conservative precharge for scoped quota/dispatch tests. This
    /// is not a measured workload or a shipped quota/execution bypass.
    #[cfg(test)]
    pub(crate) fn test_pressure_observation_records(&self, records: u64) -> Result<()> {
        let allocation = Usage {
            observation_records: records,
            ..Usage::default()
        };
        self.charge(
            "test-only-pressure",
            u64::MAX,
            hash(&records.to_be_bytes()),
            allocation,
            WriteClass::EssentialRecovery,
        )
    }
    pub fn check_identity(&self, chain: u64, address: [u8; 20], agreement: Hash) -> Result<()> {
        let actual = self.identity()?;
        if (actual.0, actual.1, actual.2) != (chain, address, agreement) {
            return Err(Error::Network);
        }
        Ok(())
    }
    /// First authenticated budget record, bound to the original role lease.
    pub fn authenticated_origin(&self) -> Result<Hash> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner.origin)
    }
    /// Exact host authority names held by this original role. This does not
    /// register arbitrary external paths or create a missing budget anchor.
    pub fn role_authority_inventory(&self) -> Result<RoleAuthorityInventory> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        let inventory =
            inner
                .role
                .authority_inventory(inner.agreement, inner.policy, inner.origin)?;
        if let Some(accounted) = &inner.role_authority {
            if inventory.usage() != accounted.allocation {
                return Err(Error::Rollback);
            }
        }
        Ok(inventory)
    }
    pub fn identity(&self) -> Result<(u64, [u8; 20], Hash, Hash)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok((
            inner.role.chain(),
            inner.role.address(),
            inner.agreement,
            inner.policy,
        ))
    }
    pub fn policy_version(&self) -> Result<PolicyVersion> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner.version)
    }
    pub fn role_lease(&self) -> Result<RoleLease> {
        Ok(self.0.lock().map_err(|_| Error::Persistence)?.role.clone())
    }
    pub fn paths(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok((
            inner.root.clone(),
            inner.directory.clone(),
            inner.keyring.clone(),
        ))
    }
    pub fn allocations(&self) -> Result<Vec<(String, u64, Hash, Usage)>> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner
            .tickets
            .iter()
            .map(|((name, seq, digest), usage)| (name.clone(), *seq, *digest, *usage))
            .collect())
    }
    pub fn usage(&self) -> Result<Usage> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok(inner.usage)
    }
    pub fn forecast(&self) -> Result<Usage> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        Ok(inner.forecast)
    }
    pub fn head(&self) -> Result<(u64, Hash)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.check_current()?;
        Ok((inner.journal.sequence(), inner.journal.head()))
    }
    pub fn export_preflight(&self, complete_bundle: Usage) -> Result<()> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        let version = inner.version;
        inner.check_current()?;
        complete_bundle.validate_for_policy(WriteClass::EssentialRecovery, version)?;
        // Export is another representation of the same retained data, not a
        // fresh allowance. Never discard conservative failed-effect debits.
        let floor = inner.usage;
        let combined = Usage {
            observation_bytes: floor
                .observation_bytes
                .max(complete_bundle.observation_bytes),
            snapshot_bytes: floor.snapshot_bytes.max(complete_bundle.snapshot_bytes),
            native_bytes: floor.native_bytes.max(complete_bundle.native_bytes),
            metadata_bytes: floor.metadata_bytes.max(complete_bundle.metadata_bytes),
            observation_records: floor
                .observation_records
                .max(complete_bundle.observation_records),
            snapshots: floor.snapshots.max(complete_bundle.snapshots),
            audit_entries: floor.audit_entries.max(complete_bundle.audit_entries),
            files: floor.files.max(complete_bundle.files),
            chunks: floor.chunks.max(complete_bundle.chunks),
            native_heights: floor.native_heights.max(complete_bundle.native_heights),
        };
        combined.validate_for_policy(WriteClass::EssentialRecovery, version)?;
        combined.check_disk_for_policy(&inner.root, version)
    }
    /// Register an immutable externally produced ciphertext/native history file
    /// before any dependent effect. Size/hash are measured from the exact file;
    /// allocation identifies its domain and independently applicable counters.
    pub fn register_file(&self, path: &Path, allocation: Usage, class: WriteClass) -> Result<()> {
        self.register_file_with_staging(path, allocation, Usage::default(), class)
    }
    pub fn register_file_with_staging(
        &self,
        path: &Path,
        allocation: Usage,
        concurrent_staging: Usage,
        class: WriteClass,
    ) -> Result<()> {
        validate_staging_usage(concurrent_staging)?;
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        let canonical = path.canonicalize().map_err(|_| Error::Io)?;
        let relative = canonical
            .strip_prefix(&inner.root)
            .map_err(|_| Error::Permissions)?;
        let name = relative.to_str().ok_or(Error::Permissions)?.to_owned();
        if !valid_member(&name) || allocation.files != 1 {
            return Err(Error::Limit);
        }
        // Original path itself must not be a symlink, even when it resolves in root.
        let bytes = allocation.total_bytes()?;
        let digest = measure_object(path, bytes)?;
        drop(inner);
        self.charge_with_staging(&name, 0, digest, allocation, class, concurrent_staging)
    }
}
fn valid_member(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && !name.starts_with('/')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}
fn measure_object(path: &Path, bytes: u64) -> Result<Hash> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = crate::store::open_private(path)?;
    if file.metadata().map_err(|_| Error::Io)?.len() != bytes {
        return Err(Error::Rollback);
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| Error::Io)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(Error::Limit)?;
        hasher.update(&buf[..n]);
    }
    if total != bytes {
        return Err(Error::Rollback);
    }
    Ok(hasher.finalize().into())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRef {
    pub count: u64,
    pub head_digest: Hash,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub sequence: u64,
    pub name: String,
    pub state_digest: Hash,
    pub previous: Hash,
}
impl AuditEvent {
    fn reference(&self) -> Result<AuditRef> {
        Ok(AuditRef {
            count: self.sequence,
            head_digest: hash(&serde_json::to_vec(self).map_err(|_| Error::Limit)?),
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Update {
    FullSnapshot {
        state: Vec<u8>,
    },
    ObservationUpdate {
        observation: Vec<u8>,
    },
    /// Authenticated allocation of an independently verified retained object.
    RetainedObject {
        name: String,
        digest: Hash,
        bytes: u64,
        allocation: Usage,
    },
}
impl Drop for Update {
    fn drop(&mut self) {
        match self {
            Self::FullSnapshot { state } => state.zeroize(),
            Self::ObservationUpdate { observation } => observation.zeroize(),
            Self::RetainedObject { .. } => {}
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRecord {
    pub domain: String,
    pub schema: u16,
    pub policy_digest: Hash,
    pub previous_state_digest: Hash,
    pub state_digest: Hash,
    pub update: Update,
    pub audit: AuditEvent,
    pub audit_ref: AuditRef,
    pub class: WriteClass,
    pub forecast: Usage,
}
impl PublicRecord {
    fn debit(&self, cipher: usize) -> Result<Usage> {
        let mut debit = Usage {
            audit_entries: 1,
            files: 1,
            ..Usage::default()
        };
        match &self.update {
            Update::FullSnapshot { state } => {
                if state.len() > 8 * 1024 * 1024 || cipher > MAX_SNAPSHOT_CIPHER {
                    return Err(Error::Limit);
                }
                debit.snapshot_bytes = cipher as u64;
                debit.snapshots = 1;
            }
            Update::ObservationUpdate { observation } => {
                if observation.len() > 8 * 1024 * 1024 || cipher > MAX_OBSERVATION_CIPHER {
                    return Err(Error::Limit);
                }
                debit.observation_bytes = cipher as u64;
                debit.observation_records = 1;
            }
            Update::RetainedObject { allocation, .. } => {
                debit.metadata_bytes = cipher as u64;
                debit = debit.checked_add(*allocation)?;
            }
        }
        Ok(debit)
    }
    fn validate(&self, policy: Hash, state: Hash, audit: AuditRef) -> Result<()> {
        if self.domain != DOMAIN
            || self.schema != 2
            || self.policy_digest != policy
            || self.previous_state_digest != state
            || self.audit.previous != audit.head_digest
            || self.audit.sequence != audit.count.checked_add(1).ok_or(Error::Limit)?
            || self.audit.state_digest != self.state_digest
            || self.audit_ref != self.audit.reference()?
            || self.audit.name.is_empty()
            || self.audit.name.len() > 1024
        {
            return Err(Error::Rollback);
        }
        if let Update::FullSnapshot { state } = &self.update {
            if hash(state) != self.state_digest {
                return Err(Error::Rollback);
            }
        }
        self.forecast
            .admission_for_policy(PolicyVersion::from_digest(policy)?)
    }
}
pub struct PublicJournal {
    journal: EncryptedJournal,
    directory: PathBuf,
    keyring: PathBuf,
    policy_digest: Hash,
    version: PolicyVersion,
    state_digest: Hash,
    audit: AuditRef,
    usage: Usage,
    forecast: Usage,
    budget: SharedRoleBudget,
    member: String,
    objects: std::collections::BTreeMap<String, (Hash, Usage)>,
}
impl PublicJournal {
    pub fn create(
        directory: &Path,
        keyring: &Path,
        policy_digest: Hash,
        initial_state: &[u8],
        audit: &str,
        forecast: Usage,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        let version = PolicyVersion::from_digest(policy_digest)?;
        forecast.admission_for_policy(version)?;
        if budget.identity()?.3 != policy_digest {
            return Err(Error::Network);
        }
        if budget.forecast()? != forecast {
            return Err(Error::State);
        }
        // Before creation use the existing parent for the statvfs prerequisite.
        forecast.check_disk_for_policy(directory.parent().ok_or(Error::Io)?, version)?;
        let state_digest = hash(initial_state);
        let record = Self::record(
            policy_digest,
            [0; 32],
            state_digest,
            AuditRef::default(),
            Update::FullSnapshot {
                state: initial_state.to_vec(),
            },
            audit,
            WriteClass::Routine,
            forecast,
        )?;
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let mut usage = Usage {
            files: 3,
            ..Usage::default()
        };
        let journal = create_accounted_journal(
            version,
            directory,
            keyring,
            &raw,
            DOMAIN,
            |sequence, cipher, companions| {
                let member = budget.member(directory)?;
                let debit = record.debit(cipher.len())?;
                budget.charge(
                    &member,
                    sequence,
                    hash(cipher),
                    debit.checked_add(Usage {
                        metadata_bytes: companions,
                        files: 3,
                        ..Usage::default()
                    })?,
                    WriteClass::Routine,
                )?;
                usage = usage
                    .checked_add(Usage {
                        metadata_bytes: companions,
                        ..Usage::default()
                    })?
                    .checked_add(debit)?;
                usage.validate_for_policy(WriteClass::Routine, version)?;
                usage.check_disk_for_policy(directory, version)
            },
        )?;
        Ok(Self {
            journal,
            directory: directory.into(),
            keyring: keyring.into(),
            policy_digest,
            version,
            state_digest,
            audit: record.audit_ref,
            usage,
            forecast,
            member: budget.member(directory)?,
            budget,
            objects: Default::default(),
        })
    }
    pub fn open(
        directory: &Path,
        keyring: &Path,
        policy_digest: Hash,
        mut replay: impl FnMut(&PublicRecord) -> Result<Hash>,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        let version = PolicyVersion::from_digest(policy_digest)?;
        if budget.identity()?.3 != policy_digest {
            return Err(Error::Network);
        }
        let member = budget.member(directory)?;
        let mut objects = std::collections::BTreeMap::new();
        let mut state = [0; 32];
        let mut audit = AuditRef::default();
        let mut usage = Usage {
            files: 3,
            ..Usage::default()
        };
        let mut forecast = Usage::default();
        let journal = open_accounted_journal(
            version,
            directory,
            keyring,
            DOMAIN,
            |sequence, raw, cipher, digest, companions| {
                let record: PublicRecord =
                    serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
                record.validate(policy_digest, state, audit)?;
                let mut debit = record.debit(cipher)?;
                if sequence == 1 {
                    usage = usage.checked_add(Usage {
                        metadata_bytes: companions,
                        ..Usage::default()
                    })?;
                    debit = debit.checked_add(Usage {
                        metadata_bytes: companions,
                        files: 3,
                        ..Usage::default()
                    })?;
                }
                budget.verify_ticket(&member, sequence, digest, debit)?;
                if let Update::RetainedObject {
                    name,
                    digest,
                    bytes,
                    allocation,
                } = &record.update
                {
                    verify_object(directory, name, *digest, *bytes, *allocation)?;
                    if objects
                        .insert(name.clone(), (*digest, *allocation))
                        .is_some()
                    {
                        return Err(Error::Rollback);
                    }
                }
                let computed = replay(&record)?;
                if computed != record.state_digest {
                    return Err(Error::Rollback);
                }
                usage = usage.checked_add(record.debit(cipher)?)?;
                usage.validate_for_policy(record.class, version)?;
                state = computed;
                audit = record.audit_ref;
                forecast = record.forecast;
                Ok(())
            },
        )?;
        journal.inspect_orphans(|raw, cipher| {
            let record: PublicRecord = serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
            if record.domain != DOMAIN
                || record.schema != 2
                || record.policy_digest != policy_digest
            {
                return Err(Error::Rollback);
            }
            let mut debit = record.debit(cipher)?;
            debit.audit_entries = 0;
            // Uncommitted object references do not debit the referenced object;
            // their own immutable metadata ciphertext still consumes capacity.
            if matches!(record.update, Update::RetainedObject { .. }) {
                debit = Usage {
                    metadata_bytes: cipher as u64,
                    files: 1,
                    ..Usage::default()
                };
            }
            usage = usage.checked_add(debit)?;
            usage.validate_for_policy(WriteClass::EssentialRecovery, version)
        })?;
        Ok(Self {
            journal,
            directory: directory.into(),
            keyring: keyring.into(),
            policy_digest,
            version,
            state_digest: state,
            audit,
            usage,
            forecast,
            member,
            budget,
            objects,
        })
    }
    fn record(
        policy_digest: Hash,
        previous: Hash,
        state_digest: Hash,
        audit: AuditRef,
        update: Update,
        name: &str,
        class: WriteClass,
        forecast: Usage,
    ) -> Result<PublicRecord> {
        if name.is_empty() || name.len() > 1024 {
            return Err(Error::Limit);
        }
        let event = AuditEvent {
            sequence: audit.count.checked_add(1).ok_or(Error::Limit)?,
            name: name.into(),
            state_digest,
            previous: audit.head_digest,
        };
        let audit_ref = event.reference()?;
        Ok(PublicRecord {
            domain: DOMAIN.into(),
            schema: 2,
            policy_digest,
            previous_state_digest: previous,
            state_digest,
            update,
            audit: event,
            audit_ref,
            class,
            forecast,
        })
    }
    fn append(
        &mut self,
        expected: u64,
        previous: Hash,
        new: Hash,
        update: Update,
        audit: &str,
        class: WriteClass,
    ) -> Result<()> {
        if previous != self.state_digest {
            return Err(Error::Cas);
        }
        if class == WriteClass::Routine
            && self.usage.watermark_for_policy(self.version)? == Watermark::RecoveryOnly
        {
            return Err(Error::Limit);
        }
        let record = Self::record(
            self.policy_digest,
            previous,
            new,
            self.audit,
            update,
            audit,
            class,
            self.forecast,
        )?;
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let mut next = self.usage;
        self.journal
            .append_checked(expected, &raw, |sequence, cipher| {
                let debit = record.debit(cipher.len())?;
                self.budget
                    .charge(&self.member, sequence, hash(cipher), debit, class)?;
                next = self.usage.checked_add(debit)?;
                next.validate_for_policy(class, self.version)?;
                next.projected(self.forecast)
                    .check_disk_for_policy(&self.directory, self.version)
            })?;
        self.usage = next;
        self.state_digest = new;
        self.audit = record.audit_ref;
        Ok(())
    }
    pub fn append_observation(
        &mut self,
        expected: u64,
        previous: Hash,
        observation: &[u8],
        new: Hash,
        audit: &str,
        class: WriteClass,
    ) -> Result<()> {
        self.append(
            expected,
            previous,
            new,
            Update::ObservationUpdate {
                observation: observation.to_vec(),
            },
            audit,
            class,
        )
    }
    pub fn append_full_snapshot(
        &mut self,
        expected: u64,
        previous: Hash,
        state: &[u8],
        new: Hash,
        audit: &str,
        class: WriteClass,
    ) -> Result<()> {
        if hash(state) != new {
            return Err(Error::State);
        }
        self.append(
            expected,
            previous,
            new,
            Update::FullSnapshot {
                state: state.to_vec(),
            },
            audit,
            class,
        )
    }
    pub fn register_retained_file(
        &mut self,
        expected: u64,
        name: &str,
        digest: Hash,
        allocation: Usage,
        audit: &str,
        class: WriteClass,
    ) -> Result<()> {
        if self.objects.contains_key(name) {
            return Err(Error::Cas);
        }
        let bytes = allocation.total_bytes()?;
        verify_object(&self.directory, name, digest, bytes, allocation)?;
        self.append(
            expected,
            self.state_digest,
            self.state_digest,
            Update::RetainedObject {
                name: name.into(),
                digest,
                bytes,
                allocation,
            },
            audit,
            class,
        )?;
        self.objects.insert(name.into(), (digest, allocation));
        Ok(())
    }
    pub fn sequence(&self) -> u64 {
        self.journal.sequence()
    }
    pub fn head(&self) -> Hash {
        self.journal.head()
    }
    pub fn state_digest(&self) -> Hash {
        self.state_digest
    }
    pub fn audit_ref(&self) -> AuditRef {
        self.audit
    }
    pub fn usage(&self) -> Usage {
        self.usage
    }
    pub fn check_current(&self) -> Result<()> {
        self.journal.check_current()
    }
    /// Counters do not reset; forecasts remain persisted in each record.
    pub fn export_preflight(&self, complete_bundle: Usage) -> Result<()> {
        self.check_current()?;
        self.budget.export_preflight(complete_bundle)
    }
    /// Paged inspection authenticates the whole stream, never a detached suffix.
    /// Acquire only after releasing the writer, through `inspect_audit` below.
    pub fn retained_object_members(&self) -> Vec<(String, Hash, Usage)> {
        self.objects
            .iter()
            .map(|(name, (digest, usage))| (name.clone(), *digest, *usage))
            .collect()
    }
    pub fn budget(&self) -> SharedRoleBudget {
        self.budget.clone()
    }
    pub fn paths(&self) -> (&Path, &Path) {
        (&self.directory, &self.keyring)
    }
}
fn verify_object(
    directory: &Path,
    name: &str,
    digest: Hash,
    bytes: u64,
    allocation: Usage,
) -> Result<()> {
    if name.is_empty()
        || name.len() > 512
        || name.contains('/')
        || name == "."
        || name == ".."
        || allocation.files != 1
        || allocation.snapshots != 0
        || allocation.observation_records > 1
        || (allocation.observation_bytes > 0 && allocation.observation_records != 1)
        || (allocation.observation_bytes == 0 && allocation.observation_records != 0)
        || allocation.audit_entries != 0
        || allocation.total_bytes()? != bytes
    {
        return Err(Error::Limit);
    }
    let path = directory.join(name);
    let m = fs::symlink_metadata(&path).map_err(|_| Error::Io)?;
    if !m.is_file()
        || m.mode() & 0o077 != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.len() != bytes
    {
        return Err(Error::Permissions);
    }
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = crate::store::open_private(&path)?;
    if f.metadata().map_err(|_| Error::Io)?.len() != bytes {
        return Err(Error::Rollback);
    }
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|_| Error::Io)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    if Hash::from(h.finalize()) != digest {
        return Err(Error::Rollback);
    }
    Ok(())
}
pub fn inspect_audit(
    directory: &Path,
    keyring: &Path,
    policy: Hash,
    start: u64,
    limit: usize,
    mut replay: impl FnMut(&PublicRecord) -> Result<Hash>,
    budget: SharedRoleBudget,
) -> Result<Vec<AuditEvent>> {
    if limit > 4096 {
        return Err(Error::Limit);
    }
    let mut events = Vec::new();
    PublicJournal::open(
        directory,
        keyring,
        policy,
        |record| {
            if record.audit.sequence >= start && events.len() < limit {
                events.push(record.audit.clone());
            }
            replay(record)
        },
        budget,
    )?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;
    use std::time::Instant;
    fn fixture(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/eth-public-policy-v1");
        fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "store-{label}-{}-{}",
            std::process::id(),
            rand_core::OsRng.next_u64()
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        (path.clone(), path.join("journal"), path.join("keyring"))
    }
    fn budget(root: &Path, policy: Hash) -> SharedRoleBudget {
        SharedRoleBudget::create(
            root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            Usage::default(),
            RoleLease::acquire(
                11155111,
                hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
            )
            .unwrap(),
            hash(root.as_os_str().as_bytes()),
        )
        .unwrap()
    }
    fn apply(value: &mut u64, r: &PublicRecord) -> Result<Hash> {
        match &r.update {
            Update::FullSnapshot { state } => {
                *value = u64::from_be_bytes(state.as_slice().try_into().map_err(|_| Error::State)?)
            }
            Update::ObservationUpdate { observation } => {
                let next = u64::from_be_bytes(
                    observation
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::State)?,
                );
                if next != value.checked_add(1).ok_or(Error::Limit)? {
                    return Err(Error::State);
                }
                *value = next;
            }
            Update::RetainedObject { .. } => {}
        }
        Ok(hash(&value.to_be_bytes()))
    }
    fn physical_regular_usage(root: &Path) -> (u64, u64) {
        let mut files = 0;
        let mut bytes = 0;
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                let sub = physical_regular_usage(&path);
                files += sub.0;
                bytes += sub.1;
            } else {
                assert!(meta.is_file());
                files += 1;
                bytes += meta.len();
            }
        }
        (files, bytes)
    }
    fn retained_hashes(root: &Path) -> std::collections::BTreeMap<PathBuf, Hash> {
        let mut files = std::collections::BTreeMap::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(retained_hashes(&path));
            } else {
                files.insert(path.clone(), hash(&fs::read(path).unwrap()));
            }
        }
        files
    }
    fn export_fixture(label: &str, version: PolicyVersion) -> (PathBuf, PathBuf, SharedRoleBudget) {
        use std::os::unix::fs::DirBuilderExt;
        let (base, _, _) = fixture(label);
        let base = base.canonicalize().unwrap();
        let role = base.join("role");
        fs::DirBuilder::new().mode(0o700).create(&role).unwrap();
        let budget = budget(&role, version.digest());
        (base, role, budget)
    }
    fn export_plan(
        base: &Path,
        budget: &SharedRoleBudget,
        number: u8,
        native: bool,
    ) -> ExportJobPlan {
        use ExportOutputKind::*;
        let ns = ExportJobNamespaces::new(
            &base.join(format!("output-{number}")),
            &base.join(format!("capture-{number}")),
            &base.join(format!("wrapping-{number}")),
        )
        .unwrap();
        let metadata = Usage {
            metadata_bytes: 1000,
            files: 1,
            ..Usage::default()
        };
        let mut groups = vec![
            ExportOutputGroup::new(WrappingIdentity, &ns.keyring.join("identity.txt"), metadata)
                .unwrap(),
            ExportOutputGroup::new(
                CodecChunks,
                &ns.codec(),
                Usage {
                    observation_bytes: 100,
                    snapshot_bytes: 100,
                    native_bytes: 100,
                    metadata_bytes: 100,
                    files: 2,
                    chunks: 2,
                    ..Usage::default()
                },
            )
            .unwrap(),
            ExportOutputGroup::new(Manifest, &ns.codec().join("manifest.age"), metadata).unwrap(),
            ExportOutputGroup::new(CodecCompletion, &ns.codec().join("complete.json"), metadata)
                .unwrap(),
            ExportOutputGroup::new(OuterCompletion, &ns.output.join("complete.json"), metadata)
                .unwrap(),
        ];
        if native {
            let archive = Usage {
                native_bytes: 512,
                files: 1,
                ..Usage::default()
            };
            groups.extend([
                ExportOutputGroup::new(NativeArchive, &ns.capture.join("native.age"), archive)
                    .unwrap(),
                ExportOutputGroup::new(
                    NativePartial,
                    &ns.capture
                        .join(".llwr-export-00112233445566778899aabbccddeeff.partial"),
                    archive,
                )
                .unwrap(),
                ExportOutputGroup::new(
                    NativeSeenMarkers,
                    &ns.capture
                        .join(".llwr-export-seen-00112233445566778899aabbccddeeff"),
                    Usage {
                        files: 4,
                        ..Usage::default()
                    },
                )
                .unwrap(),
                ExportOutputGroup::new(
                    NativeCensusDiagnostic,
                    &ns.capture.join("native-live-census.json"),
                    metadata,
                )
                .unwrap(),
            ]);
        }
        ExportJobPlan::new([number; 32], [91; 32], budget.head().unwrap(), ns, groups).unwrap()
    }
    fn reopen_export_budget(root: &Path, budget: SharedRoleBudget) -> SharedRoleBudget {
        let role = budget.role_lease().unwrap();
        let (_, _, agreement, policy) = budget.identity().unwrap();
        drop(budget);
        SharedRoleBudget::open(
            root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap()
    }
    #[test]
    fn public_export_job_floor_exact_cipher_cumulative_failed_outputs_and_reopen() {
        let (base, root, budget) = export_fixture("export-floor", PolicyVersion::V1_1);
        let before = budget.usage().unwrap();
        let first = export_plan(&base, &budget, 1, true);
        let output = first.output_usage().unwrap();
        let old_head = budget.head().unwrap();
        let cap = budget.reserve_export_job(first.clone()).unwrap();
        assert_eq!(cap.source_head().0, old_head.0 + 1);
        cap.check_captured_source(cap.source_head()).unwrap();
        assert!(matches!(
            cap.check_captured_source(old_head),
            Err(Error::Rollback)
        ));
        let after = budget.usage().unwrap();
        let cipher = after.metadata_bytes - before.metadata_bytes - output.metadata_bytes;
        let descriptor = export_job_record_bound().unwrap();
        assert!(cipher <= descriptor.max_cipher_bytes());
        assert_eq!(descriptor.filename_bytes(), 68);
        assert_eq!(descriptor.archive_usage().files, 1);
        assert_eq!(
            after,
            before
                .checked_add(output)
                .unwrap()
                .checked_add(Usage {
                    metadata_bytes: cipher,
                    files: 1,
                    ..Usage::default()
                })
                .unwrap()
        );
        // No output succeeded. The committed floor is still retained, not a
        // forecast-only row and not a new monetary observation/audit event.
        assert!(!first.namespaces.output.exists());
        assert_eq!(after.observation_records, before.observation_records);
        assert_eq!(after.snapshots, before.snapshots);
        assert_eq!(after.audit_entries, before.audit_entries);
        assert_eq!(after.native_heights, before.native_heights);
        drop(cap);
        let budget = reopen_export_budget(&root, budget);
        assert_eq!(budget.usage().unwrap(), after);
        let mut duplicate = first;
        duplicate.expected_head = budget.head().unwrap();
        assert!(matches!(
            budget.reserve_export_job(duplicate),
            Err(Error::Cas)
        ));
        let second = export_plan(&base, &budget, 2, false);
        let second_output = second.output_usage().unwrap();
        let cap = budget.reserve_export_job(second).unwrap();
        let final_usage = budget.usage().unwrap();
        assert!(final_usage.metadata_bytes >= after.metadata_bytes + second_output.metadata_bytes);
        assert_eq!(final_usage.files, after.files + second_output.files + 1);
        drop(cap);
        assert_eq!(
            reopen_export_budget(&root, budget).usage().unwrap(),
            final_usage
        );
    }
    #[test]
    fn public_export_job_import_verification_requires_exact_latest_inclusive_row() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (base, root, budget) = export_fixture("export-import-check", version);
            let initial = budget.head().unwrap();
            let initial_usage = budget.usage().unwrap();
            let before = retained_hashes(&base);
            assert!(matches!(
                budget.verify_imported_export_job(initial, initial_usage),
                Err(Error::Rollback)
            ));
            assert_eq!(retained_hashes(&base), before);
            if version == PolicyVersion::V1 {
                continue;
            }
            let cap = budget
                .reserve_export_job(export_plan(&base, &budget, 11, false))
                .unwrap();
            let head = cap.source_head();
            let usage = budget.usage().unwrap();
            let before = retained_hashes(&base);
            budget.verify_imported_export_job(head, usage).unwrap();
            assert!(matches!(
                budget.verify_imported_export_job(initial, initial_usage),
                Err(Error::Rollback)
            ));
            assert!(matches!(
                budget.verify_imported_export_job((head.0, [99; 32]), usage),
                Err(Error::Rollback)
            ));
            assert!(matches!(
                budget.verify_imported_export_job((head.0 + 1, head.1), usage),
                Err(Error::Rollback)
            ));
            assert!(matches!(
                budget.verify_imported_export_job(
                    head,
                    Usage {
                        metadata_bytes: usage.metadata_bytes + 1,
                        ..usage
                    }
                ),
                Err(Error::Rollback)
            ));
            assert!(matches!(
                budget.verify_imported_export_job(
                    head,
                    Usage {
                        files: usage.files + 1,
                        ..usage
                    }
                ),
                Err(Error::Rollback)
            ));
            assert_eq!(retained_hashes(&base), before);
            assert_eq!(budget.head().unwrap(), head);
            assert_eq!(budget.usage().unwrap(), usage);
            drop(cap);
            let budget = reopen_export_budget(&root, budget);
            let before = retained_hashes(&base);
            budget.verify_imported_export_job(head, usage).unwrap();
            assert_eq!(retained_hashes(&base), before);
            assert!(budget.0.lock().unwrap().export_freeze.is_none());
            // A subsequent ordinary authenticated record invalidates the old
            // job claim, including when the caller supplies the new head/usage.
            budget
                .increase_forecast(Usage {
                    observation_bytes: 1,
                    ..Usage::default()
                })
                .unwrap();
            let later = budget.head().unwrap();
            let later_usage = budget.usage().unwrap();
            assert!(later.0 > head.0);
            let before = retained_hashes(&base);
            assert!(matches!(
                budget.verify_imported_export_job(head, usage),
                Err(Error::Rollback)
            ));
            assert!(matches!(
                budget.verify_imported_export_job(later, later_usage),
                Err(Error::Rollback)
            ));
            assert_eq!(retained_hashes(&base), before);
            let budget = reopen_export_budget(&root, budget);
            assert!(matches!(
                budget.verify_imported_export_job(later, later_usage),
                Err(Error::Rollback)
            ));
        }
    }
    #[test]
    fn public_export_job_capture_freeze_covers_clones_and_all_budget_mutations() {
        let (base, _, budget) = export_fixture("export-freeze", PolicyVersion::V1_1);
        let roots = vec![NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        budget
            .observe_live_native_census(Usage::default(), [88; 32], &roots, WriteClass::Routine)
            .unwrap();
        let before = budget.usage().unwrap();
        let plan = export_plan(&base, &budget, 3, false);
        let cap = budget.reserve_export_job(plan).unwrap();
        let clone = cap.clone();
        let head = budget.head().unwrap();
        let usage = budget.usage().unwrap();
        assert!(matches!(
            budget.increase_forecast(budget.forecast().unwrap()),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.update_measured_projection(before, 30, 60),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.observe_live_native_census(
                Usage::default(),
                [88; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.reserve_native_growth(
                Usage::default(),
                Usage::default(),
                [88; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.reserve_external_metadata(
                &base.join("role/new-file"),
                0,
                1,
                WriteClass::EssentialRecovery
            ),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.charge(
                "other",
                2,
                [90; 32],
                Usage::default(),
                WriteClass::EssentialRecovery
            ),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.reserve_export_job(export_plan(&base, &budget, 4, false)),
            Err(Error::Busy)
        ));
        assert_eq!(budget.head().unwrap(), head);
        assert_eq!(budget.usage().unwrap(), usage);
        drop(cap);
        assert!(matches!(
            budget.increase_forecast(Usage::default()),
            Err(Error::Busy)
        ));
        clone.check_captured_source(head).unwrap();
        drop(clone);
        budget.increase_forecast(Usage::default()).unwrap();
        assert_eq!(budget.usage().unwrap(), usage);
    }
    #[test]
    fn public_export_job_named_outputs_exact_domain_chunk_file_and_alias_caps() {
        let (base, _, budget) = export_fixture("export-names", PolicyVersion::V1_1);
        let plan = export_plan(&base, &budget, 5, true);
        let ns = plan.namespaces.clone();
        let native_inventory = plan.native_inventory_commitment().unwrap();
        let cap = budget.reserve_export_job(plan).unwrap();
        cap.authorize_directory(&ns.output).unwrap();
        assert!(matches!(
            cap.authorize_directory(&base.join("unplanned")),
            Err(Error::Permissions)
        ));
        let chunk0 = ns.codec().join("chunk-0000.age");
        let chunk1 = ns.codec().join("chunk-0001.age");
        let chunk = Usage {
            observation_bytes: 50,
            snapshot_bytes: 50,
            native_bytes: 50,
            metadata_bytes: 50,
            files: 1,
            chunks: 1,
            ..Usage::default()
        };
        cap.authorize_output(&chunk0, chunk).unwrap();
        cap.authorize_output(&chunk1, chunk).unwrap();
        for field in 0..4 {
            let mut too_much = chunk;
            match field {
                0 => too_much.observation_bytes += 1,
                1 => too_much.snapshot_bytes += 1,
                2 => too_much.native_bytes += 1,
                _ => too_much.metadata_bytes += 1,
            }
            assert!(matches!(
                cap.authorize_output(&chunk1, too_much),
                Err(Error::Limit)
            ));
        }
        assert!(matches!(
            cap.authorize_output(&ns.codec().join("chunk-0002.age"), chunk),
            Err(Error::Permissions)
        ));
        assert!(matches!(
            cap.authorize_output(&chunk0, Usage { files: 2, ..chunk }),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_output(&chunk0, Usage { chunks: 2, ..chunk }),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_output(
                &chunk0,
                Usage {
                    audit_entries: 1,
                    ..chunk
                }
            ),
            Err(Error::Limit)
        ));
        cap.authorize_output(
            &ns.output.join("complete.json"),
            Usage {
                metadata_bytes: 1000,
                files: 1,
                ..Usage::default()
            },
        )
        .unwrap();
        assert!(matches!(
            cap.authorize_output(
                &ns.output.join("complete.json"),
                Usage {
                    metadata_bytes: 1001,
                    files: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_output(
                &ns.output.join("other.json"),
                Usage {
                    metadata_bytes: 1,
                    files: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Permissions)
        ));
        // Each native alias has its own512B/file allocation, never max(alias).
        cap.authorize_output(
            &ns.capture.join("native.age"),
            Usage {
                native_bytes: 512,
                files: 1,
                ..Usage::default()
            },
        )
        .unwrap();
        cap.authorize_output(
            &ns.capture
                .join(".llwr-export-00112233445566778899aabbccddeeff.partial"),
            Usage {
                native_bytes: 512,
                files: 1,
                ..Usage::default()
            },
        )
        .unwrap();
        assert!(matches!(
            cap.authorize_output(
                &ns.capture.join("native.age"),
                Usage {
                    native_bytes: 513,
                    files: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_native_group(
                native_inventory,
                Usage {
                    native_bytes: 1024,
                    files: 6,
                    ..Usage::default()
                }
            ),
            Err(Error::Terms)
        ));
        let seen = ns
            .capture
            .join(".llwr-export-seen-00112233445566778899aabbccddeeff");
        for number in 0..4 {
            let marker = seen.join(format!("{number:064x}"));
            cap.authorize_output(
                &marker,
                Usage {
                    files: 1,
                    ..Usage::default()
                },
            )
            .unwrap();
        }
        assert!(matches!(
            cap.authorize_output(
                &seen.join(format!("{:064x}", 4)),
                Usage {
                    files: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Limit)
        ));
    }
    #[test]
    fn public_export_job_native_aggregate_requires_exact_inventory_and_separate_tracking() {
        let (base, _, budget) = export_fixture("export-native-group", PolicyVersion::V1_1);
        let plan = export_plan(&base, &budget, 6, true);
        let ns = plan.namespaces.clone();
        let cap = budget.reserve_export_job(plan).unwrap();
        let inventory = cap.native_inventory_commitment().unwrap();
        let whole = Usage {
            native_bytes: 1024,
            files: 6,
            ..Usage::default()
        };
        assert!(matches!(
            cap.authorize_native_group([0; 32], whole),
            Err(Error::Terms)
        ));
        cap.authorize_native_group(inventory, whole).unwrap();
        cap.authorize_native_group(inventory, Usage::default())
            .unwrap();
        assert!(matches!(
            cap.authorize_native_group(inventory, Usage { files: 7, ..whole }),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_native_group(
                inventory,
                Usage {
                    native_bytes: 1025,
                    ..whole
                }
            ),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_native_group(
                inventory,
                Usage {
                    metadata_bytes: 1,
                    ..whole
                }
            ),
            Err(Error::Limit)
        ));
        assert!(matches!(
            cap.authorize_output(
                &ns.capture.join("native.age"),
                Usage {
                    native_bytes: 1,
                    files: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Terms)
        ));
        cap.authorize_output(
            &ns.capture.join("native-live-census.json"),
            Usage {
                metadata_bytes: 100,
                files: 1,
                ..Usage::default()
            },
        )
        .unwrap();
        let recorded = budget.usage().unwrap();
        let head = budget.head().unwrap();
        cap.authorize_native_group(
            inventory,
            Usage {
                native_bytes: 512,
                files: 1,
                ..Usage::default()
            },
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), recorded);
        assert_eq!(budget.head().unwrap(), head);
    }
    #[test]
    fn public_export_job_refusal_precedes_quota_authority_and_output_publication() {
        let (base, _, budget) = export_fixture("export-refusal", PolicyVersion::V1_1);
        let plan = export_plan(&base, &budget, 7, true);
        let ns = plan.namespaces.clone();
        let prior = retained_hashes(&base);
        {
            // Synthetic exact retained cap boundary; no source output or ledger
            // rewrite is used to make a financial/qualification claim.
            let mut inner = budget.0.lock().unwrap();
            inner.usage.native_bytes = 8 * GIB;
        }
        assert!(matches!(budget.reserve_export_job(plan), Err(Error::Limit)));
        assert_eq!(retained_hashes(&base), prior);
        for root in [&ns.output, &ns.capture, &ns.keyring] {
            assert!(!root.exists());
        }
        assert_eq!(budget.0.lock().unwrap().export_freeze, None);
    }
    #[test]
    fn public_export_job_failed_quota_head_has_no_capability_or_output_floor() {
        let (base, root, budget) = export_fixture("export-failed-head", PolicyVersion::V1_1);
        let plan = export_plan(&base, &budget, 8, true);
        let ns = plan.namespaces.clone();
        let before = budget.usage().unwrap();
        let head = budget.head().unwrap();
        let role = budget.role_lease().unwrap();
        let (_, _, agreement, policy) = budget.identity().unwrap();
        let prior = retained_hashes(&root.join("budget"));
        budget.0.lock().unwrap().journal.fail_after_append = true;
        assert!(matches!(
            budget.reserve_export_job(plan),
            Err(Error::Persistence)
        ));
        for path in [&ns.output, &ns.capture, &ns.keyring] {
            assert!(!path.exists());
        }
        let after = retained_hashes(&root.join("budget"));
        let extra: Vec<_> = after.keys().filter(|p| !prior.contains_key(*p)).collect();
        assert_eq!(extra.len(), 1);
        let bytes = fs::metadata(extra[0]).unwrap().len();
        // The failed append poisons this live handle. Restore only with the
        // original independently retained authority and exact identity.
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(budget.head().unwrap(), head);
        assert_eq!(
            budget.usage().unwrap(),
            before
                .checked_add(Usage {
                    metadata_bytes: bytes,
                    files: 1,
                    ..Usage::default()
                })
                .unwrap()
        );
        assert!(budget.0.lock().unwrap().export_jobs.is_empty());
        assert!(budget.0.lock().unwrap().export_freeze.is_none());
    }
    #[test]
    fn public_export_job_binary_context_replay_and_historical_v1_boundary() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for substitution in 0..12 {
                let (base, root, budget) = export_fixture("export-replay-substitution", version);
                let plan = export_plan(&base, &budget, 9, false);
                if version == PolicyVersion::V1 {
                    let before = retained_hashes(&base);
                    assert!(matches!(
                        budget.reserve_export_job(plan.clone()),
                        Err(Error::Terms)
                    ));
                    assert_eq!(retained_hashes(&base), before);
                }
                let (chain, address, agreement, policy) = budget.identity().unwrap();
                let role = budget.role_lease().unwrap();
                let origin = budget.authenticated_origin().unwrap();
                let record = ExportJobRecord {
                    context: compact_context(chain, address, agreement, policy, origin),
                    previous: budget.head().unwrap(),
                    job: plan.job_id,
                    plan: plan.digest().unwrap(),
                    source: plan.source_binding,
                    namespace: plan.namespaces.digest().unwrap(),
                    forecast: compact_forecast_digest(budget.forecast().unwrap()).unwrap(),
                    output: plan.output_usage().unwrap(),
                };
                let mut bytes = record.encode().unwrap();
                match substitution {
                    0 => {} // valid only on known corrected V11 context
                    1 => bytes.push(0),
                    2 => {
                        bytes.pop();
                    }
                    3 => bytes[EXPORT_JOB_MAGIC.len()] = 1,
                    4 => bytes[EXPORT_JOB_MAGIC.len() + 2] ^= 1, //context
                    5 => bytes[EXPORT_JOB_MAGIC.len() + 2 + 32] ^= 1, //priorhash
                    6 => bytes[EXPORT_JOB_MAGIC.len() + 2 + 7 * 32 + 7] ^= 1, //priorseq
                    7 => bytes[EXPORT_JOB_MAGIC.len() + 2 + 6 * 32] ^= 1, //forecast
                    8 => bytes
                        [EXPORT_JOB_MAGIC.len() + 2 + 3 * 32..EXPORT_JOB_MAGIC.len() + 2 + 4 * 32]
                        .fill(0), //plan
                    9 => bytes
                        [EXPORT_JOB_MAGIC.len() + 2 + 4 * 32..EXPORT_JOB_MAGIC.len() + 2 + 5 * 32]
                        .fill(0), //source
                    10 => bytes
                        [EXPORT_JOB_MAGIC.len() + 2 + 5 * 32..EXPORT_JOB_MAGIC.len() + 2 + 6 * 32]
                        .fill(0), //namespace
                    _ => {
                        let start = bytes.len() - 16;
                        bytes[start..start + 8].fill(0);
                    } //files0
                }
                let mut inner = budget.0.lock().unwrap();
                let seq = inner.journal.sequence();
                inner
                    .journal
                    .append_checked(seq, &bytes, |_, _| Ok(()))
                    .unwrap();
                drop(inner);
                drop(budget);
                let before = retained_hashes(&base);
                let opened = SharedRoleBudget::open(
                    &root,
                    &root.join("budget"),
                    &root.join("budget-keyring"),
                    policy,
                    role,
                    agreement,
                );
                if substitution == 0 && version == PolicyVersion::V1_1 {
                    assert!(opened.is_ok());
                } else {
                    assert!(matches!(opened, Err(Error::Rollback) | Err(Error::Limit)));
                }
                assert_eq!(retained_hashes(&base), before);
            }
        }
    }
    #[test]
    fn public_export_job_missing_intermediate_parent_refuses_without_mutation() {
        let (base, _, budget) = export_fixture("export-missing-parent", PolicyVersion::V1_1);
        let before = retained_hashes(&base);
        let head = budget.head().unwrap();
        let usage = budget.usage().unwrap();
        for root in 0..3 {
            let mut paths = [
                base.join("output"),
                base.join("capture"),
                base.join("wrapping"),
            ];
            paths[root] = base
                .join("missing-parent")
                .join("extra-parent")
                .join("output");
            assert!(matches!(
                ExportJobNamespaces::new(&paths[0], &paths[1], &paths[2]),
                Err(Error::Permissions)
            ));
            assert_eq!(retained_hashes(&base), before);
            assert!(!base.join("missing-parent").exists());
            for path in &paths {
                assert!(!path.exists());
            }
        }
        for unsafe_root in [
            base.join("missing-parent/.."),
            base.join(".."),
            PathBuf::from("relative-output"),
        ] {
            assert!(matches!(
                ExportJobNamespaces::new(
                    &unsafe_root,
                    &base.join("capture"),
                    &base.join("wrapping")
                ),
                Err(Error::Permissions)
            ));
            assert_eq!(retained_hashes(&base), before);
        }
        assert_eq!(budget.head().unwrap(), head);
        assert_eq!(budget.usage().unwrap(), usage);
    }
    #[test]
    fn public_export_job_physical_inode_peak_exact_and_minus_one_arithmetic() {
        for files in [0, 1, 2048, PolicyVersion::V1_1.max_files(), u64::MAX - 7] {
            let need = export_inode_peak(files).unwrap();
            assert_eq!(need, files + 7);
            validate_export_inode_capacity(need, need).unwrap();
            assert!(matches!(
                validate_export_inode_capacity(need - 1, need),
                Err(Error::Limit)
            ));
        }
        for files in [u64::MAX - 6, u64::MAX] {
            assert!(matches!(export_inode_peak(files), Err(Error::Limit)));
        }
        validate_export_inode_capacity(2, 2).unwrap();
        assert!(matches!(
            validate_export_inode_capacity(1, 2),
            Err(Error::Limit)
        ));
        // Pure boundary arithmetic only: no artificial host exhaustion or
        // claim of measured destination capacity is made by this test.
    }
    #[test]
    fn public_export_job_namespace_symlink_and_shape_refuse_before_outputs() {
        let (base, _, budget) = export_fixture("export-path-shape", PolicyVersion::V1_1);
        let plan = export_plan(&base, &budget, 10, false);
        let cap = budget.reserve_export_job(plan.clone()).unwrap();
        use std::os::unix::fs::{DirBuilderExt, symlink};
        cap.authorize_directory(&plan.namespaces.output).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&plan.namespaces.output)
            .unwrap();
        symlink(base.join("missing"), plan.namespaces.codec()).unwrap();
        let before = retained_hashes(&base.join("role"));
        assert!(matches!(
            cap.authorize_directory(&plan.namespaces.codec()),
            Err(Error::Permissions)
        ));
        assert!(matches!(
            cap.authorize_output(
                &plan.namespaces.codec().join("chunk-0000.age"),
                Usage {
                    metadata_bytes: 1,
                    files: 1,
                    chunks: 1,
                    ..Usage::default()
                }
            ),
            Err(Error::Permissions)
        ));
        assert_eq!(retained_hashes(&base.join("role")), before);
        assert_eq!(
            fs::read_link(plan.namespaces.codec()).unwrap(),
            base.join("missing")
        );
    }

    #[test]
    fn public_role_authority_exact_accounting_and_reopen_preserve_original_names() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (root, _, _) = fixture("role-authority-exact");
            let budget = budget(&root, version.digest());
            let inventory = budget.role_authority_inventory().unwrap();
            assert_eq!(inventory.members()[0].kind(), RoleAuthorityKind::Lock);
            assert_eq!(
                inventory.members()[1].kind(),
                RoleAuthorityKind::BudgetAnchor
            );
            assert_eq!(inventory.usage().files, 2);
            assert_eq!(inventory.usage().metadata_bytes, 126);
            let mut hashes = retained_hashes(&root);
            let mut inodes = Vec::new();
            for member in inventory.members() {
                let metadata = fs::symlink_metadata(member.path()).unwrap();
                assert_eq!(metadata.len(), member.bytes());
                let bytes = fs::read(member.path()).unwrap();
                assert_eq!(hash(&bytes), member.digest());
                hashes.insert(member.path().into(), member.digest());
                inodes.push((member.path().to_path_buf(), metadata.dev(), metadata.ino()));
            }
            let usage = budget.usage().unwrap();
            let physical = physical_regular_usage(&root);
            if version == PolicyVersion::V1_1 {
                assert_eq!(usage.files, physical.0 + inventory.usage().files);
                assert_eq!(
                    usage.metadata_bytes,
                    physical.1 + inventory.usage().metadata_bytes
                );
            } else {
                assert_eq!(usage.files, physical.0);
                assert_eq!(usage.metadata_bytes + 139, physical.1);
            }
            let origin = budget.authenticated_origin().unwrap();
            let head = budget.head().unwrap();
            let forecast = budget.forecast().unwrap();
            let role = budget.role_lease().unwrap();
            let agreement = budget.identity().unwrap().2;
            drop(budget);
            let reopened = SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                version.digest(),
                role,
                agreement,
            )
            .unwrap();
            assert_eq!(reopened.usage().unwrap(), usage);
            assert_eq!(reopened.forecast().unwrap(), forecast);
            assert_eq!(reopened.authenticated_origin().unwrap(), origin);
            assert_eq!(reopened.head().unwrap(), head);
            for (path, digest) in hashes {
                assert_eq!(hash(&fs::read(path).unwrap()), digest);
            }
            for (path, dev, ino) in inodes {
                let metadata = fs::symlink_metadata(path).unwrap();
                assert_eq!((metadata.dev(), metadata.ino()), (dev, ino));
            }
        }
    }
    #[test]
    fn public_role_authority_historical_reader_never_creates_missing_host_names() {
        let (root, dir, key) = fixture("role-authority-historical");
        let address = hash(root.as_os_str().as_bytes())[..20].try_into().unwrap();
        let host = Path::new("/tmp").join(format!("cec-eth-account-ownership-{}", unsafe {
            libc::geteuid()
        }));
        let lock = host.join(format!("account-11155111-{}.lock", hex::encode(address)));
        let anchor = host.join(format!("account-11155111-{}.budget", hex::encode(address)));
        assert!(!lock.exists() && !anchor.exists());
        assert!(matches!(
            RoleLease::acquire_existing(11155111, address),
            Err(Error::Io)
        ));
        assert!(!lock.exists() && !anchor.exists());
        let role = RoleLease::acquire(11155111, address).unwrap();
        let policy = PolicyVersion::V1_1.digest();
        let agreement = hash(root.as_os_str().as_bytes());
        // Earlier corrected-companion V1_1 records have no host marker. They
        // retain their original accounting only through the sealed reader.
        let record = BudgetRecord {
            accounting_revision: Some(1),
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: role.chain(),
            address,
            agreement,
            policy,
            forecast: Usage::default(),
            ticket: None,
            native_census: None,
            native_reservation: None,
            external_reservation: None,
        };
        let journal = EncryptedJournal::create_domain_accounted(
            &dir,
            &key,
            &serde_json::to_vec(&record).unwrap(),
            BUDGET_DOMAIN,
            |_, _, _| Ok(()),
        )
        .unwrap();
        let head = journal.head();
        drop(journal);
        drop(role);
        let role = RoleLease::acquire_existing(11155111, address).unwrap();
        let original = retained_hashes(&root);
        let lock_inode = fs::metadata(&lock).unwrap().ino();
        assert!(matches!(
            SharedRoleBudget::open(&root, &dir, &key, policy, role.clone(), agreement),
            Err(Error::Rollback)
        ));
        assert!(!anchor.exists());
        let reader =
            SharedRoleBudget::open_historical_reader(&root, &dir, &key, policy, role, agreement)
                .unwrap();
        let physical = physical_regular_usage(&root);
        assert_eq!(reader.usage().unwrap().files, physical.0);
        assert_eq!(reader.usage().unwrap().metadata_bytes, physical.1);
        assert_eq!(reader.head().unwrap(), (1, head));
        assert_eq!(reader.authenticated_origin().unwrap(), head);
        assert!(matches!(reader.role_authority_inventory(), Err(Error::Io)));
        assert!(!anchor.exists());
        assert_eq!(fs::metadata(&lock).unwrap().ino(), lock_inode);
        assert_eq!(retained_hashes(&root), original);
    }
    #[test]
    fn public_role_authority_shape_refuses_before_any_new_ledger_publication() {
        use std::os::unix::fs::PermissionsExt;
        let (root, _, _) = fixture("role-authority-shape");
        let budget = budget(&root, PolicyVersion::V1_1.digest());
        let role = budget.role_lease().unwrap();
        let lock = role.0.anchor.with_extension("lock");
        // The host lock can be on a different filesystem from the role root.
        // A unique exact sibling preserves genuine hardlink/inode semantics.
        let alias = lock.with_extension("owned-alias");
        let original = retained_hashes(&root);
        let anchor = fs::read(&role.0.anchor).unwrap();
        let refused = || {
            assert!(budget.usage().is_err());
            assert!(
                budget
                    .increase_forecast(Usage {
                        metadata_bytes: 1,
                        ..Usage::default()
                    })
                    .is_err()
            );
        };
        fs::hard_link(&lock, &alias).unwrap();
        refused();
        fs::remove_file(&alias).unwrap();
        role.0._file.set_len(1).unwrap();
        refused();
        role.0._file.set_len(0).unwrap();
        fs::rename(&lock, &alias).unwrap();
        crate::store::write_new(&lock, &[]).unwrap();
        refused();
        fs::remove_file(&lock).unwrap();
        fs::rename(&alias, &lock).unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
        refused();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        let mut altered = anchor.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        fs::write(&role.0.anchor, &altered).unwrap();
        assert!(matches!(budget.usage(), Err(Error::Rollback)));
        fs::write(&role.0.anchor, &anchor).unwrap();
        assert!(budget.usage().is_ok());
        assert_eq!(retained_hashes(&root), original);
    }
    #[test]
    fn public_role_authority_dangling_anchor_refuses_before_initial_ledger_publication() {
        let (root, dir, key) = fixture("role-authority-dangling");
        let role = RoleLease::acquire(
            11155111,
            hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
        )
        .unwrap();
        let missing = role.0.anchor.with_extension("never-created-target");
        assert!(!missing.exists());
        std::os::unix::fs::symlink(&missing, &role.0.anchor).unwrap();
        let lock = role.0.anchor.with_extension("lock");
        let lock_inode = fs::metadata(&lock).unwrap().ino();
        assert!(matches!(
            SharedRoleBudget::create(
                &root,
                &dir,
                &key,
                PolicyVersion::V1_1.digest(),
                Usage::default(),
                role.clone(),
                hash(root.as_os_str().as_bytes())
            ),
            Err(Error::Rollback)
        ));
        assert!(!dir.exists() && !key.exists());
        assert!(retained_hashes(&root).is_empty());
        assert!(
            fs::symlink_metadata(&role.0.anchor)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&role.0.anchor).unwrap(), missing);
        assert_eq!(fs::metadata(&lock).unwrap().ino(), lock_inode);
        // This exact alias belongs only to this negative fixture. No retained
        // budget, key or history has been published or removed.
        fs::remove_file(&role.0.anchor).unwrap();
    }
    #[test]
    fn public_role_authority_marker_is_nonnullable_once_only_and_version_bound() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for marker in [
                serde_json::Value::Null,
                serde_json::json!({"revision":1,"allocation":Usage { metadata_bytes:126,files:2,..Usage::default() }}),
            ] {
                let (root, _, _) = fixture("role-authority-marker");
                let budget = budget(&root, version.digest());
                let role = budget.role_lease().unwrap();
                let agreement = budget.identity().unwrap().2;
                let record = BudgetRecord {
                    accounting_revision: accounting_revision(version),
                    role_authority: None,
                    domain: BUDGET_DOMAIN.into(),
                    chain: role.chain(),
                    address: role.address(),
                    agreement,
                    policy: version.digest(),
                    forecast: Usage::default(),
                    ticket: None,
                    native_census: None,
                    native_reservation: None,
                    external_reservation: None,
                };
                let mut value = serde_json::to_value(record).unwrap();
                value["role_authority"] = marker;
                {
                    let mut inner = budget.0.lock().unwrap();
                    let seq = inner.journal.sequence();
                    inner
                        .journal
                        .append_checked(seq, &serde_json::to_vec(&value).unwrap(), |_, _| Ok(()))
                        .unwrap();
                }
                drop(budget);
                let original = retained_hashes(&root);
                assert!(matches!(
                    SharedRoleBudget::open(
                        &root,
                        &root.join("budget"),
                        &root.join("budget-keyring"),
                        version.digest(),
                        role,
                        agreement
                    ),
                    Err(Error::Rollback)
                ));
                assert_eq!(retained_hashes(&root), original);
            }
        }
    }
    #[test]
    fn public_compact_native_reservation_failed_head_retains_orphan_without_floor() {
        let (root, _, _) = fixture("compact-native-failed-head");
        let policy = PolicyVersion::V1_1.digest();
        let budget = budget(&root, policy);
        let roots = vec![NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        budget
            .observe_live_native_census(Usage::default(), [88; 32], &roots, WriteClass::Routine)
            .unwrap();
        let before = budget.usage().unwrap();
        let head = budget.head().unwrap();
        let origin = budget.authenticated_origin().unwrap();
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        let authority = hash(&fs::read(&role.0.anchor).unwrap());
        let prior = retained_hashes(&root.join("budget"));
        budget.0.lock().unwrap().journal.fail_after_append = true;
        assert!(matches!(
            budget.reserve_native_growth(
                Usage::default(),
                Usage {
                    native_bytes: 256,
                    files: 2,
                    ..Usage::default()
                },
                [88; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Persistence)
        ));
        drop(budget);
        let all = retained_hashes(&root.join("budget"));
        let extra: Vec<_> = all.keys().filter(|p| !prior.contains_key(*p)).collect();
        assert_eq!(extra.len(), 1);
        let bytes = fs::metadata(extra[0]).unwrap().len();
        let reopened = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(reopened.head().unwrap(), head);
        assert_eq!(reopened.authenticated_origin().unwrap(), origin);
        assert_eq!(reopened.native_reservation_floor().unwrap(), None);
        assert_eq!(
            reopened.usage().unwrap(),
            before
                .checked_add(Usage {
                    metadata_bytes: bytes,
                    files: 1,
                    ..Usage::default()
                })
                .unwrap()
        );
        assert_eq!(
            hash(&fs::read(reopened.role_lease().unwrap().0.anchor.clone()).unwrap()),
            authority
        );
        for (path, digest) in prior {
            assert_eq!(hash(&fs::read(path).unwrap()), digest);
        }
    }
    #[test]
    fn public_compact_native_reservation_authenticated_substitutions_refuse_without_writes() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for variant in ["context", "forecast", "short", "class", "descending"] {
                let (root, _, _) = fixture("compact-native-substitution");
                let budget = budget(&root, version.digest());
                let roots = vec![NativeCensusRoot {
                    member: "wallet".into(),
                    domain: NativeCensusDomain::Native,
                }];
                let current = Usage {
                    native_bytes: 64,
                    files: 1,
                    ..Usage::default()
                };
                budget
                    .observe_live_native_census(current, [89; 32], &roots, WriteClass::Routine)
                    .unwrap();
                let role = budget.role_lease().unwrap();
                let agreement = budget.identity().unwrap().2;
                let origin = budget.authenticated_origin().unwrap();
                let census = budget.0.lock().unwrap().native_census.clone().unwrap();
                let reservation = NativeCensusRecord {
                    high_water: Usage {
                        native_bytes: 128,
                        files: 2,
                        ..Usage::default()
                    },
                    ..census.clone()
                };
                // Even an authenticated AGE frame cannot introduce the new
                // payload into V1, or substitute context/current forecast/floor.
                let mut raw = encode_compact_native(
                    role.chain(),
                    role.address(),
                    agreement,
                    PolicyVersion::V1_1.digest(),
                    origin,
                    &census,
                    Usage::default(),
                    &reservation,
                )
                .unwrap();
                match variant {
                    "context" => raw[COMPACT_NATIVE_MAGIC.len() + 2] ^= 1,
                    "forecast" => raw[COMPACT_NATIVE_MAGIC.len() + 2 + 64] ^= 1,
                    "short" => {
                        raw.pop();
                    }
                    "class" => {
                        let last = raw.len() - 1;
                        raw[last] = 2;
                    }
                    "descending" => {
                        let offset = COMPACT_NATIVE_MAGIC.len() + 2 + 96;
                        raw[offset..offset + 32].fill(0);
                    }
                    _ => unreachable!(),
                }
                {
                    let mut inner = budget.0.lock().unwrap();
                    let seq = inner.journal.sequence();
                    inner
                        .journal
                        .append_checked(seq, &raw, |_, _| Ok(()))
                        .unwrap();
                }
                drop(budget);
                let original = retained_hashes(&root);
                assert!(
                    matches!(
                        SharedRoleBudget::open(
                            &root,
                            &root.join("budget"),
                            &root.join("budget-keyring"),
                            version.digest(),
                            role,
                            agreement
                        ),
                        Err(Error::Rollback)
                    ),
                    "{version:?} {variant}"
                );
                assert_eq!(retained_hashes(&root), original);
            }
        }
    }
    #[test]
    fn public_compact_native_reservation_mixed_history_replays_exact_debits() {
        let (root, _, _) = fixture("compact-native-mixed");
        let policy = PolicyVersion::V1_1.digest();
        let budget = budget(&root, policy);
        let roots = vec![NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        budget
            .observe_live_native_census(Usage::default(), [81; 32], &roots, WriteClass::Routine)
            .unwrap();
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        let origin = budget.authenticated_origin().unwrap();
        // Retain an authenticated full JSON row emitted by the historical
        // reservation encoder. The new row must extend rather than rewrite it.
        {
            let mut inner = budget.0.lock().unwrap();
            let reservation = NativeCensusRecord {
                binding: [81; 32],
                roots: roots.clone(),
                high_water: Usage {
                    native_bytes: 64,
                    files: 2,
                    ..Usage::default()
                },
                class: WriteClass::Routine,
            };
            let full = BudgetRecord {
                accounting_revision: accounting_revision(inner.version),
                role_authority: None,
                domain: BUDGET_DOMAIN.into(),
                chain: role.chain(),
                address: role.address(),
                agreement,
                policy,
                forecast: inner.forecast,
                ticket: None,
                native_census: None,
                native_reservation: Some(reservation),
                external_reservation: None,
            };
            let seq = inner.journal.sequence();
            inner
                .journal
                .append_checked(seq, &serde_json::to_vec(&full).unwrap(), |_, _| Ok(()))
                .unwrap();
        }
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role.clone(),
            agreement,
        )
        .unwrap();
        let original_files: Vec<_> = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| {
                let path = p.unwrap().path();
                (path.clone(), hash(&fs::read(path).unwrap()))
            })
            .collect();
        let before = budget.usage().unwrap();
        budget
            .reserve_native_growth(
                Usage::default(),
                Usage {
                    native_bytes: 128,
                    files: 3,
                    ..Usage::default()
                },
                [81; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
        let usage = budget.usage().unwrap();
        let forecast = budget.forecast().unwrap();
        let head = budget.head().unwrap();
        assert_eq!(budget.authenticated_origin().unwrap(), origin);
        assert_eq!(usage.native_bytes - before.native_bytes, 64);
        assert_eq!(usage.files - before.files, 2); // one floor name + one AGE name
        for (path, digest) in original_files {
            assert_eq!(hash(&fs::read(path).unwrap()), digest);
        }
        drop(budget);
        let mut full_size = 0;
        let mut compact_cipher = 0;
        let journal = EncryptedJournal::open_replay_accounted(
            &root.join("budget"),
            &root.join("budget-keyring"),
            BUDGET_DOMAIN,
            |_, raw, cipher, _, _| {
                if raw.starts_with(COMPACT_NATIVE_MAGIC) {
                    assert_eq!(raw.len(), COMPACT_NATIVE_LEN);
                    compact_cipher = cipher as u64;
                } else {
                    let r: BudgetRecord = serde_json::from_slice(raw).unwrap();
                    if r.native_reservation.is_some() {
                        full_size = cipher as u64;
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        drop(journal);
        assert!(compact_cipher > 0 && compact_cipher < full_size);
        assert_eq!(usage.metadata_bytes - before.metadata_bytes, compact_cipher);
        let reopened = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(reopened.usage().unwrap(), usage);
        assert_eq!(reopened.forecast().unwrap(), forecast);
        assert_eq!(reopened.head().unwrap(), head);
        assert_eq!(reopened.authenticated_origin().unwrap(), origin);
        assert_eq!(
            reopened
                .native_reservation_floor()
                .unwrap()
                .unwrap()
                .native_bytes,
            128
        );
    }
    #[test]
    fn public_compact_native_reservation_strict_context_forecast_and_shape() {
        let census = NativeCensusRecord {
            binding: [82; 32],
            roots: vec![NativeCensusRoot {
                member: "wallet".into(),
                domain: NativeCensusDomain::Native,
            }],
            high_water: Usage::default(),
            class: WriteClass::Routine,
        };
        let reservation = NativeCensusRecord {
            high_water: Usage {
                native_bytes: 128,
                files: 2,
                native_heights: 1,
                ..Usage::default()
            },
            ..census.clone()
        };
        let forecast = Usage {
            files: 64,
            ..Usage::default()
        };
        let raw = encode_compact_native(
            11155111,
            [83; 20],
            [84; 32],
            PolicyVersion::V1_1.digest(),
            [85; 32],
            &census,
            forecast,
            &reservation,
        )
        .unwrap();
        assert_eq!(raw.len(), COMPACT_NATIVE_LEN);
        let decode = |bytes: &[u8]| {
            decode_compact_native(
                bytes,
                11155111,
                [83; 20],
                [84; 32],
                PolicyVersion::V1_1.digest(),
                [85; 32],
                &census,
                forecast,
            )
        };
        assert_eq!(decode(&raw).unwrap().high_water, reservation.high_water);
        for index in [
            0,
            COMPACT_NATIVE_MAGIC.len(),
            COMPACT_NATIVE_MAGIC.len() + 2,
            COMPACT_NATIVE_MAGIC.len() + 2 + 32,
            COMPACT_NATIVE_MAGIC.len() + 2 + 64,
            COMPACT_NATIVE_LEN - 1,
        ] {
            let mut wrong = raw.to_vec();
            wrong[index] ^= 0x80;
            assert!(decode(&wrong).is_err());
        }
        assert!(decode(&raw[..raw.len() - 1]).is_err());
        let mut extra = raw.to_vec();
        extra.push(0);
        assert!(decode(&extra).is_err());
        assert!(
            decode_compact_native(
                &raw,
                11155111,
                [83; 20],
                [84; 32],
                PolicyVersion::V1.digest(),
                [85; 32],
                &census,
                forecast
            )
            .is_err()
        );
        assert!(
            decode_compact_native(
                &raw,
                11155111,
                [83; 20],
                [84; 32],
                PolicyVersion::V1_1.digest(),
                [86; 32],
                &census,
                forecast
            )
            .is_err()
        );
        assert!(
            decode_compact_native(
                &raw,
                11155111,
                [83; 20],
                [84; 32],
                PolicyVersion::V1_1.digest(),
                [85; 32],
                &census,
                Usage::default()
            )
            .is_err()
        );
        let mut changed = census.clone();
        changed.roots[0].member = "other".into();
        assert!(
            decode_compact_native(
                &raw,
                11155111,
                [83; 20],
                [84; 32],
                PolicyVersion::V1_1.digest(),
                [85; 32],
                &changed,
                forecast
            )
            .is_err()
        );
    }
    #[test]
    fn journal_companion_accounting_matches_physical_create_append_and_restart() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (root, _, _) = fixture("companion-exact");
            let policy = version.digest();
            let budget = budget(&root, policy);
            let source = budget.0.lock().unwrap().last_projection_source;
            let host = budget.role_authority_inventory().unwrap().usage();
            assert_eq!(
                source.metadata_bytes,
                if version == PolicyVersion::V1_1 {
                    139 + host.metadata_bytes
                } else {
                    0
                }
            );
            let mut journals = Vec::new();
            for n in 0..3 {
                let dir = root.join(format!("journal-{n}"));
                let key = root.join(format!("keys-{n}"));
                let mut journal = PublicJournal::create(
                    &dir,
                    &key,
                    policy,
                    &0u64.to_be_bytes(),
                    "ACCEPTED",
                    Usage::default(),
                    budget.clone(),
                )
                .unwrap();
                assert_eq!(journal.usage().files, 4);
                assert_eq!(
                    journal.usage().metadata_bytes,
                    if version == PolicyVersion::V1_1 {
                        139
                    } else {
                        0
                    }
                );
                journal
                    .append_observation(
                        journal.sequence(),
                        journal.state_digest(),
                        &1u64.to_be_bytes(),
                        hash(&1u64.to_be_bytes()),
                        "OBSERVED",
                        WriteClass::Routine,
                    )
                    .unwrap();
                journals.push(journal);
            }
            let actual = physical_regular_usage(&root);
            let usage = budget.usage().unwrap();
            let charged_host = if version == PolicyVersion::V1_1 {
                host
            } else {
                Usage::default()
            };
            assert_eq!(actual.0 + charged_host.files, usage.files);
            assert_eq!(
                actual.1 + charged_host.metadata_bytes - usage.total_bytes().unwrap(),
                if version == PolicyVersion::V1_1 {
                    0
                } else {
                    556
                }
            );
            // Establish the current measured source once, then prove reopening
            // and an unchanged recheck cannot invent companion growth.
            budget
                .update_measured_projection(usage, 30, 172770)
                .unwrap();
            let original_forecast = budget.forecast().unwrap();
            let usage = budget.usage().unwrap();
            let source = budget.0.lock().unwrap().last_projection_source;
            let baseline = usage;
            let role = budget.role_lease().unwrap();
            drop(journals);
            drop(budget);
            let budget = SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                policy,
                role,
                hash(root.as_os_str().as_bytes()),
            )
            .unwrap();
            assert_eq!(budget.usage().unwrap(), usage);
            assert_eq!(budget.0.lock().unwrap().last_projection_source, source);
            for n in 0..3 {
                let mut value = 0;
                let journal = PublicJournal::open(
                    &root.join(format!("journal-{n}")),
                    &root.join(format!("keys-{n}")),
                    policy,
                    |r| apply(&mut value, r),
                    budget.clone(),
                )
                .unwrap();
                assert_eq!(value, 1);
                assert_eq!(journal.usage().files, 5);
            }
            let before = budget.head().unwrap();
            budget
                .update_measured_projection(baseline, 30, 172770)
                .unwrap();
            assert_eq!(
                budget.head().unwrap(),
                before,
                "unchanged physical source cannot project static companions as growth"
            );
            assert_eq!(budget.forecast().unwrap(), original_forecast);
        }
    }
    #[test]
    fn journal_companion_quota_is_checked_before_any_authority_publication() {
        let (_, dir, key) = fixture("companion-quota");
        let mut checked = false;
        let result = EncryptedJournal::create_domain_accounted(
            &dir,
            &key,
            b"state",
            DOMAIN,
            |_, _, companions| {
                assert_eq!(companions, 139);
                checked = true;
                assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
                assert_eq!(fs::read_dir(&key).unwrap().count(), 0);
                Usage {
                    metadata_bytes: GIB - 138,
                    files: 3,
                    ..Usage::default()
                }
                .checked_add(Usage {
                    metadata_bytes: companions,
                    ..Usage::default()
                })?
                .validate_for_policy(WriteClass::Routine, PolicyVersion::V1_1)
            },
        );
        assert!(checked);
        assert!(matches!(result, Err(Error::Limit)));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&key).unwrap().count(), 0);
    }
    #[test]
    fn journal_companion_failed_publication_preserves_authenticated_precharge() {
        let (root, dir, key) = fixture("companion-persistence");
        let policy = PolicyVersion::V1_1.digest();
        let budget = budget(&root, policy);
        let prior = budget.usage().unwrap();
        let result = EncryptedJournal::create_domain_accounted(
            &dir,
            &key,
            b"state",
            DOMAIN,
            |seq, cipher, companions| {
                budget.charge(
                    "journal",
                    seq,
                    hash(cipher),
                    Usage {
                        snapshot_bytes: cipher.len() as u64,
                        snapshots: 1,
                        metadata_bytes: companions,
                        files: 4,
                        audit_entries: 1,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                )?;
                assert!(!key.join("identity.txt").exists());
                assert!(!key.join("writer.lock").exists());
                fs::remove_dir(&key).map_err(|_| Error::Io)
            },
        );
        assert!(matches!(result, Err(Error::Io)));
        let charged = budget.usage().unwrap();
        assert!(charged.total_bytes().unwrap() > prior.total_bytes().unwrap() + 139);
        assert_eq!(charged.files, prior.files + 5);
        assert_eq!(charged.snapshots, 1);
        let role = budget.role_lease().unwrap();
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            hash(root.as_os_str().as_bytes()),
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), charged);
        assert!(!key.exists());
    }
    #[test]
    fn journal_companion_revision_refuses_unmarked_mixed_and_explicit_legacy_markers() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for marker in [
                serde_json::Value::Null,
                serde_json::json!(0),
                serde_json::json!(1),
                serde_json::json!(2),
                serde_json::json!("1"),
            ] {
                let (root, dir, key) = fixture("companion-revision");
                let role = RoleLease::acquire(
                    11155111,
                    hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
                )
                .unwrap();
                let agreement = hash(root.as_os_str().as_bytes());
                let valid = BudgetRecord {
                    accounting_revision: accounting_revision(version),
                    role_authority: if version == PolicyVersion::V1_1 {
                        Some(RoleAuthorityAccounting {
                            revision: 1,
                            allocation: role
                                .prepared_authority_usage(agreement, version.digest())
                                .unwrap(),
                        })
                    } else {
                        None
                    },
                    domain: BUDGET_DOMAIN.into(),
                    chain: role.chain(),
                    address: role.address(),
                    agreement,
                    policy: version.digest(),
                    forecast: Usage::default(),
                    ticket: None,
                    native_census: None,
                    native_reservation: None,
                    external_reservation: None,
                };
                let raw = serde_json::to_vec(&valid).unwrap();
                let mut journal = create_accounted_journal(
                    version,
                    &dir,
                    &key,
                    &raw,
                    BUDGET_DOMAIN,
                    |_, _, _| Ok(()),
                )
                .unwrap();
                let mut expected = serde_json::to_value(&valid).unwrap();
                expected.as_object_mut().unwrap().remove("role_authority");
                let mut wrong = expected.clone();
                wrong["accounting_revision"] = marker;
                if wrong == expected {
                    wrong.as_object_mut().unwrap().remove("accounting_revision");
                }
                journal
                    .append_checked(1, &serde_json::to_vec(&wrong).unwrap(), |_, _| Ok(()))
                    .unwrap();
                drop(journal);
                assert!(matches!(
                    SharedRoleBudget::open(&root, &dir, &key, version.digest(), role, agreement),
                    Err(Error::Rollback)
                ));
            }
        }
        let (root, dir, key) = fixture("unmarked-v11");
        let role = RoleLease::acquire(
            11155111,
            hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
        )
        .unwrap();
        let agreement = hash(root.as_os_str().as_bytes());
        let record = BudgetRecord {
            accounting_revision: None,
            role_authority: None,
            domain: BUDGET_DOMAIN.into(),
            chain: role.chain(),
            address: role.address(),
            agreement,
            policy: PolicyVersion::V1_1.digest(),
            forecast: Usage::default(),
            ticket: None,
            native_census: None,
            native_reservation: None,
            external_reservation: None,
        };
        let journal = EncryptedJournal::create_domain(
            &dir,
            &key,
            &serde_json::to_vec(&record).unwrap(),
            BUDGET_DOMAIN,
            |_, _| Ok(()),
        )
        .unwrap();
        drop(journal);
        let physical = physical_regular_usage(&root);
        assert!(matches!(
            SharedRoleBudget::open(
                &root,
                &dir,
                &key,
                PolicyVersion::V1_1.digest(),
                role,
                agreement
            ),
            Err(Error::Rollback)
        ));
        assert_eq!(
            physical_regular_usage(&root),
            physical,
            "old candidate histories are not upgraded"
        );
    }
    #[test]
    fn journal_companion_replay_refuses_unaccounted_temporary_and_nonzero_lock() {
        for extra in [".current-head.failed.tmp", "writer.lock"] {
            let (root, _, _) = fixture("companion-shape");
            let policy = PolicyVersion::V1_1.digest();
            let budget = budget(&root, policy);
            let role = budget.role_lease().unwrap();
            drop(budget);
            let key = root.join("budget-keyring");
            if extra == "writer.lock" {
                use std::io::Write;
                fs::OpenOptions::new()
                    .append(true)
                    .open(key.join(extra))
                    .unwrap()
                    .write_all(b"x")
                    .unwrap();
            } else {
                crate::store::write_new(&key.join(extra), b"uncommitted authority").unwrap();
            }
            assert!(matches!(
                SharedRoleBudget::open(
                    &root,
                    &root.join("budget"),
                    &key,
                    policy,
                    role,
                    hash(root.as_os_str().as_bytes())
                ),
                Err(Error::Rollback)
            ));
        }
    }
    #[test]
    fn versioned_file_boundaries_preserve_other_partitions() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let routine = Usage {
                files: version.routine_files(),
                ..Usage::default()
            };
            routine
                .validate_for_policy(WriteClass::Routine, version)
                .unwrap();
            assert_eq!(
                routine.watermark_for_policy(version).unwrap(),
                Watermark::RecoveryOnly
            );
            assert_eq!(
                Usage {
                    files: routine.files + 1,
                    ..routine
                }
                .validate_for_policy(WriteClass::Routine, version),
                Err(Error::Limit)
            );
            let hard = Usage {
                files: version.max_files(),
                ..Usage::default()
            };
            hard.validate_for_policy(WriteClass::EssentialRecovery, version)
                .unwrap();
            assert_eq!(
                Usage {
                    files: hard.files + 1,
                    ..hard
                }
                .validate_for_policy(WriteClass::EssentialRecovery, version),
                Err(Error::Limit)
            );
            assert_eq!(version.max_files() - version.routine_files(), 8192);
            // Count admission uses the complete routine partition, independent of
            // the unchanged 50% domain byte watermark.
            routine.admission_for_policy(version).unwrap();
            assert_eq!(
                Usage {
                    metadata_bytes: GIB / 2 + 1,
                    ..routine
                }
                .admission_for_policy(version),
                Err(Error::Limit)
            );
            for (usage, class) in [
                (
                    Usage {
                        audit_entries: 122881,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                ),
                (
                    Usage {
                        audit_entries: MAX_AUDIT + 1,
                        ..Usage::default()
                    },
                    WriteClass::EssentialRecovery,
                ),
                (
                    Usage {
                        observation_records: 61441,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                ),
                (
                    Usage {
                        snapshots: 257,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                ),
                (
                    Usage {
                        chunks: 1921,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                ),
                (
                    Usage {
                        native_heights: 65537,
                        ..Usage::default()
                    },
                    WriteClass::EssentialRecovery,
                ),
                (
                    Usage {
                        observation_bytes: 4 * GIB + 1,
                        ..Usage::default()
                    },
                    WriteClass::EssentialRecovery,
                ),
            ] {
                assert_eq!(usage.validate_for_policy(class, version), Err(Error::Limit));
            }
        }
        let enlarged = Usage {
            files: 225420,
            ..Usage::default()
        };
        assert_eq!(enlarged.validate(WriteClass::Routine), Err(Error::Limit));
        enlarged
            .validate_for_policy(WriteClass::Routine, PolicyVersion::V1_1)
            .unwrap();
        assert_eq!(
            enlarged.watermark_for_policy(PolicyVersion::V1_1).unwrap(),
            Watermark::Normal
        );
    }
    #[test]
    fn v1_1_shared_file_reserve_counts_ledger_and_survives_replay() {
        let (root, _, _) = fixture("v1-1-file-reserve");
        let version = PolicyVersion::V1_1;
        let policy = version.digest();
        let budget = budget(&root, policy);
        let initial = budget.usage().unwrap();
        // Allocation, quota AGE and one reusable sequential head-temp slot
        // share the selected quota. A failed effect cannot refund its ticket.
        budget
            .charge(
                "synthetic-failed-effect",
                1,
                [1; 32],
                Usage {
                    files: version.routine_files() - initial.files - 2,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        let routine = budget.usage().unwrap();
        assert_eq!(routine.files, version.routine_files() - 1);
        assert!(routine.metadata_bytes > initial.metadata_bytes);
        let routine_head = budget.head().unwrap();
        assert_eq!(
            budget.charge(
                "next-routine",
                1,
                [2; 32],
                Usage::default(),
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(budget.head().unwrap(), routine_head);
        assert_eq!(budget.usage().unwrap(), routine);
        // 8193 retained slots remain; one quota AGE and one temporary slot
        // admit exactly 8191 recovery effect paths.
        budget
            .charge(
                "synthetic-recovery",
                1,
                [3; 32],
                Usage {
                    files: 8191,
                    ..Usage::default()
                },
                WriteClass::EssentialRecovery,
            )
            .unwrap();
        let hard = budget.usage().unwrap();
        assert_eq!(hard.files, version.max_files() - 1);
        let hard_head = budget.head().unwrap();
        assert_eq!(
            budget.charge(
                "past-hard",
                1,
                [4; 32],
                Usage::default(),
                WriteClass::EssentialRecovery
            ),
            Err(Error::Limit)
        );
        assert_eq!(budget.head().unwrap(), hard_head);
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        drop(budget);
        // A caller cannot reinterpret v1.1 retained capacity as v1 (or vice versa).
        assert!(matches!(
            SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                PolicyVersion::V1.digest(),
                role.clone(),
                agreement
            ),
            Err(Error::Rollback)
        ));
        let reopened = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(reopened.policy_version().unwrap(), version);
        assert_eq!(reopened.usage().unwrap(), hard);
        assert_eq!(reopened.head().unwrap(), hard_head);
        assert_eq!(reopened.allocations().unwrap().len(), 2);
        assert!(reopened.same_budget(&reopened.clone()));
        reopened.export_preflight(hard).unwrap();
        reopened
            .export_preflight(Usage {
                files: version.max_files(),
                ..hard
            })
            .unwrap();
        assert_eq!(
            reopened.export_preflight(Usage {
                files: version.max_files() + 1,
                ..hard
            }),
            Err(Error::Limit)
        );
    }
    #[test]
    fn policy_selection_rejects_unknown_before_creating_budget() {
        let (root, directory, keyring) = fixture("unknown-policy");
        let role = RoleLease::acquire(
            11155111,
            hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
        )
        .unwrap();
        assert!(
            SharedRoleBudget::create(
                &root,
                &directory,
                &keyring,
                [0xff; 32],
                Usage::default(),
                role,
                hash(root.as_os_str().as_bytes())
            )
            .is_err()
        );
        assert!(!directory.exists());
        assert!(!keyring.exists());
    }
    #[test]
    fn v1_1_native_census_fit_and_named_hardlinks_preserve_counters() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (root, _, _) = fixture("versioned-native-census");
            let policy = version.digest();
            let budget = budget(&root, policy);
            let native = root.join("native");
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
            crate::store::write_new(&native.join("original"), &[1; 64]).unwrap();
            fs::hard_link(native.join("original"), native.join("alias")).unwrap();
            let roots = [NativeCensusRoot {
                member: "native".into(),
                domain: NativeCensusDomain::Native,
            }];
            let measured = measure_live_native_census(&root, &roots, 11520).unwrap();
            assert_eq!(measured.usage.files, 2);
            assert_eq!(measured.usage.native_bytes, 128);
            assert_eq!(measured.unique_file_inodes, 1);
            // Synthetic count-only policy test, not a fresh workload qualification.
            let complete = Usage {
                files: 225420,
                native_bytes: 646471607,
                ..measured.usage
            };
            let prior = budget.usage().unwrap();
            let prior_head = budget.head().unwrap();
            let result =
                budget.observe_live_native_census(complete, [5; 32], &roots, WriteClass::Routine);
            if version == PolicyVersion::V1 {
                assert_eq!(result, Err(Error::Limit));
                assert_eq!(budget.head().unwrap(), prior_head);
                assert_eq!(budget.usage().unwrap(), prior);
                continue;
            }
            result.unwrap();
            assert_eq!(
                budget.usage().unwrap().files,
                prior.files + complete.files + 1
            );
            budget.increase_forecast(complete).unwrap();
            assert!(budget.exposure_capacity().unwrap());
            let usage = budget.usage().unwrap();
            let role = budget.role_lease().unwrap();
            let agreement = budget.identity().unwrap().2;
            drop(budget);
            let reopened = SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                policy,
                role,
                agreement,
            )
            .unwrap();
            assert_eq!(reopened.usage().unwrap(), usage);
            assert_eq!(reopened.live_native_census().unwrap().unwrap().2, complete);
            reopened.export_preflight(complete).unwrap();
        }
    }
    #[test]
    fn quota_partitions_and_watermarks_independent() {
        let fields: [fn(&mut Usage); 6] = [
            |u| u.observation_records = 61441,
            |u| u.snapshots = 257,
            |u| u.audit_entries = 122881,
            |u| u.files = 122881,
            |u| u.chunks = 1921,
            |u| u.metadata_bytes = GIB + 1,
        ];
        for set in fields {
            let mut usage = Usage::default();
            set(&mut usage);
            assert_eq!(usage.validate(WriteClass::Routine), Err(Error::Limit));
            usage.validate(WriteClass::EssentialRecovery).unwrap();
        }
        for set in [
            |u: &mut Usage| u.observation_records = 65537,
            |u: &mut Usage| u.snapshots = 385,
            |u: &mut Usage| u.audit_entries = 131073,
            |u: &mut Usage| u.files = 131073,
            |u: &mut Usage| u.chunks = 2049,
            |u: &mut Usage| u.native_heights = 65537,
        ] {
            let mut usage = Usage::default();
            set(&mut usage);
            assert_eq!(
                usage.validate(WriteClass::EssentialRecovery),
                Err(Error::Limit)
            );
        }
        for set in [
            |u: &mut Usage| u.observation_bytes = 4 * GIB + 1,
            |u: &mut Usage| u.snapshot_bytes = 2 * GIB + 1,
            |u: &mut Usage| u.native_bytes = 8 * GIB + 1,
            |u: &mut Usage| u.metadata_bytes = 2 * GIB + 1,
        ] {
            let mut usage = Usage::default();
            set(&mut usage);
            assert_eq!(
                usage.validate(WriteClass::EssentialRecovery),
                Err(Error::Limit)
            );
        }
        let aggregate = Usage {
            observation_bytes: 4 * GIB,
            snapshot_bytes: 2 * GIB,
            native_bytes: 8 * GIB,
            metadata_bytes: 2 * GIB,
            ..Usage::default()
        };
        assert_eq!(aggregate.total_bytes().unwrap(), 16 * GIB);
        aggregate.validate(WriteClass::EssentialRecovery).unwrap();
        assert_eq!(aggregate.validate(WriteClass::Routine), Err(Error::Limit));
        for (percent, expected) in [
            (59, Watermark::Normal),
            (60, Watermark::Warning),
            (74, Watermark::Warning),
            (75, Watermark::RecoveryOnly),
        ] {
            let u = Usage {
                observation_bytes: (4 * GIB * percent).div_ceil(100),
                ..Usage::default()
            };
            assert_eq!(u.watermark().unwrap(), expected);
        }
        assert!(
            Usage {
                native_bytes: 4 * GIB,
                ..Usage::default()
            }
            .admission()
            .is_ok()
        );
        assert_eq!(
            Usage {
                native_bytes: 4 * GIB + 1,
                ..Usage::default()
            }
            .admission(),
            Err(Error::Limit)
        );
        assert_eq!(
            Usage {
                observation_bytes: u64::MAX,
                snapshot_bytes: 1,
                ..Usage::default()
            }
            .total_bytes(),
            Err(Error::Limit)
        );
        let complete = Usage {
            native_bytes: 2880 * 1024 * 1024,
            ..Usage::default()
        };
        complete.projected(complete).admission().unwrap();
        assert_eq!(
            complete.checked_add(complete).unwrap().admission(),
            Err(Error::Limit),
            "complete projection must not double-count the retained native prefix"
        );
        let accelerated = Usage {
            native_bytes: 3 * GIB,
            ..Usage::default()
        }
        .measured_projection(Usage::default(), 86400, 86400)
        .unwrap();
        assert_eq!(accelerated.native_bytes, 6 * GIB);
        assert_eq!(accelerated.admission(), Err(Error::Limit));
        assert_eq!(
            Usage::default().measured_projection(Usage::default(), 0, 1),
            Err(Error::Observation)
        );
        // Simultaneously usable maximum reserved partitions, independently of
        // byte headroom; a single extra counter can never be hidden by another.
        Usage {
            observation_records: 65536,
            snapshots: 384,
            audit_entries: 131072,
            files: 131072,
            chunks: 2048,
            native_heights: 65536,
            ..Usage::default()
        }
        .validate(WriteClass::EssentialRecovery)
        .unwrap();
    }
    #[test]
    fn encrypted_delta_replay_and_full_historical_authentication() {
        let (root, dir, key) = fixture("replay");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        let original = journal.head();
        for next in 1u64..=32 {
            journal
                .append_observation(
                    journal.sequence(),
                    journal.state_digest(),
                    &next.to_be_bytes(),
                    hash(&next.to_be_bytes()),
                    "OBSERVED",
                    WriteClass::Routine,
                )
                .unwrap();
        }
        journal
            .append_full_snapshot(
                journal.sequence(),
                journal.state_digest(),
                &32u64.to_be_bytes(),
                hash(&32u64.to_be_bytes()),
                "TRANSITION",
                WriteClass::EssentialRecovery,
            )
            .unwrap();
        let usage = journal.usage();
        assert_eq!(usage.observation_records, 32);
        assert_eq!(usage.snapshots, 2);
        assert_eq!(usage.audit_entries, 34);
        let bytes: u64 = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(usage.total_bytes().unwrap(), bytes);
        drop(journal);
        let mut value = 0;
        let opened = PublicJournal::open(
            &dir,
            &key,
            policy,
            |record| apply(&mut value, record),
            budget.clone(),
        )
        .unwrap();
        assert_eq!(value, 32);
        assert_eq!(opened.usage(), usage);
        drop(opened);
        let events = inspect_audit(
            &dir,
            &key,
            policy,
            30,
            4,
            |record| apply(&mut value, record),
            budget.clone(),
        )
        .unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].sequence, 30);
        // A later full snapshot does not permit skipping an earlier ciphertext.
        let first = dir.join(format!("{}.age", hex::encode(original)));
        let mut b = fs::read(&first).unwrap();
        b[0] ^= 1;
        fs::write(first, b).unwrap();
        let mut calls = 0;
        assert!(matches!(
            PublicJournal::open(
                &dir,
                &key,
                policy,
                |r| {
                    calls += 1;
                    Ok(r.state_digest)
                },
                budget.clone()
            ),
            Err(Error::Rollback)
        ));
        assert_eq!(
            calls, 0,
            "no plaintext transitions before the whole chain authenticates"
        );
        // Keep intentional tamper evidence under ignored task directory.
        assert!(root.exists());
    }
    #[test]
    fn ciphertext_size_rejection_keeps_writer_and_head_usable() {
        let (root, dir, key) = fixture("limit");
        let budget = budget(&root, crate::public_policy::policy_digest());
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            crate::public_policy::policy_digest(),
            b"state",
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        let head = journal.head();
        let usage = journal.usage();
        assert_eq!(
            journal.append_observation(
                journal.sequence(),
                journal.state_digest(),
                &vec![255; 65536],
                [4; 32],
                "OBSERVED",
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(journal.head(), head);
        assert_eq!(journal.usage(), usage);
        journal.check_current().unwrap();
    }
    #[test]
    fn shared_role_aggregate_snapshot_reserve_survives_restart() {
        let (root, dir, key) = fixture("shared-reserve");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut engine = PublicJournal::create(
            &dir,
            &key,
            policy,
            b"engine",
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        let adapter_dir = root.join("adapter");
        let adapter_key = root.join("adapter-keyring");
        let mut adapter = PublicJournal::create(
            &adapter_dir,
            &adapter_key,
            policy,
            b"adapter",
            "INITIALIZED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        for _ in 2..256 {
            engine
                .append_full_snapshot(
                    engine.sequence(),
                    engine.state_digest(),
                    b"engine",
                    hash(b"engine"),
                    "TRANSITION",
                    WriteClass::Routine,
                )
                .unwrap();
        }
        let before = adapter.head();
        assert_eq!(
            adapter.append_full_snapshot(
                adapter.sequence(),
                adapter.state_digest(),
                b"adapter",
                hash(b"adapter"),
                "NEW_EXPOSURE",
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(adapter.head(), before);
        adapter.check_current().unwrap();
        for _ in 0..128 {
            adapter
                .append_full_snapshot(
                    adapter.sequence(),
                    adapter.state_digest(),
                    b"adapter",
                    hash(b"adapter"),
                    "RECOVERY",
                    WriteClass::EssentialRecovery,
                )
                .unwrap();
        }
        assert_eq!(budget.usage().unwrap().snapshots, 384);
        assert_eq!(
            engine.append_full_snapshot(
                engine.sequence(),
                engine.state_digest(),
                b"engine",
                hash(b"engine"),
                "RECOVERY",
                WriteClass::EssentialRecovery
            ),
            Err(Error::Limit)
        );
        let budget_head = budget.head().unwrap();
        let charged = budget.usage().unwrap();
        drop(engine);
        drop(adapter);
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            RoleLease::acquire(
                11155111,
                hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
            )
            .unwrap(),
            hash(root.as_os_str().as_bytes()),
        )
        .unwrap();
        assert_eq!(budget.head().unwrap(), budget_head);
        assert_eq!(budget.usage().unwrap(), charged);
        let engine = PublicJournal::open(
            &dir,
            &key,
            policy,
            |r| match &r.update {
                Update::FullSnapshot { state } => Ok(hash(state)),
                _ => Err(Error::State),
            },
            budget.clone(),
        )
        .unwrap();
        assert_eq!(engine.usage().snapshots, 255);
        // Independent stores cannot obtain independent 384-snapshot ceilings.
        assert_eq!(budget.usage().unwrap().snapshots, 384);
    }
    #[test]
    fn interrupted_effect_retains_shared_precharge_and_orphan_ciphertext() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (root, dir, key) = fixture("charged-orphan");
            let policy = version.digest();
            let budget = budget(&root, policy);
            let mut journal = PublicJournal::create(
                &dir,
                &key,
                policy,
                &0u64.to_be_bytes(),
                "ACCEPTED",
                Usage::default(),
                budget.clone(),
            )
            .unwrap();
            let original = journal.head();
            let previous = budget.usage().unwrap();
            journal.journal.fail_after_append = true;
            assert_eq!(
                journal.append_observation(
                    journal.sequence(),
                    journal.state_digest(),
                    &1u64.to_be_bytes(),
                    hash(&1u64.to_be_bytes()),
                    "OBSERVED",
                    WriteClass::Routine
                ),
                Err(Error::Persistence)
            );
            assert_eq!(journal.head(), original);
            let charged = budget.usage().unwrap();
            assert!(charged.total_bytes().unwrap() > previous.total_bytes().unwrap());
            assert_eq!(charged.observation_records, 1);
            assert_eq!(charged.audit_entries, 2);
            drop(journal);
            drop(budget);
            let budget = SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                policy,
                RoleLease::acquire(
                    11155111,
                    hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
                )
                .unwrap(),
                hash(root.as_os_str().as_bytes()),
            )
            .unwrap();
            assert_eq!(budget.usage().unwrap(), charged);
            let mut value = 0;
            let journal =
                PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget.clone())
                    .unwrap();
            assert_eq!(value, 0);
            assert_eq!(journal.sequence(), 1);
            assert_eq!(journal.audit_ref().count, 1);
            assert_eq!(
                journal.usage().observation_records,
                1,
                "orphan encrypted record still counts against retained data"
            );
            assert_eq!(
                budget.usage().unwrap().audit_entries,
                2,
                "failed effect allocation never creates fresh capacity"
            );
        }
    }
    #[test]
    fn actual_encrypted_acceleration_freezes_and_forecast_survives_restart() {
        let (root, dir, key) = fixture("rate-freeze");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        use std::os::unix::fs::DirBuilderExt;
        let native = root.join("component-native");
        fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
        let file = native.join("profile-fixture");
        crate::store::write_new(&file, b"CEC-COMPONENT-NATIVE-CENSUS\n").unwrap();
        let bytes = fs::metadata(&file).unwrap().len();
        budget
            .observe_live_native_census(
                Usage {
                    native_bytes: bytes,
                    files: 1,
                    ..Usage::default()
                },
                [0x47; 32],
                &[NativeCensusRoot {
                    member: "component-native".into(),
                    domain: NativeCensusDomain::Native,
                }],
                WriteClass::Routine,
            )
            .unwrap();
        assert!(budget.exposure_capacity().unwrap());
        let baseline = budget.usage().unwrap();
        for next in 1u64..=20 {
            journal
                .append_observation(
                    journal.sequence(),
                    journal.state_digest(),
                    &next.to_be_bytes(),
                    hash(&next.to_be_bytes()),
                    "OBSERVED",
                    WriteClass::Routine,
                )
                .unwrap();
        }
        budget
            .update_measured_projection(baseline, 30, 172770)
            .unwrap();
        let projected = budget.forecast().unwrap();
        assert!(projected.observation_records > 65536);
        assert!(
            !budget.exposure_capacity().unwrap(),
            "accelerated forecast freezes exposure"
        );
        journal
            .append_observation(
                journal.sequence(),
                journal.state_digest(),
                &21u64.to_be_bytes(),
                hash(&21u64.to_be_bytes()),
                "OBSERVED",
                WriteClass::Routine,
            )
            .unwrap();
        journal
            .append_full_snapshot(
                journal.sequence(),
                journal.state_digest(),
                &21u64.to_be_bytes(),
                hash(&21u64.to_be_bytes()),
                "RECOVERY",
                WriteClass::EssentialRecovery,
            )
            .unwrap();
        budget.increase_forecast(Usage::default()).unwrap();
        assert_eq!(budget.forecast().unwrap(), projected);
        drop(journal);
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            RoleLease::acquire(
                11155111,
                hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
            )
            .unwrap(),
            hash(root.as_os_str().as_bytes()),
        )
        .unwrap();
        assert_eq!(budget.forecast().unwrap(), projected);
        assert!(budget.forecast().unwrap().admission().is_err());
        let mut value = 0;
        PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget).unwrap();
        assert_eq!(value, 21);
    }
    #[test]
    fn encrypted_retained_object_reference_and_tamper_refusal() {
        let (root, dir, key) = fixture("object-ref");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        let object = dir.join("evidence.age");
        journal.journal.export(&object, &[7; 4096]).unwrap();
        let bytes = fs::metadata(&object).unwrap().len();
        let digest = measure_object(&object, bytes).unwrap();
        let allocation = Usage {
            observation_bytes: bytes,
            observation_records: 1,
            files: 1,
            ..Usage::default()
        };
        journal
            .register_retained_file(
                journal.sequence(),
                "evidence.age",
                digest,
                allocation,
                "EVIDENCE_RETAINED",
                WriteClass::EssentialRecovery,
            )
            .unwrap();
        assert_eq!(
            journal.retained_object_members(),
            vec![("evidence.age".into(), digest, allocation)]
        );
        assert_eq!(
            journal.register_retained_file(
                journal.sequence(),
                "evidence.age",
                digest,
                allocation,
                "EVIDENCE_RETAINED",
                WriteClass::EssentialRecovery
            ),
            Err(Error::Cas)
        );
        drop(journal);
        let mut value = 0;
        let journal =
            PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget.clone())
                .unwrap();
        assert_eq!(journal.retained_object_members().len(), 1);
        drop(journal);
        let mut cipher = fs::read(&object).unwrap();
        cipher[0] ^= 1;
        fs::write(&object, cipher).unwrap();
        assert!(matches!(
            PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget),
            Err(Error::Rollback)
        ));
    }
    #[test]
    fn normal_cadence_finite_financial_burst_is_not_periodic_snapshot_growth() {
        let (root, dir, key) = fixture("finite-financial");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        let baseline = budget.usage().unwrap();
        for _ in 0..3 {
            journal
                .append_full_snapshot(
                    journal.sequence(),
                    journal.state_digest(),
                    &0u64.to_be_bytes(),
                    hash(&0u64.to_be_bytes()),
                    "INTENT_SIGNING_RESULT",
                    WriteClass::Routine,
                )
                .unwrap();
        }
        journal
            .append_observation(
                journal.sequence(),
                journal.state_digest(),
                &1u64.to_be_bytes(),
                hash(&1u64.to_be_bytes()),
                "OBSERVED",
                WriteClass::Routine,
            )
            .unwrap();
        budget
            .update_measured_projection(baseline, 30, 172770)
            .unwrap();
        let forecast = budget.forecast().unwrap();
        forecast.admission().unwrap();
        assert_eq!(
            forecast.snapshots, 4,
            "finite transitions do not repeat for the remaining 48h"
        );
        assert_eq!(forecast.observation_records, 5760);
        journal
            .append_full_snapshot(
                journal.sequence(),
                journal.state_digest(),
                &1u64.to_be_bytes(),
                hash(&1u64.to_be_bytes()),
                "FUNDING_INTENT",
                WriteClass::Routine,
            )
            .unwrap();
    }
    #[test]
    fn public_forecast_bookkeeping_never_creates_periodic_growth_or_restart_writes() {
        use std::os::unix::fs::DirBuilderExt;
        let (root, dir, key) = fixture("projection-idempotence");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("component-native"))
            .unwrap();
        crate::store::write_new(&root.join("component-native/profile-fixture"), &[7; 64]).unwrap();
        let roots = [NativeCensusRoot {
            member: "component-native".into(),
            domain: NativeCensusDomain::Native,
        }];
        let measured = measure_live_native_census(&root, &roots, 0).unwrap();
        budget
            .observe_live_native_census(measured.usage, [0x49; 32], &roots, WriteClass::Routine)
            .unwrap();
        let baseline = budget.usage().unwrap();
        budget
            .update_measured_projection(baseline, 1, 172799)
            .unwrap();
        assert!(
            budget.exposure_capacity().unwrap(),
            "own forecast record cannot synthesize 172800 periodic files"
        );
        let stable = budget.usage().unwrap();
        let forecast = budget.forecast().unwrap();
        let head = budget.head().unwrap();
        assert!(forecast.files <= baseline.files + 1);
        for _ in 0..301 {
            budget
                .update_measured_projection(baseline, 1, 172799)
                .unwrap();
        }
        assert_eq!(budget.usage().unwrap(), stable);
        assert_eq!(budget.forecast().unwrap(), forecast);
        assert_eq!(budget.head().unwrap(), head);
        let ledger: u64 = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(
            stable.metadata_bytes, ledger,
            "forecast metadata remains fully charged"
        );
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        drop(journal);
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        for elapsed in 1..=301 {
            budget
                .update_measured_projection(baseline, elapsed, 172800 - elapsed)
                .unwrap();
        }
        assert_eq!(budget.usage().unwrap(), stable);
        assert_eq!(budget.forecast().unwrap(), forecast);
        assert_eq!(budget.head().unwrap(), head);
        assert!(budget.exposure_capacity().unwrap());
        let mut value = 0;
        journal = PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget.clone())
            .unwrap();
        journal
            .append_observation(
                journal.sequence(),
                journal.state_digest(),
                &1u64.to_be_bytes(),
                hash(&1u64.to_be_bytes()),
                "OBSERVED",
                WriteClass::Routine,
            )
            .unwrap();
        budget
            .update_measured_projection(baseline, 30, 172770)
            .unwrap();
        assert_eq!(
            budget.forecast().unwrap().observation_records,
            5760,
            "actual new source growth still increases complete forecast"
        );
        assert_ne!(budget.head().unwrap(), head);
        assert!(budget.exposure_capacity().unwrap());
    }
    #[test]
    fn public_measure_live_native_census_nested_roots_and_aliases() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let (root, _, _) = fixture("native-census-walker");
        for member in [
            "wallet",
            "wallet/keyring",
            "history",
            "pages",
            "pages/index",
        ] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(member))
                .unwrap();
        }
        for (member, bytes) in [
            ("wallet/state", 20),
            ("wallet/keyring/key", 16),
            ("history/head", 30),
            ("pages/index/page", 40),
        ] {
            crate::store::write_new(&root.join(member), &vec![7; bytes]).unwrap();
        }
        fs::set_permissions(root.join("pages/index"), fs::Permissions::from_mode(0o775)).unwrap();
        fs::set_permissions(
            root.join("pages/index/page"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::hard_link(root.join("history/head"), root.join("history/alias")).unwrap();
        let roots = [
            NativeCensusRoot {
                member: "wallet".into(),
                domain: NativeCensusDomain::Native,
            },
            NativeCensusRoot {
                member: "wallet/keyring".into(),
                domain: NativeCensusDomain::Metadata,
            },
            NativeCensusRoot {
                member: "history".into(),
                domain: NativeCensusDomain::Native,
            },
            NativeCensusRoot {
                member: "pages".into(),
                domain: NativeCensusDomain::Native,
            },
            NativeCensusRoot {
                member: "pages".into(),
                domain: NativeCensusDomain::Native,
            },
        ];
        let census = measure_live_native_census(&root, &roots, 9).unwrap();
        assert_eq!(
            census.usage,
            Usage {
                native_bytes: 120,
                metadata_bytes: 16,
                files: 5,
                native_heights: 9,
                ..Usage::default()
            }
        );
        assert_eq!(census.unique_file_inodes, 4);
        assert_eq!(census.roots.len(), 4);
        assert_eq!(census.domains["wallet"], (1, 20));
        assert_eq!(census.domains["wallet/keyring"], (1, 16));
        assert_eq!(census.domains["history"], (2, 60));
        assert_eq!(census.domains["pages"], (1, 40));
        assert_eq!(
            measure_live_native_census(
                &root,
                &roots[..4].iter().cloned().rev().collect::<Vec<_>>(),
                9
            )
            .unwrap(),
            census
        );
        // Two names for one inode remain two retained files and byte charges.
        fs::remove_file(root.join("history/alias")).unwrap();
        let smaller = measure_live_native_census(&root, &roots, 10).unwrap();
        assert_eq!(smaller.usage.native_bytes, 90);
        assert_eq!(smaller.usage.files, 4);
        assert_eq!(smaller.unique_file_inodes, 4);
    }
    #[test]
    fn public_concurrent_staging_exact_byte_file_limits_in_both_phases() {
        let (root, _, _) = fixture("staging-exact-boundaries");
        let version = PolicyVersion::V1_1;
        let head = crate::store::JOURNAL_HEAD_BYTES;
        for dependent_head in [false, true] {
            for extra in [0, 1] {
                // Distinct phases: quota writes add 64+head; dependent retained
                // growth adds 96, then its own head only when requested. Exact
                // admission must not sum the two sequential head temporaries.
                let retained_growth = 96;
                let phase_growth = if dependent_head {
                    retained_growth + head
                } else {
                    64 + head
                };
                let prior = Usage {
                    metadata_bytes: GIB - phase_growth - 32,
                    ..Usage::default()
                };
                let retained = prior
                    .checked_add(Usage {
                        metadata_bytes: retained_growth,
                        files: 2,
                        ..Usage::default()
                    })
                    .unwrap();
                assert_eq!(
                    validate_quota_publication_peak_with_staging(
                        prior,
                        retained,
                        64,
                        dependent_head,
                        Usage::default(),
                        WriteClass::Routine,
                        version,
                        &root,
                        Usage {
                            metadata_bytes: 32 + extra,
                            ..Usage::default()
                        }
                    )
                    .is_ok(),
                    extra == 0
                );
                let phase_files = if dependent_head { 3 } else { 2 };
                let prior = Usage {
                    files: version.routine_files() - phase_files - 1,
                    ..Usage::default()
                };
                let retained = prior
                    .checked_add(Usage {
                        metadata_bytes: 64,
                        files: 2,
                        ..Usage::default()
                    })
                    .unwrap();
                assert_eq!(
                    validate_quota_publication_peak_with_staging(
                        prior,
                        retained,
                        64,
                        dependent_head,
                        Usage::default(),
                        WriteClass::Routine,
                        version,
                        &root,
                        Usage {
                            files: 1 + extra,
                            ..Usage::default()
                        }
                    )
                    .is_ok(),
                    extra == 0
                );
                for staging in [
                    Usage {
                        observation_bytes: 4 * GIB + extra,
                        ..Usage::default()
                    },
                    Usage {
                        snapshot_bytes: 2 * GIB + extra,
                        ..Usage::default()
                    },
                    Usage {
                        native_bytes: 8 * GIB + extra,
                        ..Usage::default()
                    },
                    Usage {
                        metadata_bytes: 2 * GIB - 64 - head + extra,
                        ..Usage::default()
                    },
                ] {
                    assert_eq!(
                        validate_quota_publication_peak_with_staging(
                            Usage::default(),
                            Usage {
                                metadata_bytes: 64,
                                files: 1,
                                ..Usage::default()
                            },
                            64,
                            dependent_head,
                            Usage::default(),
                            WriteClass::EssentialRecovery,
                            version,
                            &root,
                            staging
                        )
                        .is_ok(),
                        extra == 0
                    );
                }
            }
        }
    }
    #[test]
    fn public_concurrent_staging_noop_admission_and_nonpersistent_usage() {
        use std::os::unix::fs::DirBuilderExt;
        let (root, _, _) = fixture("finite-concurrent-staging");
        let root = root.canonicalize().unwrap();
        let budget = budget(&root, PolicyVersion::V1_1.digest());
        let native = root.join("wallet");
        fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
        let roots = vec![NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        budget
            .observe_live_native_census(Usage::default(), [0x74; 32], &roots, WriteClass::Routine)
            .unwrap();
        let peak = Usage {
            native_bytes: 64,
            files: 2,
            ..Usage::default()
        };
        let staging = Usage {
            native_bytes: 32,
            observation_bytes: 16,
            snapshot_bytes: 16,
            files: 1,
            ..Usage::default()
        };
        budget
            .reserve_native_growth_with_staging(
                Usage::default(),
                peak,
                staging,
                [0x74; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
        assert_eq!(budget.usage().unwrap().native_bytes, 64);
        assert_eq!(budget.native_reservation_floor().unwrap(), Some(peak));
        let before = budget.head().unwrap();
        let usage = budget.usage().unwrap();
        let excessive = Usage {
            metadata_bytes: GIB,
            files: 1,
            ..Usage::default()
        };
        assert_eq!(
            budget.reserve_native_growth_with_staging(
                Usage::default(),
                peak,
                excessive,
                [0x74; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(budget.head().unwrap(), before);
        assert_eq!(budget.usage().unwrap(), usage);
        budget
            .reserve_native_growth_with_staging(
                Usage::default(),
                peak,
                staging,
                [0x74; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
        assert_eq!(budget.head().unwrap(), before);
        assert_eq!(budget.usage().unwrap(), usage);
        let client = root.join("client");
        fs::DirBuilder::new().mode(0o700).create(&client).unwrap();
        let file = client.join("phase.jsonl");
        budget
            .reserve_external_metadata_with_staging(&file, 64, 1, staging, WriteClass::Routine)
            .unwrap();
        let before = budget.head().unwrap();
        assert_eq!(
            budget.reserve_external_metadata_with_staging(
                &file,
                64,
                1,
                excessive,
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(budget.head().unwrap(), before);
        assert!(!file.exists());
        crate::store::write_new(&file, &[9; 32]).unwrap();
        let before = budget.usage().unwrap();
        assert_eq!(
            budget.register_file_with_staging(
                &file,
                Usage {
                    metadata_bytes: 32,
                    files: 1,
                    ..Usage::default()
                },
                excessive,
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert_eq!(budget.usage().unwrap(), before);
        budget
            .register_file_with_staging(
                &file,
                Usage {
                    metadata_bytes: 32,
                    files: 1,
                    ..Usage::default()
                },
                staging,
                WriteClass::Routine,
            )
            .unwrap();
        assert_eq!(budget.usage().unwrap().native_bytes, 64);
        assert_eq!(
            budget.reserve_native_growth_with_staging(
                Usage::default(),
                peak,
                Usage {
                    native_heights: 1,
                    ..Usage::default()
                },
                [0x74; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Terms)
        );
    }
    #[test]
    fn public_quota_head_peak_byte_file_boundaries_and_sequential_phases() {
        let (root, _, _) = fixture("quota-head-phase-boundaries");
        let version = PolicyVersion::V1_1;
        let head = crate::store::JOURNAL_HEAD_BYTES;
        assert_eq!(head, 65);
        for extra in [0, 1] {
            let prior = Usage {
                metadata_bytes: GIB - 64 - head + extra,
                ..Usage::default()
            };
            let retained = prior
                .checked_add(Usage {
                    metadata_bytes: 64,
                    files: 1,
                    ..Usage::default()
                })
                .unwrap();
            let result = validate_quota_publication_peak(
                prior,
                retained,
                64,
                false,
                Usage::default(),
                WriteClass::Routine,
                version,
                &root,
            );
            assert_eq!(result.is_ok(), extra == 0);
            // v1 preserves its historical retained-only accounting semantics.
            assert!(
                validate_quota_publication_peak(
                    prior,
                    retained,
                    64,
                    false,
                    Usage::default(),
                    WriteClass::Routine,
                    PolicyVersion::V1,
                    &root
                )
                .is_ok()
            );
            let prior = Usage {
                files: version.routine_files() - 2 + extra,
                ..Usage::default()
            };
            let retained = prior
                .checked_add(Usage {
                    metadata_bytes: 64,
                    files: 1,
                    ..Usage::default()
                })
                .unwrap();
            assert_eq!(
                validate_quota_publication_peak(
                    prior,
                    retained,
                    64,
                    false,
                    Usage::default(),
                    WriteClass::Routine,
                    version,
                    &root
                )
                .is_ok(),
                extra == 0
            );
            // Distinct effect-head phase: same one temporary, not two at once.
            let prior = Usage {
                metadata_bytes: GIB - 128 - head + extra,
                files: version.routine_files() - 3,
                ..Usage::default()
            };
            let retained = prior
                .checked_add(Usage {
                    metadata_bytes: 128,
                    files: 2,
                    ..Usage::default()
                })
                .unwrap();
            assert_eq!(
                validate_quota_publication_peak(
                    prior,
                    retained,
                    64,
                    true,
                    Usage::default(),
                    WriteClass::Routine,
                    version,
                    &root
                )
                .is_ok(),
                extra == 0
            );
            let prior = Usage {
                files: version.routine_files() - 3 + extra,
                ..Usage::default()
            };
            let retained = prior
                .checked_add(Usage {
                    metadata_bytes: 128,
                    files: 2,
                    ..Usage::default()
                })
                .unwrap();
            assert_eq!(
                validate_quota_publication_peak(
                    prior,
                    retained,
                    64,
                    true,
                    Usage::default(),
                    WriteClass::Routine,
                    version,
                    &root
                )
                .is_ok(),
                extra == 0
            );
            // seq0 immutable registration has no dependent journal head temporary.
            assert!(
                validate_quota_publication_peak(
                    prior,
                    retained,
                    64,
                    false,
                    Usage::default(),
                    WriteClass::Routine,
                    version,
                    &root
                )
                .is_ok()
            );
        }
    }
    #[test]
    fn public_quota_head_capacity_refuses_before_quota_and_dependent_paths() {
        use std::os::unix::fs::DirBuilderExt;
        for kind in ["native", "external"] {
            for free_files in [1, 2] {
                let (root, _, _) = fixture("quota-head-prepublication");
                let root = root.canonicalize().unwrap();
                let version = PolicyVersion::V1_1;
                let budget = budget(&root, version.digest());
                let native = root.join("wallet");
                fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
                let roots = vec![NativeCensusRoot {
                    member: "wallet".into(),
                    domain: NativeCensusDomain::Native,
                }];
                budget
                    .observe_live_native_census(
                        Usage::default(),
                        [0x72; 32],
                        &roots,
                        WriteClass::Routine,
                    )
                    .unwrap();
                let client = root.join("client");
                fs::DirBuilder::new().mode(0o700).create(&client).unwrap();
                let path = client.join("receipt.json");
                if kind == "external" {
                    budget
                        .reserve_external_metadata(&path, 32, 1, WriteClass::Routine)
                        .unwrap();
                }
                let before_pressure = budget.usage().unwrap().files;
                budget
                    .charge(
                        "test-only-file-pressure",
                        u64::MAX,
                        [0x73; 32],
                        Usage {
                            files: version.routine_files() - free_files - before_pressure - 1,
                            ..Usage::default()
                        },
                        WriteClass::EssentialRecovery,
                    )
                    .unwrap();
                let physical = physical_regular_usage(&root);
                let usage = budget.usage().unwrap();
                let selected = budget.head().unwrap();
                let result = if kind == "native" {
                    budget.reserve_native_growth(
                        Usage::default(),
                        Usage {
                            native_heights: 1,
                            ..Usage::default()
                        },
                        [0x72; 32],
                        &roots,
                        WriteClass::Routine,
                    )
                } else {
                    budget.reserve_external_metadata(&path, 64, 1, WriteClass::Routine)
                };
                assert_eq!(result.is_ok(), free_files == 2, "{kind} {free_files}");
                assert!(!path.exists());
                assert_eq!(fs::read_dir(&native).unwrap().count(), 0);
                if free_files == 1 {
                    assert_eq!(result, Err(Error::Limit));
                    assert_eq!(budget.head().unwrap(), selected);
                    assert_eq!(budget.usage().unwrap(), usage);
                    assert_eq!(physical_regular_usage(&root), physical);
                } else {
                    assert_eq!(budget.usage().unwrap().files, version.routine_files() - 1);
                }
            }
        }
    }
    #[test]
    fn public_native_prepublication_exact_limits_and_failed_floor_restart() {
        use std::os::unix::fs::DirBuilderExt;
        let version = PolicyVersion::V1_1;
        for (label, files, native_bytes, accepts) in [
            ("native-precharge-exact-bytes", 2, 8 * GIB, true),
            ("native-precharge-over-bytes", 2, 8 * GIB + 1, false),
            (
                "native-precharge-exact-files",
                version.routine_files() - 6,
                128,
                true,
            ),
            (
                "native-precharge-over-files",
                version.routine_files() - 5,
                128,
                false,
            ),
        ] {
            let (root, _, _) = fixture(label);
            let budget = budget(&root, version.digest());
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join("wallet"))
                .unwrap();
            let roots = vec![NativeCensusRoot {
                member: "wallet".into(),
                domain: NativeCensusDomain::Native,
            }];
            budget
                .observe_live_native_census(
                    Usage::default(),
                    [0x61; 32],
                    &roots,
                    WriteClass::Routine,
                )
                .unwrap();
            // Three companions, origin, initial census, and the sealed two
            // host authority names. The reservation adds one journal path.
            let prior_files = budget.usage().unwrap().files;
            assert_eq!(
                prior_files,
                5 + budget.role_authority_inventory().unwrap().usage().files
            );
            let before = budget.head().unwrap();
            let files = if label.ends_with("exact-files") {
                version.routine_files() - prior_files - 1
            } else if label.ends_with("over-files") {
                version.routine_files() - prior_files
            } else {
                files
            };
            let peak = Usage {
                native_bytes,
                files,
                ..Usage::default()
            };
            let result = budget.reserve_native_growth(
                Usage::default(),
                peak,
                [0x61; 32],
                &roots,
                WriteClass::Routine,
            );
            assert_eq!(result.is_ok(), accepts);
            assert_eq!(fs::read_dir(root.join("wallet")).unwrap().count(), 0);
            if !accepts {
                assert_eq!(budget.head().unwrap(), before);
                continue;
            }
            let usage = budget.usage().unwrap();
            let origin = budget.authenticated_origin().unwrap();
            let role = budget.role_lease().unwrap();
            let agreement = budget.identity().unwrap().2;
            drop(budget);
            let restored = SharedRoleBudget::open(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                version.digest(),
                role,
                agreement,
            )
            .unwrap();
            assert_eq!(restored.usage().unwrap(), usage);
            assert_eq!(restored.authenticated_origin().unwrap(), origin);
            assert_eq!(restored.native_reservation_floor().unwrap(), Some(peak));
            assert_eq!(
                restored.live_native_census().unwrap().unwrap().2,
                Usage::default()
            );
        }
    }
    #[test]
    fn public_native_prepublication_alias_census_and_registration_overlap() {
        use std::os::unix::fs::DirBuilderExt;
        let (root, _, _) = fixture("native-precharge-alias");
        let budget = budget(&root, PolicyVersion::V1_1.digest());
        let native = root.join("wallet");
        fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
        let roots = vec![NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        budget
            .observe_live_native_census(Usage::default(), [0x62; 32], &roots, WriteClass::Routine)
            .unwrap();
        let floor = Usage {
            native_bytes: 128,
            files: 2,
            ..Usage::default()
        };
        budget
            .reserve_native_growth(
                Usage::default(),
                floor,
                [0x62; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
        let reserved = budget.head().unwrap();
        budget
            .reserve_native_growth(
                Usage::default(),
                floor,
                [0x62; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
        assert_eq!(budget.head().unwrap(), reserved);
        crate::store::write_new(&native.join("object"), &[7; 64]).unwrap();
        fs::hard_link(native.join("object"), native.join("alias")).unwrap();
        let actual = measure_live_native_census(&root, &roots, 0).unwrap();
        assert_eq!(actual.usage, floor);
        assert_eq!(actual.unique_file_inodes, 1);
        budget
            .observe_live_native_census(actual.usage, [0x62; 32], &roots, WriteClass::Routine)
            .unwrap();
        for name in ["object", "alias"] {
            budget
                .register_file(
                    &native.join(name),
                    Usage {
                        native_bytes: 64,
                        files: 1,
                        ..Usage::default()
                    },
                    WriteClass::Routine,
                )
                .unwrap();
        }
        assert_eq!(budget.usage().unwrap().native_bytes, 128);
        let before = budget.head().unwrap();
        budget
            .observe_live_native_census(actual.usage, [0x62; 32], &roots, WriteClass::Routine)
            .unwrap();
        assert_eq!(budget.head().unwrap(), before);
        assert_eq!(
            budget.reserve_native_growth(
                actual.usage,
                Usage::default(),
                [0x63; 32],
                &roots,
                WriteClass::Routine
            ),
            Err(Error::Rollback)
        );
    }
    #[test]
    fn public_external_metadata_prepublication_failure_restart_and_overlap() {
        use std::os::unix::fs::DirBuilderExt;
        let (root, _, _) = fixture("external-precharge");
        // fixture() carries Cargo's ../../ path; publication requires an exact
        // normalized absolute member, just as the original role binding does.
        let root = root.canonicalize().unwrap();
        let version = PolicyVersion::V1_1;
        let budget = budget(&root, version.digest());
        let client = root.join("client");
        fs::DirBuilder::new().mode(0o700).create(&client).unwrap();
        let path = client.join("context.json");
        budget
            .reserve_external_metadata(&path, 64, 2, WriteClass::Routine)
            .unwrap();
        let reserved = budget.usage().unwrap();
        let head = budget.head().unwrap();
        budget
            .reserve_external_metadata(&path, 64, 2, WriteClass::Routine)
            .unwrap();
        assert_eq!(budget.head().unwrap(), head);
        assert!(!path.exists());
        assert_eq!(
            budget.reserve_external_metadata(
                &client.join("over.json"),
                GIB + 1,
                1,
                WriteClass::Routine
            ),
            Err(Error::Limit)
        );
        assert!(!client.join("over.json").exists());
        assert_eq!(budget.head().unwrap(), head);
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            version.digest(),
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), reserved);
        assert!(!path.exists());
        crate::store::write_new(&path, &[8; 32]).unwrap();
        let ledger_before: u64 = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum();
        budget
            .register_file(
                &path,
                Usage {
                    metadata_bytes: 32,
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        let ledger_after: u64 = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(
            budget.usage().unwrap().metadata_bytes,
            reserved.metadata_bytes + ledger_after - ledger_before
        );
        assert_eq!(budget.usage().unwrap().files, reserved.files + 1);
        assert_eq!(
            budget.reserve_external_metadata(
                &root.join("budget/forbidden"),
                1,
                1,
                WriteClass::Routine
            ),
            Err(Error::Terms)
        );
        assert_eq!(
            budget.reserve_external_metadata(&client.join("../outside"), 1, 1, WriteClass::Routine),
            Err(Error::Permissions)
        );
    }
    #[test]
    fn public_measure_live_native_census_rejects_unsafe_paths() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        let (root, _, _) = fixture("native-census-unsafe");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("wallet"))
            .unwrap();
        crate::store::write_new(&root.join("wallet/state"), b"state").unwrap();
        let roots = [NativeCensusRoot {
            member: "wallet".into(),
            domain: NativeCensusDomain::Native,
        }];
        fs::set_permissions(root.join("wallet/state"), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            measure_live_native_census(&root, &roots, 0),
            Err(Error::Permissions)
        );
        fs::set_permissions(root.join("wallet/state"), fs::Permissions::from_mode(0o600)).unwrap();
        symlink(root.join("wallet/state"), root.join("wallet/link")).unwrap();
        assert_eq!(
            measure_live_native_census(&root, &roots, 0),
            Err(Error::Permissions)
        );
        fs::remove_file(root.join("wallet/link")).unwrap();
        fs::set_permissions(root.join("wallet"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            measure_live_native_census(&root, &roots, 0),
            Err(Error::Permissions)
        );
        fs::set_permissions(root.join("wallet"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            measure_live_native_census(
                &root,
                &[NativeCensusRoot {
                    member: "../wallet".into(),
                    domain: NativeCensusDomain::Native
                }],
                0
            ),
            Err(Error::Permissions)
        );
        assert_eq!(
            measure_live_native_census(
                &root,
                &[
                    roots[0].clone(),
                    NativeCensusRoot {
                        member: "wallet".into(),
                        domain: NativeCensusDomain::Metadata
                    }
                ],
                0
            ),
            Err(Error::Terms)
        );
        assert!(measure_live_native_census(&root, &roots, 0).is_ok());
    }
    #[test]
    fn public_live_native_census_mutation_restart_and_quota_refusal() {
        let (root, _, _) = fixture("native-census-restart");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        assert!(!budget.exposure_capacity().unwrap());
        let native = root.join("wallet");
        let keys = root.join("native-keys");
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        crate::store::write_new(&native.join("wallet.db"), &[1; 64]).unwrap();
        crate::store::write_new(&keys.join("identity"), &[2; 32]).unwrap();
        let roots = vec![
            NativeCensusRoot {
                member: "wallet".into(),
                domain: NativeCensusDomain::Native,
            },
            NativeCensusRoot {
                member: "native-keys".into(),
                domain: NativeCensusDomain::Metadata,
            },
        ];
        let first = Usage {
            native_bytes: 64,
            metadata_bytes: 32,
            files: 2,
            native_heights: 7,
            ..Usage::default()
        };
        budget
            .observe_live_native_census(first, [0x41; 32], &roots, WriteClass::Routine)
            .unwrap();
        assert!(budget.exposure_capacity().unwrap());
        let after = budget.usage().unwrap();
        let head = budget.head().unwrap();
        budget
            .observe_live_native_census(first, [0x41; 32], &roots, WriteClass::Routine)
            .unwrap();
        budget
            .observe_live_native_census(Usage::default(), [0x41; 32], &roots, WriteClass::Routine)
            .unwrap();
        assert_eq!(budget.head().unwrap(), head);
        assert_eq!(budget.usage().unwrap(), after);
        // Genuine mutable files are not immutable allocation tickets.
        fs::write(native.join("wallet.db"), [3; 96]).unwrap();
        fs::write(keys.join("identity"), [4; 48]).unwrap();
        let grown = Usage {
            native_bytes: 96,
            metadata_bytes: 48,
            files: 2,
            native_heights: 8,
            ..Usage::default()
        };
        budget
            .observe_live_native_census(grown, [0x41; 32], &roots, WriteClass::Routine)
            .unwrap();
        let usage = budget.usage().unwrap();
        assert_eq!(usage.native_bytes, 96);
        assert_eq!(usage.native_heights, 8);
        assert_eq!(usage.files, 8);
        let ledger_bytes: u64 = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(usage.metadata_bytes, ledger_bytes + 48);
        assert!(budget.allocations().unwrap().is_empty());
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), usage);
        assert_eq!(budget.live_native_census().unwrap().unwrap().2, grown);
        let head = budget.head().unwrap();
        assert!(matches!(
            budget.observe_live_native_census(grown, [0x42; 32], &roots, WriteClass::Routine),
            Err(Error::Rollback)
        ));
        assert!(matches!(
            budget.observe_live_native_census(
                Usage {
                    native_bytes: 8 * GIB + 1,
                    ..grown
                },
                [0x41; 32],
                &roots,
                WriteClass::EssentialRecovery
            ),
            Err(Error::Limit)
        ));
        assert!(matches!(
            budget.observe_live_native_census(
                Usage {
                    native_heights: 65537,
                    ..grown
                },
                [0x41; 32],
                &roots,
                WriteClass::EssentialRecovery
            ),
            Err(Error::Limit)
        ));
        assert_eq!(budget.head().unwrap(), head);
        assert_eq!(budget.usage().unwrap(), usage);
        budget
            .observe_live_native_census(
                Usage {
                    native_bytes: 97,
                    ..grown
                },
                [0x41; 32],
                &roots,
                WriteClass::Routine,
            )
            .unwrap();
    }
    #[test]
    fn public_live_native_census_registered_overlap_before_and_after() {
        let (root, _, _) = fixture("native-census-overlap");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let native = root.join("wallet");
        let keys = native.join("keys");
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        let before = native.join("page-before");
        let later = native.join("page-after");
        let key = keys.join("retained-key");
        let archive = root.join("portable-native.age");
        crate::store::write_new(&before, &[1; 20]).unwrap();
        crate::store::write_new(&later, &[2; 30]).unwrap();
        crate::store::write_new(&key, &[3; 16]).unwrap();
        crate::store::write_new(&archive, &[4; 40]).unwrap();
        budget
            .register_file(
                &before,
                Usage {
                    native_bytes: 20,
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        budget
            .register_file(
                &archive,
                Usage {
                    native_bytes: 40,
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        let roots = vec![
            NativeCensusRoot {
                member: "wallet".into(),
                domain: NativeCensusDomain::Native,
            },
            NativeCensusRoot {
                member: "wallet/keys".into(),
                domain: NativeCensusDomain::Metadata,
            },
        ];
        let census = Usage {
            native_bytes: 50,
            metadata_bytes: 16,
            files: 3,
            native_heights: 10,
            ..Usage::default()
        };
        budget
            .observe_live_native_census(census, [0x43; 32], &roots, WriteClass::Routine)
            .unwrap();
        assert_eq!(budget.usage().unwrap().native_bytes, 90);
        budget
            .register_file(
                &later,
                Usage {
                    native_bytes: 30,
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        budget
            .register_file(
                &key,
                Usage {
                    metadata_bytes: 16,
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
        let usage = budget.usage().unwrap();
        let count = fs::read_dir(root.join("budget")).unwrap().count() as u64;
        let ledger: u64 = fs::read_dir(root.join("budget"))
            .unwrap()
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(usage.native_bytes, 90);
        assert_eq!(usage.metadata_bytes, ledger + 16);
        assert_eq!(usage.files, 3 + count + 4);
        assert_eq!(usage.native_heights, 10);
        let role = budget.role_lease().unwrap();
        let agreement = budget.identity().unwrap().2;
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), usage);
        budget
            .observe_live_native_census(census, [0x43; 32], &roots, WriteClass::Routine)
            .unwrap();
        assert_eq!(budget.usage().unwrap(), usage);
    }
    #[test]
    fn public_reservation_fields_nonnullable_and_version_policy_bound_on_replay() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for field in ["native_reservation", "external_reservation"] {
                for variant in ["null", "some", "wrong-policy", "wrong-version"] {
                    let (root, _, _) = fixture("reservation-reader-boundary");
                    let budget = budget(&root, version.digest());
                    let roots = vec![NativeCensusRoot {
                        member: "wallet".into(),
                        domain: NativeCensusDomain::Native,
                    }];
                    if field == "native_reservation" {
                        budget
                            .observe_live_native_census(
                                Usage::default(),
                                [0x71; 32],
                                &roots,
                                WriteClass::Routine,
                            )
                            .unwrap();
                    }
                    let (chain, address, agreement, policy) = budget.identity().unwrap();
                    let record = BudgetRecord {
                        accounting_revision: accounting_revision(version),
                        role_authority: None,
                        domain: BUDGET_DOMAIN.into(),
                        chain,
                        address,
                        agreement,
                        policy,
                        forecast: budget.forecast().unwrap(),
                        ticket: None,
                        native_census: None,
                        native_reservation: None,
                        external_reservation: None,
                    };
                    let mut value = serde_json::to_value(&record).unwrap();
                    value[field] = if variant == "null" {
                        serde_json::Value::Null
                    } else if field == "native_reservation" {
                        serde_json::to_value(NativeCensusRecord {
                            binding: [0x71; 32],
                            roots: roots.clone(),
                            high_water: Usage {
                                native_bytes: 64,
                                files: 1,
                                ..Usage::default()
                            },
                            class: WriteClass::Routine,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_value(ExternalReservationRecord {
                            member: "client/missing-context.json".into(),
                            high_water: Usage {
                                metadata_bytes: 64,
                                files: 1,
                                ..Usage::default()
                            },
                            class: WriteClass::Routine,
                        })
                        .unwrap()
                    };
                    if variant == "null" {
                        assert!(serde_json::from_value::<BudgetRecord>(value.clone()).is_err());
                    } else {
                        assert!(serde_json::from_value::<BudgetRecord>(value.clone()).is_ok());
                    }
                    let other = if version == PolicyVersion::V1 {
                        PolicyVersion::V1_1
                    } else {
                        PolicyVersion::V1
                    };
                    if variant == "wrong-policy" {
                        value["policy"] = serde_json::to_value(other.digest()).unwrap();
                    }
                    if variant == "wrong-version" {
                        if let Some(revision) = accounting_revision(other) {
                            value["accounting_revision"] = serde_json::json!(revision);
                        } else {
                            value.as_object_mut().unwrap().remove("accounting_revision");
                        }
                    }
                    let role = budget.role_lease().unwrap();
                    {
                        let mut inner = budget.0.lock().unwrap();
                        let sequence = inner.journal.sequence();
                        inner
                            .journal
                            .append_checked(
                                sequence,
                                &serde_json::to_vec(&value).unwrap(),
                                |_, _| Ok(()),
                            )
                            .unwrap();
                    }
                    drop(budget);
                    let reopened = SharedRoleBudget::open(
                        &root,
                        &root.join("budget"),
                        &root.join("budget-keyring"),
                        policy,
                        role,
                        agreement,
                    );
                    if version == PolicyVersion::V1_1 && variant == "some" {
                        assert!(reopened.is_ok());
                    } else {
                        assert!(
                            matches!(reopened, Err(Error::Rollback)),
                            "{version:?} {field} {variant}"
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn public_old_budget_payload_bytes_omit_optional_census_and_replay() {
        let (root, _, _) = fixture("old-budget-compatible");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let (chain, address, agreement, _) = budget.identity().unwrap();
        let old = serde_json::json!({"domain":BUDGET_DOMAIN,"chain":chain,"address":address,"agreement":agreement,"policy":policy,"forecast":Usage::default(),"ticket":null});
        let record: BudgetRecord = serde_json::from_value(old.clone()).unwrap();
        assert!(record.native_census.is_none());
        #[derive(Serialize)]
        struct LegacyBudgetRecord<'a> {
            domain: &'a str,
            chain: u64,
            address: [u8; 20],
            agreement: Hash,
            policy: Hash,
            forecast: Usage,
            ticket: &'a Option<AllocationTicket>,
        }
        let legacy = LegacyBudgetRecord {
            domain: &record.domain,
            chain: record.chain,
            address: record.address,
            agreement: record.agreement,
            policy: record.policy,
            forecast: record.forecast,
            ticket: &record.ticket,
        };
        assert_eq!(
            serde_json::to_vec(&record).unwrap(),
            serde_json::to_vec(&legacy).unwrap()
        );
        let encoded = serde_json::to_value(&record).unwrap();
        assert_eq!(encoded, old);
        assert!(encoded.get("native_census").is_none());
        let prior = budget.usage().unwrap();
        let role = budget.role_lease().unwrap();
        drop(budget);
        let budget = SharedRoleBudget::open(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            policy,
            role,
            agreement,
        )
        .unwrap();
        assert_eq!(budget.usage().unwrap(), prior);
        assert!(budget.live_native_census().unwrap().is_none());
        assert!(!budget.exposure_capacity().unwrap());
    }
    /// Real encryption/persistence/replay workload. Run explicitly for L22;
    /// the measured stdout is target-machine evidence, not simulated duration.
    #[test]
    #[ignore = "explicit 32769-entry persistence and measured replay qualification"]
    fn public_audit_beyond_historical_cap_measured() {
        let (root, dir, key) = fixture("audit-32769");
        let policy = crate::public_policy::policy_digest();
        let budget = budget(&root, policy);
        let start = Instant::now();
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            policy,
            &0u64.to_be_bytes(),
            "ACCEPTED",
            Usage::default(),
            budget.clone(),
        )
        .unwrap();
        for next in 1u64..=32768 {
            journal
                .append_observation(
                    journal.sequence(),
                    journal.state_digest(),
                    &next.to_be_bytes(),
                    hash(&next.to_be_bytes()),
                    "OBSERVED",
                    WriteClass::Routine,
                )
                .unwrap();
        }
        let write_ms = start.elapsed().as_millis();
        let usage = journal.usage();
        let audit = journal.audit_ref();
        drop(journal);
        let start = Instant::now();
        let mut value = 0;
        let journal =
            PublicJournal::open(&dir, &key, policy, |r| apply(&mut value, r), budget.clone())
                .unwrap();
        let replay_ms = start.elapsed().as_millis();
        assert_eq!(value, 32768);
        assert_eq!(journal.audit_ref(), audit);
        assert_eq!(journal.usage(), usage);
        assert_eq!(audit.count, 32769);
        assert!(replay_ms < 7200000);
        println!(
            "PUBLIC_AUDIT_32769 ciphertext_bytes={} files={} snapshots={} observations={} audit={} write_ms={} replay_ms={} evidence={}",
            usage.total_bytes().unwrap(),
            usage.files,
            usage.snapshots,
            usage.observation_records,
            usage.audit_entries,
            write_ms,
            replay_ms,
            root.display()
        );
    }
}
