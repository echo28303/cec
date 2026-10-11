//! Public ETH payload v2. Historical local journal/archive formats are unchanged.
//! Observations are bounded deltas; complete audit history remains in the linked
//! encrypted stream. Capacity limits are policy constants, never configuration.
use crate::{Error, Hash, Result, hash, store::EncryptedJournal};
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
            || self.files > if recovery { 131072 } else { 122880 }
            || self.chunks > if recovery { 2048 } else { 1920 }
            || self.native_heights > 65536
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    pub fn admission(&self) -> Result<()> {
        self.validate(WriteClass::Routine)?;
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
        self.validate(WriteClass::EssentialRecovery)?;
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
            || self.files >= 122880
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
        let path = CString::new(directory.as_os_str().as_bytes()).map_err(|_| Error::Io)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(Error::Io);
        }
        let stat = unsafe { stat.assume_init() };
        let free = (stat.f_bavail as u128) * (stat.f_frsize as u128);
        let need = u128::from(self.total_bytes()?) * 2 + u128::from(4 * GIB);
        // Check the remaining logical envelope independently of byte headroom.
        if free < need || stat.f_favail < 131072_u64.saturating_sub(self.files) {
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
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if chain != 11155111 || address == [0; 20] {
            return Err(Error::Network);
        }
        let directory = Path::new("/tmp").join(format!("cec-eth-account-ownership-{}", unsafe {
            libc::geteuid()
        }));
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Io),
        }
        let metadata = fs::symlink_metadata(&directory).map_err(|_| Error::Io)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o777 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Permissions);
        }
        let path = directory.join(format!("account-{chain}-{}.lock", hex::encode(address)));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Io)?;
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
            anchor: directory.join(format!("account-{chain}-{}.budget", hex::encode(address))),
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
    usage: Usage,
    forecast: Usage,
    tickets: std::collections::BTreeMap<(String, u64, Hash), Usage>,
    max_snapshot: u64,
    financial_metadata: std::collections::BTreeMap<u64, u64>,
    forecast_bookkeeping: std::collections::BTreeMap<u64, Usage>,
    last_projection_source: Usage,
    native_census: Option<NativeCensusRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetRecord {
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
const BUDGET_DOMAIN: &str = "CEC-ETH-PUBLIC-BUDGET-v1";
impl SharedRoleBudget {
    pub fn create(
        role_root: &Path,
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        forecast: Usage,
        role: RoleLease,
        agreement: Hash,
    ) -> Result<Self> {
        if agreement == [0; 32] {
            return Err(Error::Terms);
        }
        forecast.admission()?;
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
        forecast.check_disk(&root)?;
        let record = BudgetRecord {
            domain: BUDGET_DOMAIN.into(),
            chain: role.chain(),
            address: role.address(),
            agreement,
            policy,
            forecast,
            ticket: None,
            native_census: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let mut usage = Usage {
            files: 3,
            ..Usage::default()
        };
        let journal = EncryptedJournal::create_domain(
            directory,
            keyring,
            &raw,
            BUDGET_DOMAIN,
            |_, cipher| {
                usage = usage.checked_add(Usage {
                    metadata_bytes: cipher.len() as u64,
                    files: 1,
                    ..Usage::default()
                })?;
                usage.validate(WriteClass::Routine)?;
                usage.projected(forecast).check_disk(&root)
            },
        )?;
        role.bind_budget(agreement, policy, journal.head())?;
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(
            RoleBudget {
                journal,
                root,
                directory: directory.into(),
                keyring: keyring.into(),
                role,
                agreement,
                policy,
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
                            metadata_bytes: usage.metadata_bytes,
                            files: 1,
                            ..Usage::default()
                        },
                    ),
                ]),
                last_projection_source: projection_source(
                    usage,
                    Usage {
                        metadata_bytes: usage.metadata_bytes,
                        files: 1,
                        ..Usage::default()
                    },
                )?,
                native_census: None,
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
        let journal = EncryptedJournal::open_replay(
            directory,
            keyring,
            BUDGET_DOMAIN,
            |seq, raw, cipher, digest| {
                if seq == 1 {
                    origin = digest;
                }
                let record: BudgetRecord =
                    serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
                if record.domain != BUDGET_DOMAIN
                    || record.policy != policy
                    || record.chain != role.chain()
                    || record.address != role.address()
                    || record.agreement != agreement
                {
                    return Err(Error::Rollback);
                }
                if seq == 1 {
                    record.forecast.admission()?;
                } else {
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
                let forecast_only = record.ticket.is_none() && record.native_census.is_none();
                if record.ticket.is_some() && record.native_census.is_some() {
                    return Err(Error::Rollback);
                }
                let class = if let Some(ticket) = record.ticket {
                    if seq == 1 || !valid_member(&ticket.member) {
                        return Err(Error::Rollback);
                    }
                    debit = debit.checked_add(census_ticket_debit(
                        native_census.as_ref(),
                        &tickets,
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
                    debit = debit.checked_add(census_delta(old, census.high_water, registered))?;
                    let class = census.class;
                    native_census = Some(census);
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
                usage.validate(class)
            },
        )?;
        journal.inspect_orphans(|_, cipher| {
            usage = usage.checked_add(Usage {
                metadata_bytes: cipher as u64,
                files: 1,
                ..Usage::default()
            })?;
            usage.validate(WriteClass::EssentialRecovery)
        })?;
        role.bind_budget(agreement, policy, origin)?;
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(
            RoleBudget {
                journal,
                root,
                directory: directory.into(),
                keyring: keyring.into(),
                role,
                agreement,
                policy,
                usage,
                forecast: forecast.ok_or(Error::Rollback)?,
                tickets,
                max_snapshot,
                financial_metadata,
                forecast_bookkeeping,
                last_projection_source,
                native_census,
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
        let mut inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        if !valid_member(member)
            || inner
                .tickets
                .contains_key(&(member.into(), sequence, digest))
        {
            return Err(Error::Cas);
        }
        if class == WriteClass::Routine && inner.usage.watermark()? == Watermark::RecoveryOnly {
            return Err(Error::Limit);
        }
        let record = BudgetRecord {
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
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let allocation_debit = census_ticket_debit(
            inner.native_census.as_ref(),
            &inner.tickets,
            member,
            sequence,
            allocation,
        )?;
        let prior = inner.usage;
        let forecast = inner.forecast;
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
                next.validate(class)?;
                next.projected(forecast).check_disk(&root)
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
        inner.journal.check_current()?;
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
        inner.journal.check_current()?;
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
        if class == WriteClass::Routine && inner.usage.watermark()? == Watermark::RecoveryOnly {
            return Err(Error::Limit);
        }
        let registered = census_registered(&inner.tickets, &roots)?;
        let delta = census_delta(old, high_water, registered);
        let observation = NativeCensusRecord {
            binding,
            roots,
            high_water,
            class,
        };
        let record = BudgetRecord {
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast: inner.forecast,
            ticket: None,
            native_census: Some(observation.clone()),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let prior = inner.usage;
        let forecast = inner.forecast;
        let root = inner.root.clone();
        let seq = inner.journal.sequence();
        let mut next = prior;
        inner.journal.append_checked(seq, &raw, |_, cipher| {
            next = prior.checked_add(delta)?.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            next.validate(class)?;
            next.projected(forecast).check_disk(&root)
        })?;
        inner.usage = next;
        inner.native_census = Some(observation);
        Ok(())
    }
    pub fn live_native_census(&self) -> Result<Option<(Hash, Vec<NativeCensusRoot>, Usage)>> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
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
        if digest != expected || policy != crate::public_policy::policy_digest() {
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
        inner.journal.check_current()?;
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
            domain: BUDGET_DOMAIN.into(),
            chain: inner.role.chain(),
            address: inner.role.address(),
            agreement: inner.agreement,
            policy: inner.policy,
            forecast,
            ticket: None,
            native_census: None,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Limit)?);
        let prior = inner.usage;
        let root = inner.root.clone();
        let sequence = inner.journal.sequence();
        let mut next = prior;
        inner.journal.append_checked(sequence, &raw, |_, cipher| {
            next = prior.checked_add(Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Usage::default()
            })?;
            next.validate(WriteClass::EssentialRecovery)?;
            next.projected(forecast).check_disk(&root)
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
        inner.journal.check_current()?;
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
        drop(inner);
        self.increase_forecast_source(projection, Some(source))
    }
    /// Admission of funding/first disclosure is stricter than retaining a
    /// routine observation. Forecast failure never grants reserve consumption.
    pub fn exposure_capacity(&self) -> Result<bool> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok(inner.native_census.is_some()
            && inner.usage.watermark()? != Watermark::RecoveryOnly
            && inner.usage.projected(inner.forecast).admission().is_ok())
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
    pub fn identity(&self) -> Result<(u64, [u8; 20], Hash, Hash)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok((
            inner.role.chain(),
            inner.role.address(),
            inner.agreement,
            inner.policy,
        ))
    }
    pub fn role_lease(&self) -> Result<RoleLease> {
        Ok(self.0.lock().map_err(|_| Error::Persistence)?.role.clone())
    }
    pub fn paths(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok((
            inner.root.clone(),
            inner.directory.clone(),
            inner.keyring.clone(),
        ))
    }
    pub fn allocations(&self) -> Result<Vec<(String, u64, Hash, Usage)>> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok(inner
            .tickets
            .iter()
            .map(|((name, seq, digest), usage)| (name.clone(), *seq, *digest, *usage))
            .collect())
    }
    pub fn usage(&self) -> Result<Usage> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok(inner.usage)
    }
    pub fn forecast(&self) -> Result<Usage> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        Ok(inner.forecast)
    }
    pub fn head(&self) -> Result<(u64, Hash)> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        Ok((inner.journal.sequence(), inner.journal.head()))
    }
    pub fn export_preflight(&self, complete_bundle: Usage) -> Result<()> {
        let inner = self.0.lock().map_err(|_| Error::Persistence)?;
        inner.journal.check_current()?;
        complete_bundle.validate(WriteClass::EssentialRecovery)?;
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
        combined.validate(WriteClass::EssentialRecovery)?;
        combined.check_disk(&inner.root)
    }
    /// Register an immutable externally produced ciphertext/native history file
    /// before any dependent effect. Size/hash are measured from the exact file;
    /// allocation identifies its domain and independently applicable counters.
    pub fn register_file(&self, path: &Path, allocation: Usage, class: WriteClass) -> Result<()> {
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
        self.charge(&name, 0, digest, allocation, class)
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
        self.forecast.admission()
    }
}
pub struct PublicJournal {
    journal: EncryptedJournal,
    directory: PathBuf,
    keyring: PathBuf,
    policy_digest: Hash,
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
        forecast.admission()?;
        if budget.identity()?.3 != policy_digest {
            return Err(Error::Network);
        }
        if budget.forecast()? != forecast {
            return Err(Error::State);
        }
        // Before creation use the existing parent for the statvfs prerequisite.
        forecast.check_disk(directory.parent().ok_or(Error::Io)?)?;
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
        let journal = EncryptedJournal::create_domain(
            directory,
            keyring,
            &raw,
            DOMAIN,
            |sequence, cipher| {
                let member = budget.member(directory)?;
                let debit = record.debit(cipher.len())?;
                budget.charge(
                    &member,
                    sequence,
                    hash(cipher),
                    debit.checked_add(Usage {
                        files: 3,
                        ..Usage::default()
                    })?,
                    WriteClass::Routine,
                )?;
                usage = usage.checked_add(debit)?;
                usage.validate(WriteClass::Routine)?;
                usage.check_disk(directory)
            },
        )?;
        Ok(Self {
            journal,
            directory: directory.into(),
            keyring: keyring.into(),
            policy_digest,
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
        let journal = EncryptedJournal::open_replay(
            directory,
            keyring,
            DOMAIN,
            |sequence, raw, cipher, digest| {
                let record: PublicRecord =
                    serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
                record.validate(policy_digest, state, audit)?;
                let mut debit = record.debit(cipher)?;
                if sequence == 1 {
                    debit = debit.checked_add(Usage {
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
                usage.validate(record.class)?;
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
            usage.validate(WriteClass::EssentialRecovery)
        })?;
        Ok(Self {
            journal,
            directory: directory.into(),
            keyring: keyring.into(),
            policy_digest,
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
        if class == WriteClass::Routine && self.usage.watermark()? == Watermark::RecoveryOnly {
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
                next.validate(class)?;
                next.projected(self.forecast).check_disk(&self.directory)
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
        let policy = [7; 32];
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
        let budget = budget(&root, [3; 32]);
        let mut journal = PublicJournal::create(
            &dir,
            &key,
            [3; 32],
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
        let policy = [11; 32];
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
        let (root, dir, key) = fixture("charged-orphan");
        let policy = [13; 32];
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
    #[test]
    fn actual_encrypted_acceleration_freezes_and_forecast_survives_restart() {
        let (root, dir, key) = fixture("rate-freeze");
        let policy = [15; 32];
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
        let policy = [17; 32];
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
        let policy = [19; 32];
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
        let policy = [19; 32];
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
        let policy = [9; 32];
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
        let policy = [9; 32];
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
    fn public_old_budget_payload_bytes_omit_optional_census_and_replay() {
        let (root, _, _) = fixture("old-budget-compatible");
        let policy = [9; 32];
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
        let policy = [9; 32];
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
