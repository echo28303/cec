//! A mailbox-only RocksDB database. No financial database dependencies.
use super::protocol::{
    CAP_LEN, Capability, Grant, Id, MAX_OBJECT, Pin, Receipt, ReceiptFields, ServiceSigner, hash,
};
use super::{
    Error, Metrics, Result, metric, private_read, private_root, private_write, verify_db_files,
};
use rocksdb::{
    BlockBasedOptions, Cache, DB, DBRecoveryMode, Options, ReadOptions, WriteBatch, WriteOptions,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

#[path = "admission.rs"]
pub mod admission;
#[path = "catalog.rs"]
pub mod catalog;
#[path = "catalog_authority.rs"]
pub mod catalog_authority;
#[path = "copy_repair.rs"]
pub mod copy_repair;
#[path = "journal.rs"]
pub mod journal;
#[path = "migration.rs"]
pub mod migration;
#[path = "publication.rs"]
pub mod publication;
use publication::wire::Capacity;

/// Read only the finite namespace configuration profile and its body offset.
/// This is structural DATA; Config also checks funded policy and journal binding.
pub(crate) fn namespace_config_capacity(raw: &[u8]) -> Result<(Capacity, usize)> {
    match raw.get(..9) {
        Some(b"PNDRS09N\x03")
            if raw.get(9..41) == Some(Capacity::S28LocalV1.identity().as_slice()) =>
        {
            Ok((Capacity::S28LocalV1, 41))
        }
        Some(b"PNDRS09N\x04")
            if raw.get(9..41) == Some(Capacity::DposI5LocalV1.identity().as_slice()) =>
        {
            Ok((Capacity::DposI5LocalV1, 41))
        }
        _ => Err(Error::IntegrityFailure),
    }
}

/// Metadata from the complete O/I/R pass of one immutable audit_inner call.
/// No ciphertext is cached, no lookup can load unvalidated data, and this value
/// is never stored on Store or returned to a mutating caller.
pub(super) struct AuditedAssociations {
    rows: BTreeMap<Id, (Receipt, usize)>,
}
impl AuditedAssociations {
    pub(super) fn get(&self, object: &Id) -> Option<(&Receipt, usize)> {
        self.rows
            .get(object)
            .map(|(receipt, length)| (receipt, *length))
    }
}

/// Small metadata captured by the same complete physical scan. This is local
/// to one locked audit, never a cache of current authority between requests.
#[derive(Default)]
struct AuditedRows {
    admission: Vec<(Vec<u8>, Vec<u8>)>,
    publication: BTreeSet<Vec<u8>>,
    publication_bytes: usize,
}

// Only one locked audit owns this work. Fresh I/R checks precede the disjoint
// O scans, and all workers join before accounting or response completion.
// The finite inventory alone can stream provisional checked object frames.
const AUDIT_OBJECT_WORKERS: usize = 4;
const AUDIT_LARGE_OBJECT_WORKERS: usize = 8;
const AUDIT_LARGE_BYTES: u64 = 512 * 1024 * 1024;
const AUDIT_PARALLEL_BYTES: u64 = 8 * 1024 * 1024;
struct ObjectAudit<'a> {
    indexes: &'a BTreeMap<Id, Receipt>,
    requested: &'a BTreeSet<Id>,
    retain_payloads: bool,
    provisional: Option<&'a (dyn Fn(&Receipt, &[u8]) -> Result<()> + Sync)>,
}
#[derive(Default)]
struct AuditedObjects {
    lengths: BTreeMap<Id, usize>,
    payloads: BTreeMap<Id, Vec<u8>>,
}

const N: &[u8] = b"N\x01";
const L: &[u8] = b"L\x01";
const T: &[u8] = b"T\x01";
fn key(tag: u8, ids: &[&Id]) -> Vec<u8> {
    let mut k = vec![tag, 1];
    for id in ids {
        k.extend_from_slice(*id);
    }
    k
}
fn options(create: bool) -> Options {
    let mut o = Options::default();
    o.create_if_missing(create);
    o.set_error_if_exists(create);
    o.set_wal_recovery_mode(DBRecoveryMode::AbsoluteConsistency);
    o.set_paranoid_checks(true);
    o.set_manual_wal_flush(false);
    o.set_unordered_write(false);
    o.set_use_fsync(true);
    o.set_write_buffer_size(4 * 1024 * 1024);
    o.set_max_write_buffer_number(2);
    o.set_max_background_jobs(2);
    o.set_max_open_files(64);
    o.set_keep_log_file_num(crate::DB_INFO_LOG_RETENTION);
    let mut block = BlockBasedOptions::default();
    block.set_block_cache(&Cache::new_lru_cache(8 * 1024 * 1024));
    o.set_block_based_table_factory(&block);
    o
}
fn durability() -> WriteOptions {
    let mut w = WriteOptions::default();
    w.disable_wal(false);
    w.set_sync(true);
    w
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub objects: u32,
    pub bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            objects: 256,
            bytes: 4 * 1024 * 1024,
        }
    }
}
impl Limits {
    pub(crate) fn validate_for_capacity(self, capacity: Capacity) -> Result<()> {
        let maximum = match capacity {
            Capacity::S28LocalV1 | Capacity::DposI5LocalV1 => {
                super::publication::wire::S28Local::NAMESPACE_BYTES
            }
        };
        if self.objects == 0
            || self.objects > super::publication::wire::S28Local::NAMESPACE_OBJECTS
            || self.bytes == 0
            || self.bytes > maximum
        {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub objects: u32,
    pub bytes: u64,
}
impl Counts {
    fn encode(self) -> [u8; 12] {
        let mut b = [0; 12];
        b[..4].copy_from_slice(&self.objects.to_be_bytes());
        b[4..].copy_from_slice(&self.bytes.to_be_bytes());
        b
    }
    fn parse(b: &[u8]) -> Result<Self> {
        if b.len() != 12 {
            return Err(Error::IntegrityFailure);
        }
        Ok(Self {
            objects: u32::from_be_bytes(b[..4].try_into().unwrap()),
            bytes: u64::from_be_bytes(b[4..].try_into().unwrap()),
        })
    }
    fn plus(self, n: usize) -> Result<Self> {
        Ok(Self {
            objects: self.objects.checked_add(1).ok_or(Error::IntegrityFailure)?,
            bytes: self
                .bytes
                .checked_add(n as u64)
                .ok_or(Error::IntegrityFailure)?,
        })
    }
    fn within(self, objects: u32, bytes: u64) -> bool {
        self.objects <= objects && self.bytes <= bytes
    }
}
pub struct Provisioned {
    pub pin: Pin,
    pub capabilities: Vec<Capability>,
    pub namespace: Id,
}
struct Config {
    capacity: Capacity,
    raw: Zeroizing<Vec<u8>>,
    namespace: Id,
    limits: Limits,
    grants: Vec<Capability>,
    funded: Option<admission::FundedConfig>,
    catalog: Option<catalog::CatalogConfig>,
    journal: Option<journal::JournalConfig>,
}
impl Config {
    fn parse(raw: Zeroizing<Vec<u8>>, signer: &ServiceSigner, metrics: &Metrics) -> Result<Self> {
        let parsed = Self::parse_inner(raw, signer, metrics)?;
        if let Some(journal) = &parsed.journal {
            let funded = parsed.funded.as_ref().ok_or(Error::IntegrityFailure)?;
            let e = &journal.enrollment;
            // The original namespace, policy and signed journal must agree on
            // the exact current capacity; no opaque predecessor lane exists.
            if funded.policy.capacity != parsed.capacity
                || e.lane.config
                    != parsed
                        .capacity
                        .config_binding(e.namespace, e.account, e.policy, e.lane.lane)
            {
                return Err(Error::IntegrityFailure);
            }
        } else {
            return Err(Error::IntegrityFailure);
        }
        Ok(parsed)
    }
    fn parse_inner(
        raw: Zeroizing<Vec<u8>>,
        signer: &ServiceSigner,
        metrics: &Metrics,
    ) -> Result<Self> {
        if raw.starts_with(b"PNDRJ12F\x01") {
            let (base, section) = journal::config_sections(&raw)?;
            let mut parsed = Self::parse_inner(Zeroizing::new(base.to_vec()), signer, metrics)?;
            if parsed.catalog.is_none() || parsed.journal.is_some() {
                return Err(Error::IntegrityFailure);
            }
            let funding = parsed.funded.as_ref().ok_or(Error::IntegrityFailure)?;
            parsed.journal = Some(
                journal::JournalConfig::parse(
                    section,
                    base,
                    parsed.namespace,
                    &funding.policy,
                    signer,
                    metrics,
                )
                .map_err(|_| Error::IntegrityFailure)?,
            );
            parsed.raw = raw;
            return Ok(parsed);
        }
        if raw.starts_with(b"PNDRS11N\x01") {
            let (base, funding, cat) = catalog::config_sections(&raw)?;
            let mut parsed = Self::parse_inner(Zeroizing::new(base.to_vec()), signer, metrics)?;
            let funded = admission::FundedConfig::parse(
                funding,
                signer,
                &parsed.grants,
                parsed.limits,
                metrics,
            )?;
            if funded.encode() != funding || funded.policy.capacity != parsed.capacity {
                return Err(Error::IntegrityFailure);
            }
            let catalog = catalog::CatalogConfig::parse(
                cat,
                &signer.pin,
                &parsed.namespace,
                &funded.policy,
                metrics,
            )?;
            parsed.funded = Some(funded);
            parsed.catalog = Some(catalog);
            parsed.raw = raw;
            return Ok(parsed);
        }
        let (capacity, body) = namespace_config_capacity(&raw)?;
        let offset = body - 9;
        if raw.len() < 118 + offset
            || raw[body..body + 32] != *signer.pin.network()
            || raw[73 + offset..105 + offset] != *signer.pin.public_key()
        {
            return Err(Error::IntegrityFailure);
        }
        let namespace = raw[41 + offset..73 + offset].try_into().unwrap();
        let limits = Limits {
            objects: u32::from_be_bytes(raw[105 + offset..109 + offset].try_into().unwrap()),
            bytes: u64::from_be_bytes(raw[109 + offset..117 + offset].try_into().unwrap()),
        };
        limits
            .validate_for_capacity(capacity)
            .map_err(|_| Error::IntegrityFailure)?;
        let n = raw[117 + offset] as usize;
        let base = 118 + offset + n * CAP_LEN;
        if !(2..=8).contains(&n) || raw.len() < base || raw.len() != base {
            return Err(Error::IntegrityFailure);
        }
        let mut grants = Vec::new();
        let mut ids = BTreeSet::new();
        let mut rights = [false; 2];
        for x in raw[118 + offset..base].chunks_exact(CAP_LEN) {
            let cap = Capability::parse_for_capacity(x, &signer.pin, metrics, capacity)
                .map_err(|_| Error::IntegrityFailure)?;
            if cap.grant().namespace != namespace || !ids.insert(cap.grant().id) {
                return Err(Error::IntegrityFailure);
            }
            rights[(cap.grant().right - 1) as usize] = true;
            grants.push(cap);
        }
        if rights != [true, true] {
            return Err(Error::IntegrityFailure);
        }
        Ok(Self {
            capacity,
            raw,
            namespace,
            limits,
            grants,
            funded: None,
            catalog: None,
            journal: None,
        })
    }
}

enum AuditPayloads {
    Ordinary,
    Repair { missing: Option<Id> },
}

pub struct Store {
    root: std::path::PathBuf,
    db: DB,
    config: Config,
    signer: ServiceSigner,
    // Fresh on each open and never exported: only immutable historical
    // signature facts survive between otherwise complete audits.
    audit_pin: Pin,
    write: Mutex<()>,
    clock: Arc<dyn admission::Clock>,
    // Local host admission floor, additive to the unchanged signed policy.
    admission_free_bytes: u64,
    poisoned: AtomicBool,
    copy_repair: OnceLock<copy_repair::Authority>,
    // A checked absent copy denies ordinary requests while its exact
    // repair remains possible. Other corruption retains the usual poison.
    copy_missing: AtomicBool,
    copy_nonce: Mutex<Option<copy_repair::WriteNonce>>,
    metrics: Arc<Metrics>,
    #[cfg(test)]
    pub(crate) hook: Option<super::Hook>,
}
impl Store {
    fn provision_inner_all(
        root: &Path,
        network: Id,
        namespace: Id,
        limits: Limits,
        grants: Vec<Grant>,
        funding: Option<(admission::Policy, Vec<admission::PermissionFields>)>,
        discovery: Option<(catalog::DiscoverFields, u64)>,
        journal_lane: Option<journal::LaneFields>,
        service_seed: Option<&[u8; 32]>,
        metrics: Arc<Metrics>,
    ) -> Result<(Provisioned, Option<admission::FundedConfig>)> {
        let policy = &funding.as_ref().ok_or(Error::Invalid)?.0;
        let capacity = policy.capacity;
        limits.validate_for_capacity(capacity)?;
        let lane = journal_lane.as_ref().ok_or(Error::Invalid)?;
        if discovery.is_none()
            || lane.config
                != capacity.config_binding(namespace, policy.account, policy.id, lane.lane)
        {
            return Err(Error::Invalid);
        }
        if !(2..=8).contains(&grants.len()) || grants.iter().any(|grant| grant.capacity != capacity)
        {
            return Err(Error::Invalid);
        }
        let parent = private_root(root.parent().ok_or(Error::Denied)?)?;
        if fs::symlink_metadata(root).is_ok() {
            return Err(Error::Denied);
        }
        // Process-role initialization happens before worker threads are created.
        unsafe {
            libc::umask(0o077);
        }
        fs::create_dir(root).map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
        parent.sync_all().map_err(|_| Error::PersistenceUncertain)?;
        metrics.add(metric::FS_SYNC, 1);
        let mut seed = Zeroizing::new([0; 32]);
        if let Some(selected) = service_seed {
            seed.copy_from_slice(selected);
        } else {
            getrandom::fill(&mut *seed).map_err(|_| Error::StorageUnavailable)?;
            metrics.add(metric::KEY_GENERATION, 1);
        }
        let signer = ServiceSigner::from_seed(&seed, network, metrics.clone())?;
        let mut raw = Zeroizing::new(match capacity {
            Capacity::S28LocalV1 => b"PNDRS09N\x03".to_vec(),
            Capacity::DposI5LocalV1 => b"PNDRS09N\x04".to_vec(),
        });
        raw.extend(capacity.identity());
        raw.extend_from_slice(&network);
        raw.extend_from_slice(&namespace);
        raw.extend_from_slice(signer.pin.public_key());
        raw.extend_from_slice(&limits.objects.to_be_bytes());
        raw.extend_from_slice(&limits.bytes.to_be_bytes());
        raw.push(grants.len() as u8);
        for grant in grants {
            if grant.namespace != namespace {
                return Err(Error::Invalid);
            }
            raw.extend_from_slice(signer.capability(grant)?.bytes());
        }
        if let Some((policy, fields)) = funding {
            let permissions = fields
                .into_iter()
                .map(|f| signer.permission(f))
                .collect::<Result<Vec<_>>>()?;
            let funded = admission::FundedConfig {
                policy,
                permissions,
            };
            if let Some((fields, reserved)) = discovery {
                let discover = signer.catalog_capability(fields)?;
                let cat = catalog::provisioned_section(discover, &funded.policy, reserved)?;
                raw = catalog::wrap_config(&raw, &funded.encode(), &cat)?;
            } else {
                raw.extend_from_slice(&funded.encode());
            }
        } else if discovery.is_some() {
            return Err(Error::Invalid);
        }
        if let Some(lane) = journal_lane {
            let base = Config::parse_inner(Zeroizing::new(raw.to_vec()), &signer, &metrics)?;
            if base.catalog.is_none() {
                return Err(Error::Invalid);
            }
            let funded = base.funded.as_ref().ok_or(Error::Invalid)?;
            let journal = journal::JournalConfig::create(
                &raw,
                namespace,
                &funded.policy,
                lane,
                &signer,
                &metrics,
            )?;
            raw = journal::wrap_config(&raw, &journal.encode())?;
        }
        let config = Config::parse(raw, &signer, &metrics)?;
        private_write(root, "seed", &*seed, &metrics)?;
        private_write(root, "config", &config.raw, &metrics)?;
        let db_path = root.join("db");
        let db = DB::open(&options(true), &db_path).map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut batch = WriteBatch::default();
        batch.put(N, &*config.raw);
        if let Some(c) = &config.catalog {
            let mut h = 0u64.to_be_bytes().to_vec();
            h.extend_from_slice(&catalog::initial_anchor(
                &signer.pin,
                &namespace,
                c,
                &config.raw,
                &metrics,
            ));
            batch.put(catalog::HEAD_KEY, h);
        }
        if let Some(journal) = &config.journal {
            Self::journal_initial(journal, &metrics, &mut batch)?;
        }
        if config.funded.is_some() {
            batch.put(admission::ACCOUNTING, admission::initial_counts());
        }
        batch.put(L, 0u64.to_be_bytes());
        batch.put(T, Counts::default().encode());
        batch.put(key(b'U', &[&namespace]), Counts::default().encode());
        for cap in &config.grants {
            if cap.grant().right == 1 {
                batch.put(
                    key(b'Q', &[&namespace, &cap.grant().id]),
                    Counts::default().encode(),
                );
            }
        }
        db.write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        metrics.add(metric::SYNC_BATCH, 1);
        private_root(&db_path)?
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
        private_root(root)?
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
        parent.sync_all().map_err(|_| Error::PersistenceUncertain)?;
        metrics.add(metric::FS_SYNC, 3);
        let out = Provisioned {
            pin: signer.pin.clone(),
            capabilities: config.grants.clone(),
            namespace,
        };
        let store = Self {
            root: root.to_owned(),
            db,
            config,
            audit_pin: signer.pin.for_store_audit(),
            signer,
            write: Mutex::new(()),
            clock: Arc::new(admission::HostClock),
            admission_free_bytes: 0,
            poisoned: AtomicBool::new(false),
            copy_repair: OnceLock::new(),
            copy_missing: AtomicBool::new(false),
            copy_nonce: Mutex::new(None),
            metrics,
            #[cfg(test)]
            hook: None,
        };
        store.audit_inner()?;
        Ok((out, store.config.funded))
    }
    pub fn open(root: &Path, metrics: Arc<Metrics>) -> Result<Self> {
        Self::open_with_clock(root, metrics, Arc::new(admission::HostClock))
    }
    pub fn open_with_clock(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
    ) -> Result<Self> {
        Self::open_with_clock_and_admission_floor(root, metrics, clock, 0)
    }
    pub fn open_with_clock_and_admission_floor(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
        admission_free_bytes: u64,
    ) -> Result<Self> {
        Self::open_selected(root, metrics, clock, admission_free_bytes, None)
    }
    pub(crate) fn open_selected(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
        admission_free_bytes: u64,
        copy_repair: Option<copy_repair::Authority>,
    ) -> Result<Self> {
        #[cfg(test)]
        let diag_started = std::time::Instant::now();
        private_root(root)?;
        let raw = private_read(root, "config", journal::MAX_CONFIG12)?;
        if raw.len() < 118 {
            return Err(Error::IntegrityFailure);
        }
        let namespace_config = if raw.starts_with(b"PNDRJ12F\x01") {
            let (base, _) = journal::config_sections(&raw)?;
            catalog::config_sections(base)?.0
        } else if raw.starts_with(b"PNDRS11N\x01") {
            catalog::config_sections(&raw)?.0
        } else {
            &raw
        };
        let (_, body) = namespace_config_capacity(namespace_config)?;
        let network = namespace_config
            .get(body..body + 32)
            .ok_or(Error::IntegrityFailure)?
            .try_into()
            .map_err(|_| Error::IntegrityFailure)?;
        let seed = private_read(root, "seed", 32)?;
        if seed.len() != 32 {
            return Err(Error::IntegrityFailure);
        }
        let mut fixed = Zeroizing::new([0; 32]);
        fixed.copy_from_slice(&seed);
        let signer = ServiceSigner::from_seed(&fixed, network, metrics.clone())?;
        let config = Config::parse(raw, &signer, &metrics)?;
        #[cfg(test)]
        reopen_component_tests::phase("CONFIG", diag_started);
        if let Some(selection) = &copy_repair {
            selection.selection.check_config(config.capacity, &config.raw, &metrics)?;
        }
        let path = root.join("db");
        verify_db_files(&path)?;
        #[cfg(test)]
        reopen_component_tests::phase("METADATA", diag_started);
        unsafe {
            libc::umask(0o077);
        }
        let db = DB::open(&options(false), &path).map_err(|_| Error::IntegrityFailure)?;
        #[cfg(test)]
        reopen_component_tests::phase("DB_OPEN", diag_started);
        let selection = OnceLock::new();
        if let Some(copy_repair) = copy_repair {
            selection.set(copy_repair).map_err(|_| Error::Invalid)?;
        }
        let store = Self {
            root: root.to_owned(),
            db,
            config,
            audit_pin: signer.pin.for_store_audit(),
            signer,
            write: Mutex::new(()),
            clock,
            admission_free_bytes,
            poisoned: AtomicBool::new(false),
            copy_repair: selection,
            copy_missing: AtomicBool::new(false),
            copy_nonce: Mutex::new(None),
            metrics,
            #[cfg(test)]
            hook: None,
        };
        if let Some(selection) = store.copy_repair.get() {
            store.check_copy_repair_startup(&selection.selection)?;
        } else {
            store.audit_inner()?;
        }
        #[cfg(test)]
        reopen_component_tests::phase("AUDIT", diag_started);
        Ok(store)
    }
    /// Reject fresh admissions before they borrow the host's reserved free disk.
    /// The host includes its full remaining bounded write/DB overhead allowance
    /// above the validator floor. This cannot exclude unrelated external writers.
    pub(crate) fn check_host_admission_disk(&self) -> Result<()> {
        if self.admission_free_bytes == 0 {
            return Ok(());
        }
        let directory = private_root(&self.root)?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(directory.as_raw_fd(), &mut stat) } != 0 {
            return Err(Error::StorageUnavailable);
        }
        let available = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
        if available < u128::from(self.admission_free_bytes) {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(crate) fn admission_materialize_limit(&self) -> usize {
        self.config.capacity.max_object() + admission::TICKET_LEN
    }
    pub fn pin(&self) -> Pin {
        self.signer.pin.clone()
    }
    pub fn authorize(&self, cap: &Capability, right: u8) -> Result<()> {
        // Registry comparison precedes any object/index lookup. A valid signature cannot create a grant.
        if cap.grant().right != right
            || cap.grant().namespace != self.config.namespace
            || !self.config.grants.iter().any(|g| g.bytes() == cap.bytes())
        {
            return Err(Error::Denied);
        }
        Capability::parse(cap.bytes(), &self.signer.pin, &self.metrics)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        Ok(())
    }
    pub fn authorize_object_header(&self, h: &super::protocol::Header) -> Result<()> {
        self.authorize(&h.capability, h.op)?;
        if self.funded() && h.op == 1 {
            let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
            let raw = self
                .read(
                    &key(
                        b'R',
                        &[&self.config.namespace, &h.capability.grant().id, &h.request],
                    ),
                    318,
                )?
                .ok_or(Error::Denied)?;
            let r = Receipt::verify(
                &raw,
                &self.signer.pin,
                &self.config.namespace,
                &h.object,
                &self.metrics,
            )?;
            if r.fields().length as usize != h.length {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
    fn read(&self, k: &[u8], max: usize) -> Result<Option<Vec<u8>>> {
        self.metrics.add(metric::LOOKUP, 1);
        let v = self
            .db
            .get_pinned(k)
            .map_err(|_| Error::StorageUnavailable)?;
        match v {
            Some(v) => {
                if v.len() > max {
                    return Err(Error::IntegrityFailure);
                }
                Ok(Some(v.to_vec()))
            }
            None => Ok(None),
        }
    }
    fn required(&self, k: &[u8], max: usize) -> Result<Vec<u8>> {
        self.read(k, max)?.ok_or(Error::IntegrityFailure)
    }
    fn counts(&self, k: &[u8]) -> Result<Counts> {
        Counts::parse(&self.required(k, 12)?)
    }
    fn seq(&self) -> Result<u64> {
        let b = self.required(L, 8)?;
        if b.len() != 8 {
            return Err(Error::IntegrityFailure);
        }
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn guarded<T>(&self, result: Result<T>) -> Result<T> {
        if matches!(
            result,
            Err(Error::IntegrityFailure | Error::StorageUnavailable | Error::PersistenceUncertain)
        ) {
            self.poisoned.store(true, Ordering::SeqCst);
        }
        result
    }
    fn barrier(&self) -> Result<()> {
        self.db
            .flush_wal(true)
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::WAL_BARRIER, 1);
        Ok(())
    }
    fn association(&self, object: &Id) -> Result<(Receipt, Vec<u8>)> {
        let bytes = self.required(&key(b'O', &[&self.config.namespace, object]), MAX_OBJECT)?;
        let receipt = self.association_bytes(object, &bytes)?;
        Ok((receipt, bytes))
    }
    /// Authenticate the exact bytes already read by the caller. The complete
    /// O/I/R audit uses its iterator value rather than loading/copying O again.
    fn association_bytes(&self, object: &Id, bytes: &[u8]) -> Result<Receipt> {
        let ns = &self.config.namespace;
        let raw = self.required(&key(b'I', &[ns, object]), super::protocol::RECEIPT_LEN)?;
        let r = Receipt::verify(&raw, &self.audit_pin, ns, object, &self.metrics)
            .map_err(|_| Error::IntegrityFailure)?;
        r.verify_bytes(bytes, &self.metrics)?;
        if self.required(
            &key(b'R', &[ns, &r.fields().put_grant, &r.fields().put_request]),
            super::protocol::RECEIPT_LEN,
        )? != raw
        {
            return Err(Error::IntegrityFailure);
        }
        self.association_limits(&r, self.seq()?)?;
        self.metrics.add(metric::READBACK, 1);
        Ok(r)
    }
    fn association_limits(&self, r: &Receipt, sequence: u64) -> Result<()> {
        let grant = self
            .config
            .grants
            .iter()
            .find(|g| {
                g.grant().right == 1
                    && g.grant().id == r.fields().put_grant
                    && g.grant().generation == r.fields().generation
            })
            .ok_or(Error::IntegrityFailure)?;
        if r.fields().length > grant.grant().max_object || r.fields().sequence > sequence {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    fn prepare_put(
        &self,
        batch: &mut WriteBatch,
        cap: &Capability,
        request: Id,
        object: Id,
        bytes: &[u8],
    ) -> Result<(Receipt, Counts)> {
        let ns = &self.config.namespace;
        let rk = key(b'R', &[ns, &cap.grant().id, &request]);
        let ik = key(b'I', &[ns, &object]);
        let ok = key(b'O', &[ns, &object]);
        let qk = key(b'Q', &[ns, &cap.grant().id]);
        let uk = key(b'U', &[ns]);
        let q = self.counts(&qk)?.plus(bytes.len())?;
        let total = self.counts(T)?.plus(bytes.len())?;
        let namespace = self.counts(&uk)?.plus(bytes.len())?;
        if !q.within(cap.grant().max_objects, cap.grant().max_bytes)
            || !total.within(self.config.limits.objects, self.config.limits.bytes)
            || !namespace.within(self.config.limits.objects, self.config.limits.bytes)
        {
            return Err(Error::Busy);
        }
        let sequence = self.seq()?.checked_add(1).ok_or(Error::IntegrityFailure)?;
        let receipt = self.signer.receipt(ReceiptFields {
            namespace: *ns,
            put_grant: cap.grant().id,
            put_request: request,
            object,
            length: bytes.len() as u32,
            digest: hash(bytes, &self.metrics),
            sequence,
            generation: cap.grant().generation,
        })?;
        batch.put(ok, bytes);
        batch.put(ik, receipt.bytes());
        batch.put(rk, receipt.bytes());
        batch.put(qk, q.encode());
        batch.put(uk, namespace.encode());
        batch.put(T, total.encode());
        batch.put(L, sequence.to_be_bytes());
        Ok((receipt, total))
    }
    pub fn put(&self, cap: &Capability, request: Id, object: Id, bytes: &[u8]) -> Result<Receipt> {
        self.authorize(cap, 1)?;
        if bytes.is_empty() || bytes.len() > cap.grant().max_object as usize {
            return Err(Error::Invalid);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded((|| {
            let ns = &self.config.namespace;
            let rk = key(b'R', &[ns, &cap.grant().id, &request]);
            let ik = key(b'I', &[ns, &object]);
            let ok = key(b'O', &[ns, &object]);
            let old_r = self.read(&rk, 318)?;
            let old_i = self.read(&ik, 318)?;
            let old_o = self.read(&ok, MAX_OBJECT)?;
            if old_r.is_some() || old_i.is_some() || old_o.is_some() {
                // Audit all existing rows even when the submitted association conflicts.
                self.audit_inner()?;
                if let (Some(saved), Some(index), Some(payload)) = (old_r, old_i, old_o) {
                    let (receipt, stored) = self.association(&object)?;
                    if saved == index
                        && saved == receipt.bytes()
                        && stored == bytes
                        && payload == bytes
                        && receipt.fields().put_grant == cap.grant().id
                        && receipt.fields().put_request == request
                        && receipt.fields().generation == cap.grant().generation
                    {
                        self.barrier()?;
                        let (again, readback) = self.association(&object)?;
                        if again.bytes() != saved || readback != bytes {
                            return Err(Error::PersistenceUncertain);
                        }
                        return Ok(again);
                    }
                }
                return Err(Error::ImmutableConflict);
            }
            if self.funded() {
                return Err(Error::Denied);
            }
            self.check_host_admission_disk()?;
            let mut batch = WriteBatch::default();
            let (receipt, total) = self.prepare_put(&mut batch, cap, request, object, bytes)?;
            let q = self
                .counts(&key(b'Q', &[ns, &cap.grant().id]))?
                .plus(bytes.len())?;
            let sequence = receipt.fields().sequence;
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(super::Stage::BeforeBatch)?;
            }
            self.db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            self.metrics.add(metric::SYNC_BATCH, 1);
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(super::Stage::AfterSync)?;
            }
            if self.audit_inner()? != total {
                return Err(Error::PersistenceUncertain);
            }
            let (read_receipt, read_bytes) = self.association(&object)?;
            if read_receipt.bytes() != receipt.bytes()
                || read_bytes != bytes
                || self.counts(&key(b'Q', &[ns, &cap.grant().id]))? != q
                || self.seq()? != sequence
            {
                return Err(Error::PersistenceUncertain);
            }
            Ok(read_receipt)
        })())
    }
    pub fn get(&self, cap: &Capability, object: Id) -> Result<(Receipt, Vec<u8>)> {
        self.metrics.add(metric::GET, 1);
        self.authorize_catalog_access(cap.bytes(), catalog::Access::Read)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded(self.audit_inner_collect(
            &BTreeSet::from([object]),
            MAX_OBJECT,
            |_, associations, _, mut payloads| {
                let (receipt, _) = associations.get(&object).ok_or(Error::MissingObject)?;
                if self.migration_delivery_retired(&object)? {
                    return Err(Error::Stale);
                }
                self.barrier()?;
                Ok((
                    receipt.clone(),
                    payloads.remove(&object).ok_or(Error::IntegrityFailure)?,
                ))
            },
        ))
    }
    pub fn get_batch(
        &self,
        requests: &[super::protocol::Header],
    ) -> Result<Vec<(Receipt, Vec<u8>)>> {
        if requests.is_empty() || requests.len() > super::protocol::GET_BATCH_MAX_COUNT {
            return Err(Error::Invalid);
        }
        let mut objects = BTreeSet::new();
        for request in requests {
            if request.op != 2
                || request.length != 0
                || request.capability.grant().capacity != self.config.capacity
                || !objects.insert(request.object)
            {
                return Err(Error::Invalid);
            }
            self.authorize_catalog_access(request.capability.bytes(), catalog::Access::Read)?;
        }
        self.metrics.add(metric::GET, requests.len() as u64);
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        // Reserve the original complete framing, including every member, even
        // while the scan has seen only part of the requested payloads.
        let overhead =
            super::protocol::get_batch_response_length(&vec![1; requests.len()])? - requests.len();
        let payload_limit = (super::protocol::GET_BATCH_MAX_RESPONSE - overhead)
            .min(super::protocol::GET_BATCH_MAX_PAYLOAD);
        self.guarded(self.audit_inner_collect(
            &objects,
            payload_limit,
            |_, associations, _, mut payloads| {
                // Check all requested metadata and the original aggregate bound
                // before publishing any of the bounded, already checked bytes.
                let mut lengths = Vec::with_capacity(requests.len());
                for request in requests {
                    let object = &request.object;
                    let (receipt, _) = associations.get(object).ok_or(Error::MissingObject)?;
                    if self.migration_delivery_retired(object)? {
                        return Err(Error::Stale);
                    }
                    lengths.push(receipt.fields().length);
                }
                super::protocol::get_batch_response_length(&lengths)?;
                let mut out = Vec::with_capacity(requests.len());
                for request in requests {
                    let (receipt, _) = associations
                        .get(&request.object)
                        .ok_or(Error::IntegrityFailure)?;
                    out.push((
                        receipt.clone(),
                        payloads
                            .remove(&request.object)
                            .ok_or(Error::IntegrityFailure)?,
                    ));
                }
                // One fresh WAL barrier covers the complete immutable read response.
                self.barrier()?;
                Ok(out)
            },
        ))
    }
    /// One finite read scope. Payload frames are provisional and reuse the
    /// actual immutable bytes checked by the full audit, without rereading O.
    /// The final frame is emitted only after all checks and the WAL barrier.
    pub(crate) fn startup_inventory(
        &self,
        capacity: Capacity,
        pair: Id,
        catalog: &catalog::Header11,
        object: &super::protocol::Header,
        publication: &publication::Header,
        emit: &(dyn Fn(u8, &[u8]) -> Result<()> + Sync),
    ) -> Result<()> {
        use super::protocol as p;
        if capacity != self.config.capacity
            || catalog.op != 1
            || catalog.length != 0
            || object.op != 2
            || object.length != 0
            || object.object != [0; 32]
            || publication.op != publication::CURRENT
            || publication.length != 0
            || catalog.query == [0; 32]
            || object.request != catalog.query
            || publication.query != catalog.query
        {
            return Err(Error::Invalid);
        }
        let authorize = || {
            self.authorize11(&catalog.capability)?;
            self.authorize_catalog_access(object.capability.bytes(), catalog::Access::Read)?;
            self.authorize_inventory_publication(&publication.capability)
        };
        authorize()?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        authorize()?;
        // A disconnected reader cannot poison durable provider state. Actual
        // audit/storage errors retain guarded()'s original poison semantics.
        let send = |kind, bytes: &[u8]| emit(kind, bytes).map_err(|_| Error::Busy);
        let payload = |receipt: &Receipt, bytes: &[u8]| {
            let mut frame = Zeroizing::new(Vec::with_capacity(
                32 + super::protocol::RECEIPT_LEN + bytes.len(),
            ));
            frame.extend(receipt.fields().object);
            frame.extend(receipt.bytes());
            frame.extend(bytes);
            send(p::INVENTORY_OBJECT, &frame)
        };
        let (counts, transactions) = self.guarded(self.audit_inner_stream(
            &BTreeSet::new(),
            0,
            Some(&payload),
            AuditPayloads::Ordinary,
            |counts, _, _, _| {
                self.inventory_catalog(catalog, &send)?;
                let transactions = self.inventory_publications(pair, &send)?;
                self.barrier()?;
                authorize()?;
                Ok((counts, transactions))
            },
        ))?;
        let mut complete = counts.encode().to_vec();
        complete.extend(transactions.to_be_bytes());
        send(p::INVENTORY_COMPLETE, &complete)
    }
    pub fn audit(&self) -> Result<Counts> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded(self.audit_inner())
    }
    fn audit_inner(&self) -> Result<Counts> {
        self.audit_inner_with(|counts, _, _| Ok(counts))
    }
    // A read-only consumer may reuse this audit's authenticated metadata while
    // its caller still holds Store.write. Borrowed views cannot escape the
    // callback; every later request runs all physical and metadata checks anew.
    fn audit_inner_with<T>(
        &self,
        finish: impl FnOnce(
            Counts,
            &AuditedAssociations,
            Option<&admission::HistoricalProtectionAudit>,
        ) -> Result<T>,
    ) -> Result<T> {
        self.audit_inner_collect(&BTreeSet::new(), 0, |counts, associations, ledger, _| {
            finish(counts, associations, ledger)
        })
    }
    fn audit_object_range(
        &self,
        start: &[u8],
        end: &[u8],
        work: &ObjectAudit<'_>,
    ) -> Result<AuditedObjects> {
        let mut out = AuditedObjects::default();
        let mut options = ReadOptions::default();
        options.set_iterate_lower_bound(start);
        options.set_iterate_upper_bound(end);
        let mut iterator = self.db.raw_iterator_opt(options);
        iterator.seek(start);
        while iterator.valid() && iterator.key().is_some_and(|key| key < end) {
            let k = iterator.key().ok_or(Error::IntegrityFailure)?;
            if k.len() != 66 || k[..2] != *b"O\x01" || k[2..34] != self.config.namespace {
                return Err(Error::IntegrityFailure);
            }
            let id: Id = k[34..66].try_into().unwrap();
            let receipt = work.indexes.get(&id).ok_or(Error::IntegrityFailure)?;
            let bytes = iterator.value().ok_or(Error::IntegrityFailure)?;
            receipt.verify_bytes(bytes, &self.metrics)?;
            self.metrics.add(metric::READBACK, 1);
            if let Some(provisional) = work.provisional {
                // These frames confer no completed inventory: the caller must
                // withhold completion until every remaining audit check passes.
                if self.migration_delivery_retired(&id)? {
                    return Err(Error::Stale);
                }
                provisional(receipt, bytes)?;
            }
            out.lengths.insert(id, bytes.len());
            if work.retain_payloads && work.requested.contains(&id) {
                out.payloads.insert(id, bytes.to_vec());
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(out)
    }
    fn audit_objects(&self, work: &ObjectAudit<'_>, claimed_bytes: u64) -> Result<AuditedObjects> {
        let maximum = if claimed_bytes >= AUDIT_LARGE_BYTES {
            AUDIT_LARGE_OBJECT_WORKERS
        } else {
            AUDIT_OBJECT_WORKERS
        };
        let workers = if claimed_bytes >= AUDIT_PARALLEL_BYTES {
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(maximum)
                .min(work.indexes.len().max(1))
        } else {
            1
        };
        // The outside bounds cover ALL O rows, not merely expected IDs. An
        // orphan, malformed version or foreign namespace cannot fall in a gap.
        let mut bounds = vec![vec![b'O']];
        for split in 1..workers {
            let id = work
                .indexes
                .keys()
                .nth(split * work.indexes.len() / workers)
                .ok_or(Error::IntegrityFailure)?;
            bounds.push(key(b'O', &[&self.config.namespace, id]));
        }
        bounds.push(vec![b'P']);
        let ranges = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut spawn_error = false;
            for range in bounds.windows(2).skip(1) {
                match std::thread::Builder::new().spawn_scoped(scope, || {
                    self.audit_object_range(&range[0], &range[1], work)
                }) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => {
                        spawn_error = true;
                        break;
                    }
                }
            }
            let first = if spawn_error {
                Err(Error::StorageUnavailable)
            } else {
                self.audit_object_range(&bounds[0], &bounds[1], work)
            };
            // Join EVERY worker even after a refusal or failed spawn. Inspect
            // results in key-range order for deterministic refusal precedence.
            let mut results = vec![first];
            results.extend(
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap_or(Err(Error::StorageUnavailable))),
            );
            results.into_iter().collect::<Result<Vec<_>>>()
        })?;
        let mut out = AuditedObjects::default();
        for range in ranges {
            for (id, length) in range.lengths {
                if out.lengths.insert(id, length).is_some() {
                    return Err(Error::IntegrityFailure);
                }
            }
            out.payloads.extend(range.payloads);
        }
        Ok(out)
    }
    /// Read responses may keep only their requested, authenticated bytes from
    /// this scan (at most the caller's existing response payload budget).
    /// Every other object is still checked, and nothing survives the request.
    fn audit_inner_collect<T>(
        &self,
        requested: &BTreeSet<Id>,
        payload_limit: usize,
        finish: impl FnOnce(
            Counts,
            &AuditedAssociations,
            Option<&admission::HistoricalProtectionAudit>,
            BTreeMap<Id, Vec<u8>>,
        ) -> Result<T>,
    ) -> Result<T> {
        self.audit_inner_stream(
            requested,
            payload_limit,
            None,
            AuditPayloads::Ordinary,
            finish,
        )
    }
    fn audit_inner_stream<T>(
        &self,
        requested: &BTreeSet<Id>,
        payload_limit: usize,
        provisional: Option<&(dyn Fn(&Receipt, &[u8]) -> Result<()> + Sync)>,
        physical: AuditPayloads,
        finish: impl FnOnce(
            Counts,
            &AuditedAssociations,
            Option<&admission::HistoricalProtectionAudit>,
            BTreeMap<Id, Vec<u8>>,
        ) -> Result<T>,
    ) -> Result<T> {
        if matches!(physical, AuditPayloads::Ordinary)
            && self.copy_missing.load(Ordering::SeqCst)
        {
            return Err(Error::Busy);
        }
        if payload_limit > super::protocol::GET_BATCH_MAX_PAYLOAD
            || requested.len() > super::protocol::GET_BATCH_MAX_COUNT
        {
            return Err(Error::Invalid);
        }
        if self.required(N, journal::MAX_CONFIG12)? != *self.config.raw {
            return Err(Error::IntegrityFailure);
        }
        // Fresh metadata belongs to this locked audit only. The bytewise
        // iterator visits I before R; O is covered by disjoint scans below.
        let mut indexes = BTreeMap::new();
        let mut retries = BTreeSet::new();
        let mut associations = AuditedAssociations {
            rows: BTreeMap::new(),
        };
        let mut rows = AuditedRows::default();
        let row_limit = self.catalog_row_limit()?;
        let sequence = self.seq()?;
        let claimed_total = self.counts(T)?;
        let mut seen = 0usize;
        let mut iterator = self.db.raw_iterator();
        iterator.seek_to_first();
        while iterator.valid() {
            if iterator.key().is_some_and(|key| key.first() == Some(&b'O')) {
                iterator.seek(b"P");
                continue;
            }
            seen += 1;
            if seen > row_limit {
                return Err(Error::IntegrityFailure);
            }
            let k = iterator.key().ok_or(Error::IntegrityFailure)?;
            let v = iterator.value().ok_or(Error::IntegrityFailure)?;
            if k.len() < 2 || (k[1] != 1 && !self.publication_key(k, v)) {
                return Err(Error::IntegrityFailure);
            }
            match k[0] {
                b'I' => {
                    if k.len() != 66
                        || k[2..34] != self.config.namespace
                        || v.len() != super::protocol::RECEIPT_LEN
                    {
                        return Err(Error::IntegrityFailure);
                    }
                    let id: Id = k[34..66].try_into().unwrap();
                    let receipt = Receipt::verify(
                        v,
                        &self.audit_pin,
                        &self.config.namespace,
                        &id,
                        &self.metrics,
                    )
                    .map_err(|_| Error::IntegrityFailure)?;
                    self.association_limits(&receipt, sequence)?;
                    // One exact signed receipt must own each retry key. A set
                    // comparison alone would collapse two objects claiming it.
                    if !retries.insert(key(
                        b'R',
                        &[
                            &self.config.namespace,
                            &receipt.fields().put_grant,
                            &receipt.fields().put_request,
                        ],
                    )) {
                        return Err(Error::IntegrityFailure);
                    }
                    indexes.insert(id, receipt);
                    if indexes.len() > self.config.limits.objects as usize {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'R' => {
                    if k.len() != 98 || k[2..34] != self.config.namespace || v.len() != 318 {
                        return Err(Error::IntegrityFailure);
                    }
                    if !retries.remove(k) {
                        return Err(Error::IntegrityFailure);
                    }
                    let object: Id = v[170..202].try_into().unwrap();
                    let receipt = indexes.get(&object).ok_or(Error::IntegrityFailure)?;
                    if receipt.bytes() != v
                        || k != key(
                            b'R',
                            &[
                                &self.config.namespace,
                                &receipt.fields().put_grant,
                                &receipt.fields().put_request,
                            ],
                        )
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'Q' => {
                    if k.len() != 66
                        || k[2..34] != self.config.namespace
                        || v.len() != 12
                        || !self
                            .config
                            .grants
                            .iter()
                            .any(|g| g.grant().right == 1 && g.grant().id == k[34..66])
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'U' => {
                    if k != key(b'U', &[&self.config.namespace]) || v.len() != 12 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'N' => {
                    if k != N || v != *self.config.raw {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'T' => {
                    if k != T || v.len() != 12 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                b'L' => {
                    if k != L || v.len() != 8 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                _ if self.catalog_authority_key(k, v) => (),
                _ if self.journal_key(k, v) => (),
                _ if self.publication_key(k, v) => (),
                _ if self.catalog_key(k, v) => (),
                _ if self.admission_key(k, v) => (),
                _ if self.migration_key(k, v) => (),
                _ => return Err(Error::IntegrityFailure),
            }
            if self.admission_key(k, v) {
                rows.admission.push((k.to_vec(), v.to_vec()));
            }
            if self.publication_key(k, v) {
                rows.publication.insert(k.to_vec());
                rows.publication_bytes = rows
                    .publication_bytes
                    .checked_add(k.len() + v.len())
                    .ok_or(Error::IntegrityFailure)?;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        if !retries.is_empty() {
            return Err(Error::IntegrityFailure);
        }
        // Signed I lengths bound allocation before workers start. Every copied
        // O must match that exact length/hash first; disjoint ranges and unique
        // IDs keep the sum within the existing request-wide payload budget.
        // Oversize requests cache nothing but still complete every fresh check.
        let retain_payloads = requested
            .iter()
            .try_fold(0usize, |used, id| {
                let length = indexes
                    .get(id)
                    .map_or(0, |receipt| receipt.fields().length as usize);
                used.checked_add(length)
                    .filter(|next| *next <= payload_limit)
            })
            .is_some();
        let work = ObjectAudit {
            indexes: &indexes,
            requested,
            retain_payloads,
            provisional,
        };
        let mut objects = self.audit_objects(&work, claimed_total.bytes)?;
        if let AuditPayloads::Repair { missing: Some(id) } = physical {
            // Only the dedicated repair audit may represent an absent O by its
            // checked I/R length. All other physical rows and metadata still
            // have to pass. No read response can contain bytes for this row.
            if provisional.is_some() || !requested.is_empty() || objects.lengths.contains_key(&id) {
                return Err(Error::IntegrityFailure);
            }
            let receipt = indexes.get(&id).ok_or(Error::Denied)?;
            objects.lengths.insert(id, receipt.fields().length as usize);
        }
        if objects.lengths.keys().ne(indexes.keys())
            || seen
                .checked_add(objects.lengths.len())
                .ok_or(Error::IntegrityFailure)?
                > row_limit
        {
            return Err(Error::IntegrityFailure);
        }
        for (id, receipt) in indexes {
            associations
                .rows
                .insert(id, (receipt, objects.lengths[&id]));
        }
        let mut total = Counts::default();
        let mut quotas: BTreeMap<Id, Counts> = self
            .config
            .grants
            .iter()
            .filter(|g| g.grant().right == 1)
            .map(|g| (g.grant().id, Counts::default()))
            .collect();
        let mut sequences = BTreeSet::new();
        for (receipt, length) in associations.rows.values() {
            let f = receipt.fields();
            if !sequences.insert(f.sequence) {
                return Err(Error::IntegrityFailure);
            }
            total = total.plus(*length)?;
            let q = quotas
                .get_mut(&f.put_grant)
                .ok_or(Error::IntegrityFailure)?;
            *q = q.plus(*length)?;
        }
        if sequence != total.objects as u64
            || claimed_total != total
            || self.counts(&key(b'U', &[&self.config.namespace]))? != total
            || !total.within(self.config.limits.objects, self.config.limits.bytes)
        {
            return Err(Error::IntegrityFailure);
        }
        for cap in self.config.grants.iter().filter(|g| g.grant().right == 1) {
            let q = quotas[&cap.grant().id];
            if self.counts(&key(b'Q', &[&self.config.namespace, &cap.grant().id]))? != q
                || !q.within(cap.grant().max_objects, cap.grant().max_bytes)
            {
                return Err(Error::IntegrityFailure);
            }
        }
        // All physical, index, retry and quota checks above precede reuse.
        // The checked metadata and funded view die here before any write.
        let ledger = self.admission_audit_rows(&associations, &rows.admission)?;
        self.catalog_audit(ledger.as_ref(), &associations)?;
        self.journal_audit()?;
        self.publication_audit(ledger.as_ref(), &associations, &rows)?;
        self.migration_audit()?;
        self.catalog_authority_audit()?;
        finish(total, &associations, ledger.as_ref(), objects.payloads)
    }
    #[cfg(test)]
    pub fn test_oracle(&self) -> Result<[u64; 6]> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        let counts = self.audit_inner()?;
        let mut rows = [0u64; 3];
        let mut iter = self.db.raw_iterator();
        iter.seek_to_first();
        while iter.valid() {
            match iter.key().ok_or(Error::IntegrityFailure)?[0] {
                b'O' => rows[0] += 1,
                b'I' => rows[1] += 1,
                b'R' => rows[2] += 1,
                _ => (),
            }
            iter.next();
        }
        iter.status().map_err(|_| Error::IntegrityFailure)?;
        Ok([
            rows[0],
            rows[1],
            rows[2],
            self.seq()?,
            counts.objects as u64,
            counts.bytes,
        ])
    }
    #[cfg(test)]
    pub fn test_capability(&self, grant: Grant) -> Result<Capability> {
        self.signer.capability(grant)
    }
}

/// Only compiled into the test executable, never the normal library or wire.
#[cfg(test)]
pub enum Corruption {
    MissingIndex(Id),
    ChangedObject(Id),
    MissingSchema,
    BadCount,
}
#[cfg(test)]
pub fn corrupt_stopped(root: &Path, namespace: &Id, corruption: Corruption) -> Result<()> {
    private_root(root)?;
    verify_db_files(&root.join("db"))?;
    let db = DB::open(&options(false), root.join("db")).map_err(|_| Error::StorageUnavailable)?;
    let mut batch = WriteBatch::default();
    match corruption {
        Corruption::MissingIndex(id) => batch.delete(key(b'I', &[namespace, &id])),
        Corruption::ChangedObject(id) => {
            let k = key(b'O', &[namespace, &id]);
            let mut v = db
                .get(&k)
                .map_err(|_| Error::StorageUnavailable)?
                .ok_or(Error::MissingObject)?;
            if v.is_empty() {
                return Err(Error::Invalid);
            }
            v[0] ^= 1;
            batch.put(k, v);
        }
        Corruption::MissingSchema => batch.delete(N),
        Corruption::BadCount => batch.put(
            T,
            Counts {
                objects: 99,
                bytes: 1,
            }
            .encode(),
        ),
    }
    db.write_opt(batch, &durability())
        .map_err(|_| Error::PersistenceUncertain)
}

#[cfg(test)]
#[path = "get_batch_tests.rs"]
mod get_batch_tests;

#[cfg(test)]
mod current_config_tests {
    use super::*;

    #[test]
    fn namespace_profile_is_exact_and_predecessors_have_no_reader() {
        for (version, capacity) in [(3, Capacity::S28LocalV1), (4, Capacity::DposI5LocalV1)] {
            let mut raw = b"PNDRS09N\0".to_vec();
            raw[8] = version;
            raw.extend(capacity.identity());
            assert_eq!(namespace_config_capacity(&raw).unwrap(), (capacity, 41));
            let mut substituted = raw.clone();
            substituted[9] ^= 1;
            assert!(namespace_config_capacity(&substituted).is_err());
            for old in [1, 2] {
                let mut predecessor = raw.clone();
                predecessor[8] = old;
                assert!(namespace_config_capacity(&predecessor).is_err());
            }
        }
    }
}

#[cfg(test)]
#[path = "reopen_component_tests.rs"]
mod reopen_component_tests;
