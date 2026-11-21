//! Stable-slot subset-removal core-development handover through the ordinary guarded writer.
//! These records are safety knowledge. They never authorize a ledger mutation.
use super::*;
use cec_core::handover::{
    Capacity, Completion, InstallAck, Manifest, Report as FinancialReport, Transition,
};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
const LOCAL_DEPENDENCY_BYTES: usize = 512 * 1024;
#[cfg(test)]
const GLOBAL_DEPENDENCY_BYTES: usize = 4 * LOCAL_DEPENDENCY_BYTES;

/// Capacity belongs to the admitted descriptor, never a claimed peer context.
pub(super) fn handover_capacity(ledger: &Ledger) -> Capacity {
    if ledger.descriptor().dpos_b08_local() {
        Capacity::DposB08Local
    } else if ledger.descriptor().dpos_authority_continuity() {
        Capacity::DposB03Local
    } else if ledger.descriptor().dpos_s06_local() || ledger.descriptor().swaps_s18_local() {
        Capacity::DposS06Local
    } else {
        Capacity::Legacy
    }
}
/// Reserve future certificate growth when an optional obligation is admitted.
/// Current membership is not a bound on later authenticated slot inventories.
fn capacity_certificate_bytes(ledger: &Ledger, capacity: Capacity) -> Result<usize, StoreError> {
    if capacity.stable_slots() {
        let slots = capacity.max_slots();
        41usize
            .checked_add(AuthorityTag::SIZE)
            .and_then(|n| n.checked_add(slots.div_ceil(8)))
            .and_then(|n| n.checked_add(slots.checked_mul(64)?))
            .ok_or(StoreError::Limit)
    } else {
        Ok(Certificate::max_size(&ledger.cec_roster_at(
            ledger.height().checked_add(1).ok_or(StoreError::Limit)?,
        )?)?)
    }
}
/// Creation, replay and optional admission reserve against the same finite
/// journal resource. Derived credit never changes a retained record's bytes.
pub(super) fn check_journal_headroom(
    journal: u64,
    credit: u64,
    maximum: u64,
) -> Result<(), StoreError> {
    if journal.checked_add(credit).is_none_or(|n| n > maximum) {
        return Err(StoreError::Busy);
    }
    Ok(())
}
/// Historical profiles retain their exact total journal allowance. S01's
/// retained intervals are priced against physical space at the owning store.
pub(super) fn check_selected_journal_headroom(
    ledger: &Ledger,
    journal: u64,
    credit: u64,
    resources: WriterResourceLimits,
) -> Result<(), StoreError> {
    if ledger.descriptor().dpos_synthetic_candidate() {
        journal.checked_add(credit).ok_or(StoreError::Limit)?;
        Ok(())
    } else {
        check_journal_headroom(journal, credit, resources.max_journal_bytes)
    }
}

/// Finite additional-space quote for the current retained interval. Existing
/// files remain; free-space observation is not an exclusive physical reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetainedSpaceQuote {
    pub(super) bytes: u64,
    pub(super) inodes: u64,
}
#[derive(Clone, Copy)]
struct RetainedStoreSample {
    sst_bytes: u64,
    mem_bytes: u64,
    sst_files: u64,
}
fn retained_store_sample(store: &Store) -> Result<RetainedStoreSample, StoreError> {
    let mut sample = RetainedStoreSample {
        sst_bytes: 0,
        mem_bytes: 0,
        sst_files: 0,
    };
    for name in std::iter::once("default").chain(crate::COLUMN_FAMILIES.iter().copied()) {
        let cf = store.db.cf_handle(name).ok_or(StoreError::Layout)?;
        let sst = store
            .db
            .property_int_value_cf(&cf, rocksdb::properties::TOTAL_SST_FILES_SIZE)?
            .ok_or(StoreError::Busy)?;
        let mem = store
            .db
            .property_int_value_cf(&cf, rocksdb::properties::CUR_SIZE_ALL_MEM_TABLES)?
            .ok_or(StoreError::Busy)?;
        sample.sst_bytes = sample.sst_bytes.checked_add(sst).ok_or(StoreError::Limit)?;
        sample.mem_bytes = sample.mem_bytes.checked_add(mem).ok_or(StoreError::Limit)?;
        // The unchanged default RocksDB level policy has seven levels. These
        // are bounded metadata properties, never a directory/history scan.
        for level in 0..7 {
            let value = store
                .db
                .property_value_cf(&cf, &format!("rocksdb.num-files-at-level{level}"))?
                .ok_or(StoreError::Busy)?;
            if value.len() > 20 {
                return Err(StoreError::Integrity);
            }
            let count = value.parse::<u64>().map_err(|_| StoreError::Integrity)?;
            sample.sst_files = sample
                .sst_files
                .checked_add(count)
                .ok_or(StoreError::Limit)?;
        }
    }
    Ok(sample)
}
fn retained_space_quote(
    public: cec_ledger::staking::RetainedIntervalResources,
    sample: RetainedStoreSample,
    retained_journal: u64,
    private_credit: u64,
) -> Result<RetainedSpaceQuote, StoreError> {
    if public.selected_end < public.committed_cut || public.page_peak_bytes < public.page_new_bytes
    {
        return Err(StoreError::Integrity);
    }
    // Guard retains the exact logical write history. Count multiple DB/WAL
    // materializations plus actual SST/memtable high water, rather than treating
    // an empty private pending queue as absence of retained recovery data.
    let logical = retained_journal.checked_mul(8).ok_or(StoreError::Limit)?;
    let observed = sample
        .sst_bytes
        .checked_add(sample.mem_bytes.checked_mul(2).ok_or(StoreError::Limit)?)
        .ok_or(StoreError::Limit)?;
    let db = logical.max(observed);
    // Additional original-DB compaction overlap and the replay-derived audit
    // DB/WAL/SST copies. No all-prefix hash/read is needed to obtain this quote.
    let audit_overlap = db
        .checked_add(private_credit.checked_mul(8).ok_or(StoreError::Limit)?)
        .and_then(|n| n.checked_mul(4))
        .ok_or(StoreError::Limit)?;
    let bytes = public
        .page_peak_bytes
        .checked_add(audit_overlap)
        .and_then(|n| n.checked_add(private_credit))
        .and_then(|n| n.checked_add(64 * 1024 * 1024))
        .ok_or(StoreError::Limit)?;
    let inodes = public
        .page_new_objects
        .checked_mul(2)
        .and_then(|n| n.checked_add(sample.sst_files.checked_mul(4)?))
        .and_then(|n| n.checked_add(4096))
        .ok_or(StoreError::Limit)?;
    Ok(RetainedSpaceQuote { bytes, inodes })
}
fn retained_with_operating_floor(
    ledger: &Ledger,
    quote: RetainedSpaceQuote,
) -> Result<RetainedSpaceQuote, StoreError> {
    if !ledger.descriptor().dpos_synthetic_candidate() {
        return Ok(quote);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        let (bytes, inodes) = ledger
            .descriptor()
            .local_pndr_authorization()
            .and_then(|permit| permit.retained_live())
            .ok_or(StoreError::FastPathDisabled)?
            .resource_floor();
        Ok(RetainedSpaceQuote {
            bytes: quote.bytes.checked_add(bytes).ok_or(StoreError::Limit)?,
            inodes: quote.inodes.checked_add(inodes).ok_or(StoreError::Limit)?,
        })
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    Err(StoreError::FastPathDisabled)
}

fn retained_check_available(
    quote: RetainedSpaceQuote,
    bytes: u64,
    inodes: u64,
) -> Result<(), StoreError> {
    if quote.bytes > bytes || quote.inodes > inodes {
        return Err(StoreError::Busy);
    }
    Ok(())
}
pub(super) fn retained_available(path: &std::path::Path) -> Result<(u64, u64, u64), StoreError> {
    use std::os::unix::ffi::OsStrExt;
    let name =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| StoreError::Layout)?;
    let mut result = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the NUL-terminated pathname remains live, statvfs writes exactly
    // one correctly aligned libc structure, and initialization is read only on0.
    if unsafe { libc::statvfs(name.as_ptr(), result.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let result = unsafe { result.assume_init() };
    let unit = if result.f_frsize == 0 {
        result.f_bsize
    } else {
        result.f_frsize
    };
    if unit == 0 {
        return Err(StoreError::Busy);
    }
    let bytes = u64::try_from(u128::from(result.f_bavail) * u128::from(unit))
        .map_err(|_| StoreError::Limit)?;
    Ok((bytes, result.f_favail, unit))
}
struct RetainedPublicationPermit {
    bytes: u64,
    files: u64,
}
impl cec_ledger::page_store::PublicationPermit for RetainedPublicationPermit {
    fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
        if bytes < 0 || files < 0 || bytes as u64 > self.bytes || files as u64 > self.files {
            return Err(());
        }
        Ok(())
    }
    fn published(self: Box<Self>) -> std::result::Result<(), ()> {
        Ok(())
    }
}
pub(super) fn retained_publication_budget(
    path: &std::path::Path,
    quote: RetainedSpaceQuote,
) -> Result<cec_ledger::page_store::PublicationBudget, StoreError> {
    use std::os::unix::fs::MetadataExt;
    let root = path.canonicalize()?;
    let device = std::fs::metadata(&root)?.dev();
    Ok(Arc::new(move |path, growth| {
        let actual = path.canonicalize().map_err(|_| ())?;
        if !actual.starts_with(&root) || std::fs::metadata(&actual).map_err(|_| ())?.dev() != device
        {
            return Err(());
        }
        let (bytes, inodes, _) = retained_available(&actual).map_err(|_| ())?;
        let wanted = RetainedSpaceQuote {
            bytes: quote.bytes.checked_add(growth.bytes).ok_or(())?,
            inodes: quote.inodes.checked_add(growth.files).ok_or(())?,
        };
        retained_check_available(wanted, bytes, inodes).map_err(|_| ())?;
        Ok(Box::new(RetainedPublicationPermit {
            bytes: growth.bytes,
            files: growth.files,
        }))
    }))
}
/// Admit the first native page import at its actual owned destination. No
/// current writer/database exists yet; price the same selected interval and
/// fresh Guard envelope, then require actual free bytes/inodes before writes.
/// This is an operating estimate, not an exclusive physical reservation.
pub(super) fn native_history_genesis_budget(
    genesis: &Ledger,
    directory: &std::path::Path,
    resources: WriterResourceLimits,
) -> Result<cec_ledger::page_store::PublicationBudget, StoreError> {
    use std::os::unix::fs::DirBuilderExt;
    if !directory.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    crate::guard::check_private(directory, true)?;
    let staking = genesis.staking().ok_or(StoreError::Configuration)?;
    let credit = financial_headroom(
        genesis,
        handover_capacity(genesis).max_transitions() as usize,
    )?;
    check_selected_journal_headroom(genesis, 80, credit, resources)?;
    let quote = retained_space_quote(
        staking
            .retained_interval_resources()
            .map_err(cec_ledger::LedgerError::Staking)?,
        RetainedStoreSample {
            sst_bytes: 0,
            mem_bytes: 0,
            sst_files: 0,
        },
        80,
        credit,
    )?;
    let quote = retained_with_operating_floor(genesis, quote)?;
    let (bytes, inodes, _) = retained_available(directory)?;
    retained_check_available(quote, bytes, inodes)?;
    retained_publication_budget(directory, quote)
}
/// Price candidate cold recovery from observed journal and DB metadata. The
/// exclusive Guard fold still authenticates every retained frame and segment.
pub(super) fn prepare_retained_audit(
    store: &Store,
    genesis: &Ledger,
    directory: &std::path::Path,
    resources: WriterResourceLimits,
) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt;
    let staking = genesis.staking().ok_or(StoreError::Configuration)?;
    let path = staking
        .retained_directory()
        .ok_or(StoreError::Configuration)?;
    if std::fs::metadata(path)?.dev() != std::fs::metadata(store.db.path())?.dev() {
        return Err(StoreError::Configuration);
    }
    let sample = retained_store_sample(store)?;
    let journal = if genesis.descriptor().dpos_synthetic_candidate() {
        let device = std::fs::metadata(store.db.path())?.dev();
        if std::fs::metadata(directory)?.dev() != device {
            return Err(StoreError::Configuration);
        }
        let original = std::fs::symlink_metadata(directory.join("cec-continuity.bin"))?;
        if !original.is_file() || original.dev() != device {
            return Err(StoreError::Configuration);
        }
        let mut bytes = original.len();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|name| {
                name.starts_with("cec-continuity-segment-") && name.ends_with(".bin")
            }) {
                let metadata = std::fs::symlink_metadata(entry.path())?;
                if !metadata.is_file() || metadata.dev() != device {
                    return Err(StoreError::Configuration);
                }
                bytes = bytes.checked_add(metadata.len()).ok_or(StoreError::Limit)?;
            }
        }
        bytes
    } else {
        // Preserve the historical configured audit envelope.
        resources.max_journal_bytes
    };
    let credit = financial_headroom(
        genesis,
        handover_capacity(genesis).max_transitions() as usize,
    )?;
    let quote = retained_space_quote(
        staking
            .retained_interval_resources()
            .map_err(cec_ledger::LedgerError::Staking)?,
        sample,
        journal,
        credit,
    )?;
    let quote = retained_with_operating_floor(genesis, quote)?;
    let (bytes, inodes, _) = retained_available(store.db.path())?;
    retained_check_available(quote, bytes, inodes)?;
    staking
        .set_retained_publication_budget(Some(retained_publication_budget(path, quote)?))
        .map_err(cec_ledger::LedgerError::Staking)?;
    Ok(())
}
impl Inner {
    /// Checked under the writer lock before COW preparation and again before
    /// Guard/DB/signature effects. Public PageStore allocation guards remain a
    /// separate owning boundary; this never grants spending or global admission.
    fn retained_storage_quote(
        &self,
        next: &State,
        records: Option<&codec::CheckedRecords>,
    ) -> Result<Option<(std::path::PathBuf, RetainedSpaceQuote)>, StoreError> {
        use std::os::unix::fs::MetadataExt;
        if !next.ledger.descriptor().dpos_b10_retained_local() {
            return Ok(None);
        }
        let staking = next.ledger.staking().ok_or(StoreError::Configuration)?;
        let public_dir = staking
            .retained_directory()
            .ok_or(StoreError::Configuration)?;
        let db_path = self.store.db.path();
        if let Some(private) = next.financial.history.directory() {
            if std::fs::metadata(private)?.dev() != std::fs::metadata(db_path)?.dev() {
                return Err(StoreError::Configuration);
            }
        }
        // One free-space sample cannot price allocations on a different device.
        if std::fs::metadata(public_dir)?.dev() != std::fs::metadata(db_path)?.dev() {
            return Err(StoreError::Configuration);
        }
        let journal = match records {
            Some(r) => self.guard.projected_len(r)?,
            None => self.guard.len()?,
        };
        let sample = retained_store_sample(&self.store)?;
        let mut quote = retained_space_quote(
            staking
                .retained_interval_resources()
                .map_err(cec_ledger::LedgerError::Staking)?,
            sample,
            journal,
            next.financial.credit,
        )?;
        if next.ledger.descriptor().dpos_b10_retained_frontier_local() {
            let swap_remaining = next.swap_completion_room()?;
            let future_facts = next
                .financial
                .dependencies
                .len()
                .checked_add(next.exit_completion_room()?)
                .and_then(|n| n.checked_add(swap_remaining))
                .and_then(|n| {
                    n.checked_add(if next.financial.new_optional {
                        P8_GLOBAL_COMPLETIONS
                    } else {
                        0
                    })
                })
                .filter(|n| *n <= handover_capacity(&next.ledger).max_payments())
                .ok_or(StoreError::Busy)?;
            let blocks = cec_core::pndr_dpos_b10_a1_binding::interval_end(staking.height())
                .map_err(|_| StoreError::Limit)?
                .checked_sub(staking.height())
                .ok_or(StoreError::Limit)?;
            let remaining = next.local.remaining_handover_allowance()? as u64;
            // Each phase may publish membership, signed vote, vote-ID index,
            // and one later delivered overwrite. Existing signed/undelivered
            // originals keep their extra future write across every retirement.
            let updates = (future_facts as u64)
                .checked_mul(12)
                .and_then(|n| n.checked_add(6))
                .and_then(|n| n.checked_mul(remaining))
                .and_then(|n| n.checked_add(blocks))
                .and_then(|n| n.checked_add(next.financial.pending_delivery_points))
                .ok_or(StoreError::Limit)?;
            let growth = next.financial.history.resources(updates)?;
            quote.bytes = quote
                .bytes
                .checked_add(growth.peak_bytes)
                .ok_or(StoreError::Limit)?;
            quote.inodes = quote
                .inodes
                .checked_add(growth.peak_names)
                .ok_or(StoreError::Limit)?;
        }
        let quote = retained_with_operating_floor(&next.ledger, quote)?;
        Ok(Some((public_dir.to_path_buf(), quote)))
    }
    pub(super) fn check_retained_storage(
        &self,
        next: &State,
        records: Option<&codec::CheckedRecords>,
    ) -> Result<(), StoreError> {
        #[cfg(feature = "local-fault-tests")]
        if self.retained_space_unavailable && next.ledger.descriptor().dpos_b10_retained_local() {
            return Err(StoreError::Busy);
        }
        let Some((_, quote)) = self.retained_storage_quote(next, records)? else {
            return Ok(());
        };
        let (bytes, inodes, _) = retained_available(self.store.db.path())?;
        retained_check_available(quote, bytes, inodes)
    }
    pub(super) fn install_retained_publication_budget(&self) -> Result<(), StoreError> {
        let Some((path, mut quote)) = self.retained_storage_quote(&self.state, None)? else {
            return Ok(());
        };
        // A not-yet-admitted candidate may allocate unselected COW pages. Its
        // complete fixed work envelope is additional to original duties.
        quote.bytes = quote
            .bytes
            .checked_add(2 * 512 * 1024 * 1024)
            .ok_or(StoreError::Limit)?;
        quote.inodes = quote
            .inodes
            .checked_add(2 * 200_000)
            .ok_or(StoreError::Limit)?;
        let (bytes, inodes, _) = retained_available(self.store.db.path())?;
        retained_check_available(quote, bytes, inodes)?;
        let budget = retained_publication_budget(&path, quote)?;
        if let Some(private) = self.state.financial.history.directory() {
            self.state
                .financial
                .history
                .set_publication_budget(Some(retained_publication_budget(private, quote)?))?;
        }
        if let Some(native) = self.state.ledger.native_history_directory() {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&native)?.dev() != std::fs::metadata(self.store.db.path())?.dev() {
                return Err(StoreError::Configuration);
            }
            self.state
                .ledger
                .set_native_history_publication_budget(Some(retained_publication_budget(
                    &native, quote,
                )?))?;
        }
        self.state
            .ledger
            .staking()
            .ok_or(StoreError::Configuration)?
            .set_retained_publication_budget(Some(budget))
            .map_err(cec_ledger::LedgerError::Staking)?;
        Ok(())
    }
}
const P8_LOCAL_COMPLETIONS: usize = 3 * cec_core::handover::SIGNERS;
const P8_GLOBAL_COMPLETIONS: usize = P8_LOCAL_COMPLETIONS * cec_core::handover::SIGNERS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PrivateContinuationCounts {
    pub(super) intents: u64,
    pub(super) unsigned: u64,
    pub(super) votes: u64,
}
#[derive(Clone, Default)]
pub(super) struct FinancialState {
    dependencies: OrdMap<Id, Dependency>,
    pub(super) history: FinancialHistory,
    pub(super) credit: u64,
    new_optional: bool,
    completing: bool,
    authored: BTreeSet<Id>,
    archived_dependencies: usize,
    private_counts: BTreeMap<Id, PrivateContinuationCounts>,
    // Actual signed continuation records still awaiting their first delivery
    // update, including retired authorities. Never reset by interval/cut.
    pending_delivery_points: u64,
    seals: BTreeMap<Id, FinancialReport>,
    reports: BTreeMap<Id, FinancialReport>,
    installs: BTreeMap<Id, Manifest>,
    acks: BTreeMap<Id, InstallAck>,
    pub(super) releases: BTreeMap<Id, Completion>,
    pub(super) continuations: BTreeSet<(Phase, Id, AuthorityTag)>,
    pub(super) votes: BTreeMap<(Phase, Id, AuthorityTag), PendingVote>,
    pub(super) outbox: BTreeMap<u64, AuthorityTag>,
}
pub(super) fn committed_financial_reference(genesis: &Id, boundary: &CheckpointRecord) -> Id {
    codec::digest(
        b"CEC-P4-COMMITTED-REFERENCE-1",
        &[
            genesis,
            &boundary.height.to_le_bytes(),
            &boundary.state_hash,
            &boundary.root,
            &boundary.history,
            &boundary.engine_block_hash,
        ],
    )
}
impl FinancialState {
    pub(super) fn accounting_dependencies(&self) -> OrdMap<Id, Dependency> {
        self.dependencies.clone()
    }
    pub(super) fn private_counts(&self, tx: Id) -> PrivateContinuationCounts {
        self.private_counts.get(&tx).copied().unwrap_or_default()
    }
    fn note_continuation(&mut self, tx: Id) -> Result<(), StoreError> {
        let counts = self.private_counts.entry(tx).or_default();
        counts.intents = counts.intents.checked_add(1).ok_or(StoreError::Limit)?;
        counts.unsigned = counts.unsigned.checked_add(1).ok_or(StoreError::Limit)?;
        Ok(())
    }
    fn note_vote(&mut self, tx: Id) -> Result<(), StoreError> {
        let counts = self
            .private_counts
            .get_mut(&tx)
            .ok_or(StoreError::Integrity)?;
        counts.unsigned = counts
            .unsigned
            .checked_sub(1)
            .ok_or(StoreError::Integrity)?;
        counts.votes = counts.votes.checked_add(1).ok_or(StoreError::Limit)?;
        self.pending_delivery_points = self
            .pending_delivery_points
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        Ok(())
    }
    pub(super) fn note_first_delivery(&mut self) -> Result<(), StoreError> {
        self.pending_delivery_points = self
            .pending_delivery_points
            .checked_sub(1)
            .ok_or(StoreError::Integrity)?;
        Ok(())
    }
    fn retire_completed_projection(&mut self, except: Id) -> Result<(), StoreError> {
        if self
            .seals
            .keys()
            .chain(self.installs.keys())
            .any(|id| *id != except && self.history.latest != Some(*id))
        {
            return Err(StoreError::Integrity);
        }
        self.seals.retain(|id, _| *id == except);
        self.reports.retain(|id, _| *id == except);
        self.installs.retain(|id, _| *id == except);
        self.acks.retain(|id, _| *id == except);
        self.releases.retain(|id, _| *id == except);
        Ok(())
    }
    /// Retained historical DATA, including dependencies whose current signing
    /// authority has retired. This never authorizes their emission or reuse.
    pub(super) fn historical_dependency(&self, tx: Id) -> bool {
        self.dependencies.contains_key(&tx)
    }
    /// Exact indexed admission knowledge; never scans lifetime handover history.
    pub(super) fn admission_duty(&self, tx: Id, payment: &[u8]) -> Result<bool, StoreError> {
        let mut duty = false;
        if let Some(dependency) = self.dependencies.get(&tx) {
            if dependency.payment != payment {
                return Err(StoreError::Integrity);
            }
            duty = true;
        }
        let low = AuthorityTag {
            effective_height: 0,
            identity: [0; 32],
        };
        let high = AuthorityTag {
            effective_height: u64::MAX,
            identity: [255; 32],
        };
        for phase in [Phase::Reserve, Phase::Publish] {
            let range = (phase, tx, low)..=(phase, tx, high);
            duty |= self.continuations.range(range.clone()).next().is_some();
            if let Some(((_, _, authority), vote)) = self.votes.range(range).next() {
                duty = true;
                // Read the exact financial outbox owner without scanning it.
                if let Some(owner) = self.outbox.get(&vote.id)
                    && owner != authority
                {
                    return Err(StoreError::Integrity);
                }
            }
        }
        Ok(duty)
    }
    pub(super) fn pending_transition(&self) -> Result<Option<&Transition>, StoreError> {
        let mut pending: Option<&Transition> = None;
        for (id, seal) in &self.seals {
            if self.releases.contains_key(id) {
                continue;
            }
            if pending.is_some_and(|prior| prior != &seal.transition) {
                return Err(StoreError::Integrity);
            }
            pending = Some(&seal.transition);
        }
        Ok(pending)
    }
    fn installed_root(&self, capacity: Capacity) -> Result<Option<Id>, StoreError> {
        let mut latest = None;
        for manifest in self.installs.values() {
            let height = manifest.transition()?.target.tag.effective_height;
            if latest.is_none_or(|(prior, _)| height > prior) {
                latest = Some((height, manifest.root_with_capacity(capacity)?));
            }
        }
        Ok(latest.map(|(_, root)| root))
    }
    // Certificates enter this map only through current validation or complete
    // guarded replay. Mere candidate knowledge is not a prepaid duty.
    fn retained_reserve_completion(&self, tx: Id, payment: &[u8]) -> bool {
        self.dependencies.get(&tx).is_some_and(|old| {
            old.payment == payment
                && old
                    .certificates
                    .get(&Phase::Reserve)
                    .is_some_and(|rc| !rc.is_empty())
        })
    }
    fn known_original_count(&self) -> Result<usize, StoreError> {
        let mut total = self.archived_dependencies;
        for id in self.authored.iter().chain(
            self.dependencies
                .keys()
                .filter(|tx| !self.authored.contains(*tx)),
        ) {
            if self.archived_dependencies == 0 || self.history.settled_dependency(*id)?.is_none() {
                total = total.checked_add(1).ok_or(StoreError::Limit)?;
            }
        }
        Ok(total)
    }
    pub(super) fn has_original_candidate_history(&self, tx: Id) -> bool {
        self.dependencies.contains_key(&tx)
            || self.authored.contains(&tx)
            || self.continuations.iter().any(|(_, id, _)| *id == tx)
            || self.votes.keys().any(|(_, id, _)| *id == tx)
    }
    pub(super) fn new(
        ledger: &Ledger,
        custody: Option<(&std::path::Path, Id, Id)>,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            history: match custody {
                Some((directory, signer, nonce)) => {
                    FinancialHistory::new(ledger, directory, signer, nonce)?
                }
                None => FinancialHistory::default(),
            },
            credit: if ledger.descriptor().financial_handover_enabled() {
                financial_headroom(ledger, handover_capacity(ledger).max_transitions() as usize)?
            } else {
                0
            },
            ..Self::default()
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinancialHandoverStatus {
    pub effective: Option<AuthorityTag>,
    pub financial: Option<AuthorityTag>,
    pub ready: bool,
    pub sealed: bool,
    pub installed: Option<Id>,
    pub reserved_journal_bytes: u64,
    pub max_journal_bytes: u64,
    pub completed_handovers: u64,
    pub remaining_handovers: usize,
    /// Monotonic verified original IDs, including imported financial duties.
    pub lifetime_known_originals: usize,
    pub active_financial_dependencies: usize,
    pub archived_financial_dependencies: usize,
    pub retained_public_generation: Option<u64>,
    pub retained_private_generation: Option<u64>,
}
/// Public safety knowledge only; no input opening, witness or private journal
/// record is returned. This query does not learn or install a dependency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinancialCandidateStatus {
    pub payment_known: bool,
    pub fact_known: bool,
    pub restriction_count: usize,
    pub a8_evidence: Option<A8FinancialCandidateEvidence>,
}

/// Exact current private-duty and durable-artifact observation for A8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A8FinancialCandidateEvidence {
    pub checked_height: u64,
    pub checked_state_hash: Id,
    pub historical_duty: bool,
    pub settled_archived: bool,
}

/// Process-local selection of one exact installed reservation dependency.
#[derive(Clone, Copy)]
pub struct ImportedReservation {
    authority: AuthorityTag,
    context: cec_core::wire::Context,
    handover: Id,
    dependency: Id,
}

impl ImportedReservation {
    pub fn authority(self) -> AuthorityTag {
        self.authority
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Dependency {
    pub(super) payment: Vec<u8>,
    certificates: BTreeMap<Phase, Vec<u8>>,
}
impl Dependency {
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut raw = b"CEC-P4-DEPENDENCY-1\0".to_vec();
        codec::bytes(&mut raw, &self.payment)?;
        raw.push(self.certificates.len() as u8);
        for (phase, cert) in &self.certificates {
            raw.push(*phase as u8);
            codec::bytes(&mut raw, cert)?;
        }
        Ok(raw)
    }
    pub(super) fn decode(raw: &[u8]) -> Result<Self, StoreError> {
        let mut r = Reader::new(raw, cec_core::handover::MAX_DEPENDENCY_BYTES)?;
        if r.take(b"CEC-P4-DEPENDENCY-1\0".len())? != b"CEC-P4-DEPENDENCY-1\0" {
            return Err(StoreError::Integrity);
        }
        let payment = r.bytes(cec_core::handover::MAX_DEPENDENCY_BYTES)?.to_vec();
        let count = r.u8()?;
        if count > 3 {
            return Err(StoreError::Limit);
        }
        let mut certificates = BTreeMap::new();
        for _ in 0..count {
            let phase = Phase::try_from(r.u8()?)?;
            let cert = r.bytes(cec_core::handover::MAX_DEPENDENCY_BYTES)?.to_vec();
            if certificates.insert(phase, cert).is_some() {
                return Err(StoreError::Integrity);
            }
        }
        r.finish()?;
        let value = Self {
            payment,
            certificates,
        };
        if value.encode()? != raw {
            return Err(StoreError::Integrity);
        }
        Ok(value)
    }
}
fn financial_key(kind: &[u8], id: Id) -> Vec<u8> {
    let mut key = b"dpos/p4/".to_vec();
    key.extend(kind);
    key.push(b'/');
    key.extend(id);
    key
}
fn continuation_key(phase: Phase, tx: Id, authority: AuthorityTag) -> Vec<u8> {
    let mut key = b"dpos/p4/continuation/".to_vec();
    key.push(phase as u8);
    key.extend(tx);
    key.extend(authority.encode());
    key
}
fn continuation_intent(
    state: &State,
    phase: Phase,
    tx: Id,
    tag: AuthorityTag,
) -> Result<Vec<u8>, StoreError> {
    let mut value = vec![1, 0];
    value.extend(state.signer.to_le_bytes());
    value.extend(historical_roster(&state.ledger, Some(tag))?.statement(
        &state.ledger.context(),
        phase,
        tx,
    ));
    Ok(value)
}
/// Decoded only from dependencies already checked at retention/import. This
/// projection grants neither economic authority nor a second signing intent.
struct HorizonDependency {
    tx: Id,
    native_nullifiers: Vec<Id>,
    claim: Option<cec_nam::dpos::Statement>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HorizonSource {
    Financial(Id),
    Claim(Id),
}
fn check_completion_block_budget(
    height: u64,
    terminal: u64,
    accepted: usize,
    pending: usize,
) -> Result<(), StoreError> {
    let remaining = terminal.checked_sub(height).ok_or(StoreError::Busy)?;
    let required = accepted.checked_add(pending).ok_or(StoreError::Busy)?;
    if u64::try_from(required).map_err(|_| StoreError::Busy)? > remaining {
        return Err(StoreError::Busy);
    }
    Ok(())
}
/// Pending optional instructions retain their worst accepted completion shape.
/// Exact ordinary payments remain separate promises even when inputs overlap;
/// competing claim policies on one source reserve the maximum alternative.
struct CheckedClaimFlags {
    spent: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserves: BTreeMap<Id, cec_ledger::staking::ReserveResult>,
}
impl CheckedClaimFlags {
    fn new(
        staking: &cec_ledger::staking::State,
        statements: &[(Id, cec_nam::dpos::Statement)],
    ) -> Result<Self, StoreError> {
        let mut nullifiers = BTreeSet::new();
        let mut sources = BTreeSet::new();
        let mut reserves = BTreeMap::new();
        for (_, statement) in statements {
            nullifiers.extend(statement.nullifiers.iter().map(|nf| nf.bytes()));
            if statement.action.owner_association() {
                sources.insert(if let Some(selection) = statement.reserve_selection {
                    selection.source(statement.binding)
                } else if let Some(selection) = statement.commission_selection {
                    selection.source(
                        statement.binding,
                        statement
                            .outputs
                            .first()
                            .ok_or(StoreError::Integrity)?
                            .1
                            .pool,
                    )
                } else {
                    statement.entitlement
                });
            }
            if statement.action == cec_nam::dpos::Action::RealizeReserve {
                if let Some(result) = staking
                    .find_reserve_result(statement.entitlement)
                    .map_err(cec_ledger::LedgerError::Staking)?
                {
                    sources.insert(result.source);
                    reserves.insert(statement.entitlement, result);
                }
            }
        }
        let mut spent = BTreeSet::new();
        for nf in nullifiers {
            if staking
                .claim_spent_checked(nf)
                .map_err(cec_ledger::LedgerError::Staking)?
            {
                spent.insert(nf);
            }
        }
        let mut consumed = BTreeSet::new();
        for source in sources {
            if staking
                .source_consumed_checked(source)
                .map_err(cec_ledger::LedgerError::Staking)?
            {
                consumed.insert(source);
            }
        }
        Ok(Self {
            spent,
            consumed,
            reserves,
        })
    }
}
fn pending_horizon_blocks(
    dependencies: &[HorizonDependency],
    is_applied: &impl Fn(&Id) -> bool,
    native_spent: &impl Fn(&Id) -> bool,
    claim_spent: &impl Fn(&Id) -> bool,
    source_consumed: &impl Fn(&Id) -> bool,
    covered: &impl Fn(&cec_nam::dpos::Statement) -> bool,
) -> Result<usize, StoreError> {
    use cec_nam::dpos::{Action, Class};
    let wait = cec_ledger::staking::EPOCH as usize + 2;
    let mut payments = BTreeSet::new();
    let mut optional = BTreeMap::<HorizonSource, usize>::new();
    for dependency in dependencies {
        if is_applied(&dependency.tx) {
            continue;
        }
        let Some(s) = &dependency.claim else {
            if !dependency.native_nullifiers.iter().any(native_spent) {
                payments.insert(dependency.tx);
            }
            continue;
        };
        if s.nullifiers.iter().any(|nf| claim_spent(&nf.bytes())) {
            continue;
        }
        let source = if s.action.owner_association() {
            let source = if let Some(selection) = s.reserve_selection {
                selection.source(s.binding)
            } else if let Some(selection) = s.commission_selection {
                selection.source(
                    s.binding,
                    s.outputs.first().ok_or(StoreError::Integrity)?.1.pool,
                )
            } else {
                s.entitlement
            };
            if source_consumed(&source) {
                continue;
            }
            HorizonSource::Financial(source)
        } else {
            HorizonSource::Claim(s.nullifiers.first().ok_or(StoreError::Integrity)?.bytes())
        };
        // This never subtracts canonical staking debt. Its exact accepted
        // predecessor already owns the containing completion block, even when
        // current time/evidence does not yet permit that particular candidate.
        if covered(s) {
            continue;
        }
        let blocks = match s.action {
            // Preparing Settle requires an already committed maturity clock;
            // its readiness block cannot be borrowed from Settle's own block.
            Action::Deposit => 1 + 6 + 2 * wait + 1 + 2,
            Action::CaptureReserve => 8, // block + 5 steps + clock + possible Merge
            Action::RequestExit => 1 + 3 + wait + 1 + 1,
            Action::RequestTarget => 1 + 7 + 2 * wait + 2 + 2,
            Action::RequestMove => {
                let remainder = s
                    .outputs
                    .iter()
                    .filter(|(_, m)| m.class == Class::Active)
                    .count();
                (1usize + 7 + 2 * wait + 2 + 2)
                    .checked_add(remainder * (4 + wait + 1 + 1))
                    .ok_or(StoreError::Busy)?
            }
            _ => s.outputs.iter().try_fold(1usize, |total, (_, metadata)| {
                let future = match metadata.class {
                    Class::Active
                        if metadata.target_lineage != [0; 32]
                            || metadata.move_lineage != [0; 32] =>
                    {
                        4 + wait + 1 + 1
                    }
                    Class::PendingEntry => 6 + 2 * wait + 1 + 2,
                    Class::EntryResidual => 2,
                    Class::BondedReserve => 6,
                    Class::Reserved => 3 + wait + 1 + 1,
                    Class::ReserveReserved => 5,
                    Class::TargetReserved | Class::MoveReserved => 7 + 2 * wait + 2 + 2,
                    Class::Exit => 4,
                    Class::Resolved => 2,
                    Class::Mature => 1,
                    _ => 0,
                };
                total.checked_add(future).ok_or(StoreError::Busy)
            })?,
        };
        optional
            .entry(source)
            .and_modify(|prior| *prior = (*prior).max(blocks))
            .or_insert(blocks);
    }
    optional.values().try_fold(payments.len(), |total, blocks| {
        total.checked_add(*blocks).ok_or(StoreError::Busy)
    })
}
fn checked_economic_option<T>(value: cec_nam::dpos::Result<T>) -> Result<Option<T>, StoreError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(error @ (cec_nam::dpos::Reject::State | cec_nam::dpos::Reject::Bounds)) => {
            Err(cec_ledger::LedgerError::Staking(error).into())
        }
        Err(_) => Ok(None),
    }
}
fn checked_economic_eligibility(
    staking: &cec_ledger::staking::State,
    statement: &cec_nam::dpos::Statement,
) -> Result<bool, StoreError> {
    Ok(checked_economic_option(staking.check(statement))?.is_some())
}
impl State {
    /// Exact checked native inclusions for the immutable bounded dependency
    /// envelope. Pure accounting closures use this snapshot and cannot turn a
    /// failed page read into absence.
    fn dependency_inclusions(&self) -> Result<BTreeMap<Id, (u64, u32)>, StoreError> {
        let mut inclusions = BTreeMap::new();
        for tx in self.financial.dependencies.keys() {
            if let Some(position) = self.ledger.applied_checked(tx)? {
                inclusions.insert(*tx, position);
            }
        }
        Ok(inclusions)
    }
    /// Resolve the exact conditional original through its retained dependency.
    /// This is a native permission check, never local-duty-as-admission.
    pub(super) fn require_conditional_permission(
        &self,
        phase: Phase,
        statement: Id,
    ) -> Result<(), StoreError> {
        if phase != Phase::ConditionalPublish
            || !self.ledger.descriptor().admission_deadlines_enabled()
        {
            return Ok(());
        }
        let binding = self
            .local
            .conditional_binding(&statement)
            .ok_or(StoreError::HistoryUnavailable)?;
        let dependency = self
            .financial
            .dependencies
            .get(&binding.contribution)
            .ok_or(StoreError::HistoryUnavailable)?;
        let candidate = cec_nam::operation::Candidate::decode(&dependency.payment)
            .map_err(|_| StoreError::Integrity)?;
        if candidate.identity().map_err(|_| StoreError::Integrity)? != binding.contribution {
            return Err(StoreError::Integrity);
        }
        self.ledger.require_reservation_admission(&candidate)?;
        Ok(())
    }

    fn check_completion_horizon_at(
        &self,
        staking: &cec_ledger::staking::State,
        prepared: Option<&PreparedCheckpoint>,
        dependencies: &[HorizonDependency],
    ) -> Result<(), StoreError> {
        let mut applied = BTreeSet::new();
        let mut spent = BTreeSet::new();
        for dependency in dependencies {
            if self.ledger.applied_checked(&dependency.tx)?.is_some() {
                applied.insert(dependency.tx);
            }
            for nf in &dependency.native_nullifiers {
                if self.ledger.spend_checked(nf)?.is_some() {
                    spent.insert(*nf);
                }
            }
        }
        let is_applied = |tx: &Id| {
            applied.contains(tx)
                || prepared.is_some_and(|p| p.delta().applied().iter().any(|(id, _)| id == tx))
        };
        let native_spent = |nf: &Id| {
            spent.contains(nf)
                || prepared.is_some_and(|p| p.delta().spends().iter().any(|(id, _)| id == nf))
        };
        let statements = dependencies
            .iter()
            .filter_map(|d| d.claim.as_ref().map(|s| (d.tx, s.clone())))
            .collect::<Vec<_>>();
        let flags = CheckedClaimFlags::new(staking, &statements)?;
        let covered = |s: &cec_nam::dpos::Statement| {
            if s.action == cec_nam::dpos::Action::RealizeReserve {
                return flags.reserves.get(&s.entitlement).is_some_and(|result| {
                    flags.consumed.contains(&result.source)
                        && result.realized_height.is_none()
                        && result.metadata().is_ok_and(|metadata| {
                            s.outputs.len() == 1 && s.outputs[0].1 == metadata
                        })
                        && staking
                            .financial_owner(result.pool)
                            .is_ok_and(|owner| owner == s.genesis_owner)
                });
            }
            exit_predecessor_retained(s, &statements, &is_applied)
        };
        let pending = pending_horizon_blocks(
            dependencies,
            &is_applied,
            &native_spent,
            &|nf| flags.spent.contains(nf),
            &|source| flags.consumed.contains(source),
            &covered,
        )?;
        let terminal = staking
            .config()
            .initial_height
            .checked_add(cec_ledger::staking::MAX_BLOCKS as u64 - 1)
            .ok_or(StoreError::Busy)?;
        check_completion_block_budget(
            staking.height(),
            terminal,
            staking
                .completion_block_reserve()
                .map_err(cec_ledger::LedgerError::Staking)?,
            pending,
        )
    }
    /// The committed head and every durable prospective Stage must retain the
    /// same exact promises. Stage has not replaced `ledger` yet: its canonical
    /// staking state and authenticated applied/spend delta own that comparison.
    fn check_financial_completion_horizon(&self) -> Result<(), StoreError> {
        let Some(staking) = self
            .ledger
            .staking()
            .filter(|s| s.config().reserve_withdrawal() && !s.config().native_financial())
        else {
            return Ok(());
        };
        let dependencies = self
            .financial
            .dependencies
            .iter()
            .map(|(tx, dependency)| {
                let candidate = cec_nam::operation::Candidate::decode(&dependency.payment)
                    .map_err(|_| StoreError::Integrity)?;
                let claim = match candidate.body.kind {
                    cec_nam::operation::Kind::DposClaim { statement } => Some(
                        cec_nam::dpos::Statement::decode(&statement)
                            .map_err(|_| StoreError::Integrity)?,
                    ),
                    _ => None,
                };
                Ok(HorizonDependency {
                    tx: *tx,
                    native_nullifiers: candidate
                        .body
                        .nullifiers
                        .iter()
                        .map(|nf| nf.bytes())
                        .collect(),
                    claim,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        self.check_completion_horizon_at(staking, None, &dependencies)?;
        for prepared in self.staged.values() {
            let staking = prepared.staking().ok_or(StoreError::Integrity)?;
            self.check_completion_horizon_at(staking, Some(prepared), &dependencies)?;
        }
        Ok(())
    }
    /// These bytes were proof-checked before retention/import. Re-decoding the
    /// public statement does not grant monetary or signing authorization.
    fn exit_statements(&self) -> Result<Vec<(Id, cec_nam::dpos::Statement)>, StoreError> {
        let applied = self.dependency_inclusions()?;
        let statements = self
            .financial
            .dependencies
            .iter()
            .filter_map(|(tx, dependency)| {
                match cec_nam::operation::Candidate::decode(&dependency.payment) {
                    Ok(candidate) => match candidate.body.kind {
                        cec_nam::operation::Kind::DposClaim { statement } => Some(
                            cec_nam::dpos::Statement::decode(&statement)
                                .map(|s| (*tx, s))
                                .map_err(|_| StoreError::Integrity),
                        ),
                        _ => None,
                    },
                    // This helper is selected only in the NAM P8 domain. Missing
                    // or truncated dependency bytes cannot erase an obligation.
                    Err(_) => Some(Err(StoreError::Integrity)),
                }
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let mut valid = BTreeSet::new();
        let mut outputs = BTreeMap::new();
        if let Some(staking) = self.ledger.staking() {
            use cec_nam::dpos::Action;
            for (tx, statement) in &statements {
                if applied.contains_key(tx) {
                    continue;
                }
                if matches!(
                    statement.action,
                    Action::RealizeTarget | Action::RealizeMove
                ) && statement.inputs.len() == 1
                {
                    let input = &statement.inputs[0];
                    let result = if input.class == cec_nam::dpos::Class::MoveReserved {
                        staking.realized_move_metadata(input)
                    } else {
                        staking.realized_target_metadata(input)
                    };
                    if let Some(result) = checked_economic_option(result)? {
                        outputs.insert(*tx, result);
                    }
                }
                if matches!(
                    statement.action,
                    Action::RealizeReserve
                        | Action::RequestReserve
                        | Action::RealizeEntry
                        | Action::RefundEntry
                        | Action::RealizeExit
                        | Action::Settle
                        | Action::Redeem
                        | Action::Merge
                        | Action::RequestExit
                        | Action::RequestTarget
                ) && checked_economic_eligibility(staking, statement)?
                {
                    valid.insert(*tx);
                }
            }
        }
        Ok(target_completion_statements_with_genesis(
            &statements,
            &|tx| applied.contains_key(tx),
            &|tx, _| outputs.get(tx).cloned(),
            &|tx, _| valid.contains(tx),
            self.ledger.descriptor().dpos_b10_retained_local(),
        ))
    }
    /// Ordinary requests prepay three facts; targets also prepay ownership
    /// return and every retained Active branch's full-exit future. Each
    /// additional eventual carry in a pool/role prepays one two-input Merge.
    /// Public metadata cannot reveal owners, so this conservatively includes
    /// carries which their owners may choose never to merge. The bound remains
    /// the finite retained request domain, not a wallet-lifetime allowance.
    /// Each distinct retained continuation nullifier can discharge only one promise.
    /// Exact metadata, accepted producer and membership proof own the public
    /// linkage; the wallet additionally retains the exact private predecessor.
    fn exit_completion_room(&self) -> Result<usize, StoreError> {
        let applied = self.dependency_inclusions()?;
        let statements = self.exit_statements()?;
        let adoptions = statements
            .iter()
            .map(|(tx, statement)| {
                retained_genesis_adoption(&self.ledger, tx, statement).map(|valid| (*tx, valid))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let roots =
            retained_genesis_active_roots(&statements, &|tx| applied.contains_key(tx), &|tx, _| {
                adoptions.get(tx) == Some(&true)
            });
        let mut target_branches = BTreeMap::new();
        let mut reserves = BTreeMap::new();
        let mut moves = BTreeMap::new();
        let mut entries = BTreeMap::new();
        if let Some(staking) = self.ledger.staking() {
            use cec_nam::dpos::Action;
            for (tx, statement) in &statements {
                if let Some((_, pending)) = statement.outputs.last() {
                    if pending.class == cec_nam::dpos::Class::TargetReserved {
                        if let Some(selection) = staking
                            .target_selection_checked(pending.reservation)
                            .map_err(cec_ledger::LedgerError::Staking)?
                        {
                            target_branches.insert(
                                pending.reservation,
                                (
                                    selection.retained_units != cec_nam::dpos::Units::ZERO,
                                    selection.withdrawn_units != cec_nam::dpos::Units::ZERO,
                                ),
                            );
                        }
                    }
                }
                let Some(inclusion) = applied.get(tx) else {
                    continue;
                };
                if let Some(selection) = statement.reserve_selection {
                    if let Some(result) = staking
                        .find_reserve_result_by_pool(selection.pool, statement.entitlement)
                        .map_err(cec_ledger::LedgerError::Staking)?
                    {
                        let bytes = statement
                            .encode()
                            .map_err(cec_ledger::LedgerError::Staking)?;
                        if result.applied_height == inclusion.0
                            && result.predecessor == selection.predecessor
                            && result.statement
                                == cec_nam::digest(b"CEC/DPoS/reserve-owner-request/v1", &[&bytes])
                        {
                            let metadata = if result.amount == cec_nam::dpos::Units::ZERO {
                                None
                            } else {
                                Some(
                                    result
                                        .metadata()
                                        .map_err(cec_ledger::LedgerError::Staking)?,
                                )
                            };
                            reserves.insert(*tx, (result.identity, metadata));
                        }
                    }
                }
                if statement.action == Action::RequestMove {
                    if let Some((_, pending)) = statement.outputs.last() {
                        if let Some((digest, height, retained, destination)) =
                            checked_economic_option(
                                staking.historical_move_request(pending.reservation),
                            )?
                        {
                            let encoded = statement
                                .encode()
                                .map_err(cec_ledger::LedgerError::Staking)?;
                            if retained == *pending
                                && height == inclusion.0
                                && Some(destination) == statement.move_destination
                                && digest
                                    == cec_nam::digest(b"CEC/DPoS/owner-request/v1", &[&encoded])
                            {
                                if let Some(result) = staking
                                    .move_result_checked(pending.reservation)
                                    .map_err(cec_ledger::LedgerError::Staking)?
                                {
                                    if result.source == *pending && result.statement == digest {
                                        if let Some(outputs) = checked_economic_option(
                                            staking.historical_realized_move_metadata(
                                                pending,
                                                staking.height(),
                                            ),
                                        )? {
                                            moves.insert(*tx, outputs);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if statement.action == Action::Deposit {
                    if let Some((_, pending)) = statement.outputs.first() {
                        if let Some(record) = staking
                            .entry_record_checked(statement.entitlement)
                            .map_err(cec_ledger::LedgerError::Staking)?
                        {
                            let encoded = statement
                                .encode()
                                .map_err(cec_ledger::LedgerError::Staking)?;
                            if record.pending == *pending
                                && record.accepted_height == inclusion.0
                                && record.statement
                                    == cec_nam::digest(b"CEC/DPoS/owner-request/v1", &[&encoded])
                            {
                                if let Some(result) = record.result.as_ref() {
                                    let mut outputs = vec![];
                                    outputs.extend(
                                        result
                                            .active_metadata()
                                            .map_err(cec_ledger::LedgerError::Staking)?,
                                    );
                                    outputs.extend(
                                        result
                                            .residual_metadata()
                                            .map_err(cec_ledger::LedgerError::Staking)?,
                                    );
                                    entries.insert(*tx, outputs);
                                }
                            }
                        }
                    }
                }
            }
        }
        exit_completion_room_with_genesis(
            &statements,
            &|tx| applied.contains_key(tx),
            &|request| target_branches.get(&request).copied(),
            &|tx, _| reserves.get(tx).cloned(),
            &|tx, _| moves.get(tx).cloned(),
            &|tx, _| entries.get(tx).cloned(),
            &roots,
        )
    }

    fn retained_swap_rows(&self, except: Option<Id>) -> Result<Vec<SwapCompletionRow>, StoreError> {
        let mut rows = Vec::new();
        for (tx, dependency) in &self.financial.dependencies {
            if Some(*tx) == except {
                continue;
            }
            let candidate = cec_nam::operation::Candidate::decode(&dependency.payment)
                .map_err(|_| StoreError::Integrity)?;
            rows.extend(swap_completion_row(&candidate, true)?);
        }
        Ok(rows)
    }
    /// Only current funded debt is traversed. Resolved escrows stay in the
    /// native authenticated alias index and never accumulate in this projection.
    fn retained_swap_room_at(
        &self,
        prepared: Option<&PreparedCheckpoint>,
    ) -> Result<usize, StoreError> {
        let mut rows = self.retained_swap_rows(None)?;
        if let Some(prepared) = prepared {
            for payment in prepared.payments() {
                rows.extend(swap_completion_row(
                    payment.nam_candidate().ok_or(StoreError::Integrity)?,
                    false,
                )?);
            }
        }
        let mut pairs = BTreeMap::<(Id, Id), (bool, bool, bool)>::new();
        let mut commitments = BTreeMap::new();
        let mut nullifiers = BTreeMap::new();
        for row in rows {
            if commitments
                .insert(row.escrow, row.consumption)
                .is_some_and(|old| old != row.consumption)
                || nullifiers
                    .insert(row.consumption, row.escrow)
                    .is_some_and(|old| old != row.escrow)
            {
                return Err(StoreError::Integrity);
            }
            let native = self
                .ledger
                .swap_funding_pair(row.escrow, row.consumption)?
                .is_some();
            let spent = self.ledger.spend_checked(&row.consumption)?.is_some()
                || prepared.is_some_and(|p| {
                    p.delta()
                        .spends()
                        .iter()
                        .any(|(nf, _)| *nf == row.consumption)
                });
            let flags = pairs.entry((row.escrow, row.consumption)).or_default();
            flags.0 |= row.funding || native;
            flags.1 |= row.retained_resolution;
            flags.2 |= spent;
        }
        let mut remaining = 0usize;
        let mut exceeded = false;
        let maximum = handover_capacity(&self.ledger).max_payments();
        let visited = self
            .ledger
            .visit_unresolved_swap_funding(&mut |escrow, consumption| {
                if let Some(flags) = pairs.get_mut(&(escrow, consumption)) {
                    flags.0 = true;
                } else if !prepared
                    .is_some_and(|p| p.delta().spends().iter().any(|(nf, _)| *nf == consumption))
                {
                    remaining = remaining
                        .checked_add(1)
                        .ok_or(cec_ledger::LedgerError::Arithmetic)?;
                    // The unchanged global future-fact envelope already refuses
                    // this amount of current debt. Stop work at that same refusal.
                    if remaining > maximum {
                        exceeded = true;
                        return Err(cec_ledger::LedgerError::Capacity);
                    }
                }
                Ok(())
            });
        if exceeded {
            return Err(StoreError::Busy);
        }
        visited?;
        remaining = remaining
            .checked_add(
                pairs
                    .values()
                    .filter(|(funded, retained, spent)| *funded && !*retained && !*spent)
                    .count(),
            )
            .ok_or(StoreError::Limit)?;
        Ok(remaining)
    }
    fn retained_prepaid_swap_resolution(
        &self,
        tx: Id,
        resolution: SwapCompletionRow,
    ) -> Result<bool, StoreError> {
        if !resolution.retained_resolution
            || self
                .ledger
                .spend_checked(&resolution.consumption)?
                .is_some()
        {
            return Ok(false);
        }
        let rows = self.retained_swap_rows(Some(tx))?;
        let mut spent = BTreeSet::new();
        for row in &rows {
            self.ledger.swap_funding_pair(row.escrow, row.consumption)?;
            if self.ledger.spend_checked(&row.consumption)?.is_some() {
                spent.insert(row.consumption);
            }
        }
        // Preserve internal C/N alias refusal for all retained originals, not
        // merely the selected terminal pair.
        swap_completion_room(&rows, &|nf| spent.contains(nf))?;
        let mut projected = rows.clone();
        projected.push(resolution);
        swap_completion_room(&projected, &|nf| spent.contains(nf))?;
        let funding = self
            .ledger
            .swap_funding_pair(resolution.escrow, resolution.consumption)?
            .is_some()
            || rows.iter().any(|row| {
                row.funding
                    && row.escrow == resolution.escrow
                    && row.consumption == resolution.consumption
            });
        let occupied = rows.iter().any(|row| {
            row.retained_resolution
                && row.escrow == resolution.escrow
                && row.consumption == resolution.consumption
        });
        Ok(funding && !occupied)
    }
    /// Derive the selected native-Swap debt from existing checked state only.
    /// Imported dependencies and committed funding remain obligations even when
    /// no local author retained that funding. A prospective Stage cannot erase
    /// the committed scope's debt; check each scope and retain the maximum.
    fn swap_completion_room(&self) -> Result<usize, StoreError> {
        if !self.ledger.descriptor().native_swap_admission() {
            return Ok(0);
        }
        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            let mut remaining = self.retained_swap_room_at(None)?;
            for prepared in self.staged.values() {
                remaining = remaining.max(self.retained_swap_room_at(Some(prepared))?);
            }
            return Ok(remaining);
        }
        let mut rows = Vec::new();
        for committed in self.ledger.committed_payments() {
            let candidate = committed
                .payment()
                .nam_candidate()
                .ok_or(StoreError::Integrity)?;
            rows.extend(swap_completion_row(candidate, false)?);
        }
        for dependency in self.financial.dependencies.values() {
            let candidate = cec_nam::operation::Candidate::decode(&dependency.payment)
                .map_err(|_| StoreError::Integrity)?;
            rows.extend(swap_completion_row(&candidate, true)?);
        }
        let mut remaining =
            swap_completion_room(&rows, &|nf| self.ledger.spends().contains_key(nf))?;
        for prepared in self.staged.values() {
            let mut prospective = rows.clone();
            for payment in prepared.payments() {
                let candidate = payment.nam_candidate().ok_or(StoreError::Integrity)?;
                prospective.extend(swap_completion_row(candidate, false)?);
            }
            remaining = remaining.max(swap_completion_room(&prospective, &|nf| {
                self.ledger.spends().contains_key(nf)
                    || prepared
                        .delta()
                        .spends()
                        .iter()
                        .any(|(spent, _)| spent == nf)
            })?);
        }
        Ok(remaining)
    }
    fn exit_predecessor_retained(
        &self,
        statement: &cec_nam::dpos::Statement,
        statements: &[(Id, cec_nam::dpos::Statement)],
    ) -> Result<bool, StoreError> {
        let applied = self.dependency_inclusions()?;
        let applied = |tx: &Id| applied.contains_key(tx);
        let adoptions = statements
            .iter()
            .map(|(tx, statement)| {
                retained_genesis_adoption(&self.ledger, tx, statement).map(|valid| (*tx, valid))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let roots = retained_genesis_active_roots(statements, &applied, &|tx, _| {
            adoptions.get(tx) == Some(&true)
        });
        Ok(exit_predecessor_retained_with_genesis(
            statement, statements, &applied, &roots,
        ))
    }
    /// Trade only exact unspent local payout intents against prepaid claim room.
    fn check_exit_note_headroom(&self, swap_remaining: usize) -> Result<(), StoreError> {
        let applied = self.dependency_inclusions()?;
        let Some(staking) = self.ledger.staking() else {
            return Ok(());
        };
        let statements = self.exit_statements()?;
        let flags = CheckedClaimFlags::new(staking, &statements)?;
        let mut valid = BTreeSet::new();
        for (tx, statement) in &statements {
            if !applied.contains_key(tx)
                && self.local.has_reservation(tx)
                && matches!(
                    statement.action,
                    cec_nam::dpos::Action::Redeem
                        | cec_nam::dpos::Action::Merge
                        | cec_nam::dpos::Action::RefundEntry
                )
                && checked_economic_eligibility(staking, statement)?
            {
                valid.insert(*tx);
            }
        }
        let reserved = exit_note_reserve_at(
            staking.native_completion_reserve() as u64,
            &statements,
            &|tx| applied.contains_key(tx),
            &|nf| flags.spent.contains(nf),
            &|tx| self.local.has_reservation(tx),
            &|tx, _| valid.contains(tx),
        )?;
        if self
            .local
            .obligated_leaves()
            .checked_add(reserved)
            .and_then(|n| {
                n.checked_add(
                    u64::try_from(swap_remaining)
                        .ok()?
                        .checked_mul(cec_nam::operation::MAX_OUTPUTS as u64)?,
                )
            })
            .is_none_or(|n| n > self.local.budget())
        {
            return Err(StoreError::Busy);
        }
        Ok(())
    }

    /// Classification only after genuine operation verification. Realizations
    /// consume an existing exact result; final credits occupy at most one
    /// SHARE and one live Reserve lane per pool. Monetary application remains
    /// with the common reducer, including its distinct post-reward phase.
    pub(super) fn p8_completion(&self, payment: &CheckedPayment) -> Result<bool, StoreError> {
        let applied = self.dependency_inclusions()?;
        if self.ledger.descriptor().dpos_b10_lifetime_local()
            && self
                .financial
                .retained_reserve_completion(*payment.tx_id(), payment.bytes())
        {
            return Ok(true);
        }
        // The integrated fresh-work ceiling must not strand an already prepaid
        // escrow resolution. Verification still owns beneficiary, backing,
        // maturity, proof and current input eligibility; this only classifies
        // the exact existing completion debt at the locked current state.
        if self.ledger.descriptor().dpos_b10_unified_local() {
            let candidate = payment.nam_candidate().ok_or(StoreError::Integrity)?;
            if let Some(resolution) =
                swap_completion_row(candidate, true)?.filter(|row| row.retained_resolution)
            {
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    return self.retained_prepaid_swap_resolution(*payment.tx_id(), resolution);
                }
                let mut prior = Vec::new();
                for committed in self.ledger.committed_payments() {
                    prior.extend(swap_completion_row(
                        committed
                            .payment()
                            .nam_candidate()
                            .ok_or(StoreError::Integrity)?,
                        false,
                    )?);
                }
                for (tx, dependency) in &self.financial.dependencies {
                    if tx == payment.tx_id() {
                        continue;
                    }
                    let candidate = cec_nam::operation::Candidate::decode(&dependency.payment)
                        .map_err(|_| StoreError::Integrity)?;
                    prior.extend(swap_completion_row(&candidate, true)?);
                }
                return prepaid_swap_resolution(resolution, &prior, &|nf| {
                    self.ledger.spends().contains_key(nf)
                });
            }
        }
        let Some(staking) = self
            .ledger
            .staking()
            .filter(|s| s.config().reserve_capture())
        else {
            return Ok(false);
        };
        let Some(checked) = payment.nam().and_then(|p| p.dpos_claim()) else {
            return Ok(false);
        };
        let s = checked.statement();
        // Reserve realization discloses the financial owner; its private full
        // withdrawal deliberately carries no owner tag. Recognize that exact
        // applied result without treating the withdrawal as new optional work.
        let exit_statements = self.exit_statements()?;
        let mut realized_reserves = BTreeMap::new();
        for (tx, parent) in &exit_statements {
            if applied.contains_key(tx) && parent.action == cec_nam::dpos::Action::RealizeReserve {
                if let Some(result) = staking
                    .find_reserve_result(parent.entitlement)
                    .map_err(cec_ledger::LedgerError::Staking)?
                {
                    realized_reserves.insert(parent.entitlement, result);
                }
            }
        }
        if self.ledger.descriptor().dpos_b10_retained_local()
            && retained_reserve_full_withdrawal(s, &exit_statements, &|tx, parent| {
                let inclusion = applied.get(tx)?;
                let result = realized_reserves.get(&parent.entitlement)?;
                (result.realized_height == Some(inclusion.0)
                    && staking.financial_owner(result.pool).ok()? == parent.genesis_owner)
                    .then(|| result.clone())
            })
        {
            return Ok(self.ledger.applied_checked(payment.tx_id())?.is_some()
                || checked_economic_eligibility(staking, s)?);
        }
        // A1's already materialized historical Shares right carries its prepaid
        // full-exit duty. This is not another fresh optional original and does
        // not widen any used profile or grant current monetary authorization.
        let mut commission_credits = BTreeMap::new();
        for (_, parent) in &exit_statements {
            if let Some((_, metadata)) = parent.outputs.first() {
                if let Some(credit) = staking
                    .commission_credit_record(metadata.pool, parent.entitlement)
                    .map_err(cec_ledger::LedgerError::Staking)?
                {
                    commission_credits.insert((metadata.pool, parent.entitlement), credit);
                }
            }
        }
        if self.ledger.descriptor().dpos_b10_retained_local()
            && retained_commission_full_exit(s, &exit_statements, &|tx, parent| {
                let inclusion = applied.get(tx)?;
                let pool = parent.outputs.first()?.1.pool;
                let credit = commission_credits.get(&(pool, parent.entitlement))?;
                (credit.applied_height == inclusion.0).then(|| credit.clone())
            })
        {
            return Ok(self.ledger.applied_checked(payment.tx_id())?.is_some()
                || checked_economic_eligibility(staking, s)?);
        }
        if matches!(
            s.action,
            cec_nam::dpos::Action::RequestExit
                | cec_nam::dpos::Action::RequestReserve
                | cec_nam::dpos::Action::RealizeExit
                | cec_nam::dpos::Action::RealizeTarget
                | cec_nam::dpos::Action::RealizeMove
                | cec_nam::dpos::Action::RealizeEntry
                | cec_nam::dpos::Action::RefundEntry
                | cec_nam::dpos::Action::Settle
                | cec_nam::dpos::Action::Redeem
                | cec_nam::dpos::Action::Merge
        ) {
            return Ok(self.exit_predecessor_retained(s, &self.exit_statements()?)?
                && (self.ledger.applied_checked(payment.tx_id())?.is_some()
                    || checked_economic_eligibility(staking, s)?));
        }
        if s.action == cec_nam::dpos::Action::RealizeReserve {
            let Some(result) = staking
                .find_reserve_result(s.entitlement)
                .map_err(cec_ledger::LedgerError::Staking)?
            else {
                return Ok(false);
            };
            return Ok(self.exit_statements()?.iter().any(|(tx, capture)| {
                capture.action == cec_nam::dpos::Action::CaptureReserve
                    && applied.contains_key(tx)
                    && capture.entitlement == result.source
                    && capture.encode().is_ok_and(|bytes| {
                        cec_nam::digest(b"CEC/DPoS/reserve-owner-request/v1", &[&bytes])
                            == result.statement
                    })
            }) && (self.ledger.applied_checked(payment.tx_id())?.is_some()
                || checked_economic_eligibility(staking, s)?));
        }
        let last = staking.config().initial_height + cec_ledger::staking::MAX_BLOCKS as u64 - 1;
        if s.action != cec_nam::dpos::Action::AdoptCommission
            || staking.height() + 1 != last
            || s.binding != staking.binding()
            || s.checkpoint != staking.checkpoint()
            || s.outputs.len() != 1
        {
            return Ok(false);
        }
        let metadata = &s.outputs[0].1;
        if s.genesis_owner
            != staking
                .financial_owner(metadata.pool)
                .map_err(cec_ledger::LedgerError::Staking)?
        {
            return Ok(false);
        }
        Ok(match metadata.class {
            cec_nam::dpos::Class::Active => {
                let predecessor = staking
                    .commission_credit_predecessor(
                        metadata.pool,
                        cec_ledger::staking::CommissionKind::Shares,
                    )
                    .map_err(cec_ledger::LedgerError::Staking)?;
                s.commission_selection
                    == Some(cec_nam::dpos::CommissionSelection {
                        predecessor,
                        through_height: last,
                    })
            }
            cec_nam::dpos::Class::BondedReserve => {
                s.reserve_selection
                    == Some(
                        staking
                            .reserve_selection(metadata.pool)
                            .map_err(cec_ledger::LedgerError::Staking)?,
                    )
            }
            _ => false,
        })
    }
    fn vote_emission_permitted(&self, vote: &Vote, id: Option<u64>) -> bool {
        if self.local.financial_authority_suspended() {
            return false;
        }
        let matches = |retained: &PendingVote| {
            id.is_none_or(|id| retained.id == id) && retained.vote == *vote
        };
        self.votes
            .get(&(vote.phase, vote.tx))
            .is_some_and(|retained| {
                matches(retained)
                    && self.current_intent(vote.phase, vote.tx)
                    && self.vote_permitted(vote.phase, vote.tx)
            })
            || self
                .financial
                .votes
                .iter()
                .any(|((phase, tx, tag), retained)| {
                    matches(retained) && self.local.continuation_permitted(*phase, *tx, *tag)
                })
    }
    pub(super) fn financial_pending_votes(&self) -> Vec<PendingVote> {
        if self.local.financial_authority_suspended() {
            return Vec::new();
        }
        self.financial
            .votes
            .iter()
            .filter(|((phase, tx, tag), v)| {
                !v.delivered && self.local.continuation_permitted(*phase, *tx, *tag)
            })
            .map(|(_, v)| v.clone())
            .collect()
    }
    pub(super) fn retire_retained_vote_projection(&mut self) {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            return;
        }
        let current = self.local.authority_tag();
        let retired = self
            .financial
            .outbox
            .iter()
            .filter(|(_, tag)| Some(**tag) != current)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in retired {
            self.outbox.remove(&id);
            self.pending_outbox.remove(&id);
        }
        self.financial
            .continuations
            .retain(|(_, _, tag)| Some(*tag) == current);
        self.financial
            .votes
            .retain(|(_, _, tag), _| Some(*tag) == current);
        self.financial.outbox.retain(|_, tag| Some(*tag) == current);
        self.pending_intent_count = self.unsigned_intents.len() + self.pending_outbox.len();
    }
    pub(super) fn require_handover(&self) -> Result<(), StoreError> {
        if !self.ledger.descriptor().financial_handover_enabled()
            || (self.ledger.descriptor().admission_deadlines_enabled()
                && !self.ledger.descriptor().network_admission_allowed())
        {
            return Err(StoreError::FastPathDisabled);
        }
        if self.integrity_halt {
            return Err(StoreError::SigningHalted);
        }
        Ok(())
    }
    pub(super) fn financial_transition(&self) -> Result<Transition, StoreError> {
        self.require_handover()?;
        // A newer native target cannot overwrite an unfinished financial cut.
        let stored = self.financial.pending_transition()?;
        let local = self.local.pending_handover_transition();
        if stored.zip(local).is_some_and(|(a, b)| a != b) {
            return Err(StoreError::Integrity);
        }
        if let Some(pending) = stored.or(local) {
            return Ok(pending.clone());
        }
        let old = historical_roster(&self.ledger, self.local.financial_authority_tag())?;
        let next = self
            .ledger
            .height()
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let rotation = self.a8_due_rotation(&old, next)?;
        let target = self.ledger.cec_roster_at(rotation.unwrap_or(next))?;
        let tag = target.authority_tag().ok_or(StoreError::Configuration)?;
        if rotation.is_some_and(|height| height != tag.effective_height) {
            return Err(StoreError::Integrity);
        }
        let reference = self.financial_reference(tag)?;
        Ok(Transition::new_with_capacity(
            self.ledger.context(),
            &old,
            &target,
            reference,
            handover_capacity(&self.ledger),
        )?)
    }

    // A8 must transfer the selected pool's financial duties at the exact key
    // succession even if native quorum has already reached another epoch.
    // The writer still requires current financial authority for every effect.
    fn a8_due_rotation(&self, old: &Roster, next: u64) -> Result<Option<u64>, StoreError> {
        let slot = cec_core::pndr_dpos_b10_a8_binding::FINANCIAL_SLOT;
        if !self.ledger.descriptor().dpos_b10_live_membership_local() || old.power(slot as u32) == 0
        {
            return Ok(None);
        }
        let prior = old
            .authority_tag()
            .ok_or(StoreError::Configuration)?
            .effective_height;
        let mapping = self.ledger.financial_mapping_at(prior)?;
        let &(pool, _) = mapping.get(slot).ok_or(StoreError::Integrity)?;
        let staking = self.ledger.staking().ok_or(StoreError::Configuration)?;
        let consensus = |height| {
            staking
                .consensus_at(pool, height)
                .map_err(cec_ledger::LedgerError::Staking)
        };
        if consensus(prior)? == consensus(next)? {
            return Ok(None);
        }
        for (old_key, new_key, _, _, effective, _) in staking
            .consensus_history(pool)
            .map_err(cec_ledger::LedgerError::Staking)?
        {
            if effective > prior
                && effective <= self.ledger.height()
                && consensus(effective - 1)? == Some(old_key)
                && consensus(effective)? == Some(new_key)
            {
                if self.ledger.financial_mapping_at(effective)? != mapping {
                    return Err(StoreError::Integrity);
                }
                return Ok(Some(effective));
            }
        }
        Ok(None)
    }

    pub(super) fn checked_pending_financial_transition(
        &self,
    ) -> Result<Option<&Transition>, StoreError> {
        let sealed = self.financial.pending_transition()?;
        let local = self.local.pending_handover_transition();
        if sealed == local {
            return Ok(sealed);
        }
        if let Some(local) = local
            && sealed.is_none()
            && !local.old.contains_signer(self.signer)
            && local.target.contains_signer(self.signer)
        {
            // A freshly enrolled target has a guarded FinancialJoin but no
            // old seal. The join binds its exact replayed transition.
            if self.enrollment_joined {
                return Ok(Some(local));
            }
            // A returning target has no old seal. Its authenticated durable
            // installation records the same pending transition until release.
            let id = local.id_with_capacity(handover_capacity(&self.ledger))?;
            if self.ledger.descriptor().dpos_b10_retained_live_local()
                && let Some(manifest) = self.financial.installs.get(&id)
                && manifest.transition()? == local
                && !self.financial.releases.contains_key(&id)
            {
                return Ok(Some(local));
            }
        }
        Err(StoreError::Integrity)
    }

    fn financial_reference(&self, target: AuthorityTag) -> Result<Id, StoreError> {
        let height = target
            .effective_height
            .checked_sub(1)
            .ok_or(StoreError::Configuration)?;
        let reference = if let Some(boundary) = self.checkpoints.get(&height) {
            if !boundary.committed {
                return Err(StoreError::HistoryUnavailable);
            }
            committed_financial_reference(&self.ledger.genesis_hash(), boundary)
        } else if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            self.financial
                .history
                .boundary(height)?
                .ok_or(StoreError::HistoryUnavailable)?
        } else {
            return Err(StoreError::HistoryUnavailable);
        };
        Ok(
            if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                codec::digest(
                    b"CEC-RETAINED-FINANCIAL-REFERENCE-v1\0",
                    &[&reference, &self.local.handover_completed_root()],
                )
            } else {
                reference
            },
        )
    }
    /// Resolve only the bounded private/request fact scope against the exact
    /// current native owner. Failed points propagate; no DATA cache supplied by
    /// a caller can manufacture an exclusion or erase a committed owner.
    pub(super) fn prime_native_checkpoint_facts(
        &mut self,
        additional: impl IntoIterator<Item = PaymentFacts>,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Ok(());
        }
        let mut facts = self
            .local
            .retained_native_scope()
            .map(|fact| (fact.tx, fact.clone()))
            .collect::<BTreeMap<_, _>>();
        for fact in additional {
            if facts
                .insert(fact.tx, fact.clone())
                .is_some_and(|old| old != fact)
            {
                return Err(StoreError::Integrity);
            }
        }
        let head = self.ledger.state_hash();
        if self
            .native_checkpoint_projection
            .as_ref()
            .is_some_and(|(selected, scope)| *selected == head && *scope == facts)
        {
            return Ok(());
        }
        let rows = facts
            .values()
            .cloned()
            .map(|fact| {
                let applied = self.ledger.applied_checked(&fact.tx)?.is_some();
                let owners = fact
                    .nullifiers
                    .iter()
                    .map(|nf| self.ledger.spend_checked(nf))
                    .collect::<cec_ledger::Result<Vec<_>>>()?;
                let authority = fact
                    .authority
                    .map(|claim| self.ledger.authority_owner_checked(claim))
                    .transpose()?
                    .flatten();
                Ok((fact, applied, owners, authority))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        self.local.owner_assert_checkpoint_scope(&rows)?;
        self.native_checkpoint_projection = Some((head, facts));
        Ok(())
    }
    pub(super) fn prime_native_checkpoint_event(
        &mut self,
        event: &Event,
        checked: Option<&Validated>,
    ) -> Result<(), StoreError> {
        let mut additional = Vec::new();
        if let Some(checked) = checked {
            additional.extend(checked.payment.iter().map(facts));
            additional.extend(checked.target.iter().map(facts));
            if let Some((group, _)) = &checked.group {
                additional.extend(group.payments().iter().map(facts));
            }
        }
        if let Event::Activate { height, .. } = event {
            let prepared = self
                .staged
                .get(height)
                .ok_or(StoreError::HistoryUnavailable)?;
            additional.extend(prepared.payments().iter().map(facts));
        }
        self.prime_native_checkpoint_facts(additional)
    }
    pub(super) fn prime_checked_authority(&mut self, roster: &Roster) -> Result<(), StoreError> {
        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            self.local.owner_assert_historical_roster(roster)?;
        }
        Ok(())
    }
    pub(super) fn prime_certificate_authorities(
        &mut self,
        event: &Event,
        checked: Option<&Validated>,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Ok(());
        }
        let mut tags = BTreeSet::new();
        if let Some(checked) = checked {
            for certificate in [checked.reserve.as_ref(), checked.final_certificate.as_ref()]
                .into_iter()
                .flatten()
            {
                tags.extend(certificate.authority_tag());
            }
        }
        if let Event::FeeGroup(raw) = event {
            let group = cec_core::conditional::FeeGroup::decode(raw)?;
            for raw in std::iter::once(&group.reserve)
                .chain(group.publish.iter())
                .chain(group.additions.iter().map(|addition| &addition.certificate))
            {
                tags.extend(Certificate::authority_tag_from_bytes(raw)?);
            }
        }
        for tag in tags {
            let roster = historical_roster(&self.ledger, Some(tag))?;
            self.prime_checked_authority(&roster)?;
        }
        Ok(())
    }
    pub(super) fn retain_financial_boundary(
        &mut self,
        height: u64,
        records: &mut Vec<Record>,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Ok(());
        }
        if !self.financial.history.enabled() {
            return Ok(());
        }
        let boundary = self
            .checkpoints
            .get(&height)
            .filter(|b| b.committed)
            .ok_or(StoreError::HistoryUnavailable)?;
        let reference = committed_financial_reference(&self.ledger.genesis_hash(), boundary);
        let root = self.financial.history.retain_boundary(height, reference)?;
        records.push(Record::new("meta", b"retained-financial-index", root));
        Ok(())
    }
    pub(super) fn verify_financial_bootstrap_completion(
        &mut self,
        crypto: &NativeCrypto,
        completion: &Completion,
        own_signer: u32,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local()
            || self.financial.history.enabled()
        {
            return Err(StoreError::Configuration);
        }
        let capacity = handover_capacity(&self.ledger);
        let (old, target) = self.transition_rosters(completion.manifest.transition()?)?;
        self.prime_checked_authority(&old)?;
        self.prime_checked_authority(&target)?;
        completion.verify_with_capacity(&old, &target, capacity)?;
        for report in &completion.manifest.reports {
            for (tx, dependency) in self.check_report_dependencies(crypto, report)? {
                self.merge_dependency(tx, dependency)?;
            }
        }
        let bytes = self
            .financial
            .dependencies
            .values()
            .try_fold(0usize, |sum, dependency| {
                sum.checked_add(dependency.payment.len())
                    .and_then(|n| {
                        n.checked_add(
                            capacity_certificate_bytes(&self.ledger, capacity)
                                .ok()?
                                .checked_mul(3)?
                                + 128,
                        )
                    })
                    .ok_or(StoreError::Limit)
            })?;
        if self.financial.dependencies.len() > capacity.max_payments()
            || bytes > capacity.global_dependency_bytes()
        {
            return Err(StoreError::Limit);
        }
        self.prime_native_checkpoint_facts(
            completion
                .manifest
                .reports
                .iter()
                .flat_map(|report| report.projection.payment_facts().iter().cloned()),
        )?;
        self.local
            .import_retained_handover_history(completion, own_signer)?;
        self.retire_s01_completed_dependencies(completion.manifest.transition()?)?;
        Ok(())
    }
    pub(super) fn transition_rosters(
        &self,
        transition: &Transition,
    ) -> Result<(Roster, Roster), StoreError> {
        if transition.context != self.ledger.context()
            || transition.reference != self.financial_reference(transition.target.tag)?
        {
            return Err(StoreError::Integrity);
        }
        let old = historical_roster(&self.ledger, Some(transition.old.tag))?;
        let target = historical_roster(&self.ledger, Some(transition.target.tag))?;
        transition.verify_with_capacity(&old, &target, handover_capacity(&self.ledger))?;
        Ok((old, target))
    }
    /// Only the completed all-old/all-target handshake's canonical native
    /// reference can release a settled fact from the active private envelope.
    /// The original journal and DB retain all signed records and their bytes.
    fn retire_s01_completed_dependencies(
        &mut self,
        transition: &Transition,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().dpos_synthetic_candidate() || self.local.halted() {
            return Ok(());
        }
        let projection = self.local.handover_projection()?;
        if projection.halted {
            return Ok(());
        }
        // Conditional obligations and terminal evidence remain in the active
        // projection, including their exact target, addition and vote IDs.
        let mut conditional_ids = BTreeSet::new();
        for binding in projection.conditional {
            conditional_ids.extend([binding.target, binding.contribution, binding.statement_id()?]);
        }
        let cut = transition
            .target
            .tag
            .effective_height
            .checked_sub(1)
            .ok_or(StoreError::Integrity)?;
        let settled = self
            .dependency_inclusions()?
            .into_iter()
            .filter(|(tx, (height, _))| *height <= cut && !conditional_ids.contains(tx))
            .collect::<Vec<_>>();
        if settled.is_empty() {
            return Ok(());
        }
        self.prime_native_checkpoint_facts(std::iter::empty())?;
        let scoped = self
            .local
            .retained_native_scope()
            .map(|fact| fact.tx)
            .collect::<BTreeSet<_>>();
        let mut retired = Vec::new();
        for (tx, inclusion) in settled {
            if !scoped.contains(&tx) {
                return Err(StoreError::Integrity);
            }
            // A still-emittable vote or unresolved in-flight effect cannot
            // become history through a projection rewrite.
            if self.unsigned_intents.iter().any(|(_, id)| *id == tx)
                || self
                    .pending_outbox
                    .iter()
                    .any(|id| self.outbox.get(id).is_some_and(|vote| vote.vote.tx == tx))
                || self.financial.continuations.iter().any(|(phase, id, tag)| {
                    *id == tx && self.local.continuation_permitted(*phase, *id, *tag)
                })
            {
                continue;
            }
            let duties = self.active_payment_duties(tx)?;
            let dependency = self
                .financial
                .dependencies
                .get(&tx)
                .ok_or(StoreError::Integrity)?;
            let dependency =
                codec::digest(b"CEC-S01-SETTLED-DEPENDENCY-v1\0", &[&dependency.encode()?]);
            if self.financial.history.enabled()
                && self.financial.history.settled_dependency(tx)?.is_none()
            {
                self.financial.archived_dependencies = self
                    .financial
                    .archived_dependencies
                    .checked_add(1)
                    .ok_or(StoreError::Limit)?;
            }
            self.financial
                .history
                .retire_dependency(tx, inclusion, dependency, duties)?;
            for phase in [Phase::Reserve, Phase::Publish] {
                let key = (phase, tx);
                self.intents.remove(&key);
                if let Some(vote) = self.votes.remove(&key) {
                    self.financial.history.retain_retired_ordinary_vote(&vote)?;
                    self.outbox.remove(&vote.id).ok_or(StoreError::Integrity)?;
                }
            }
            let continuations = self
                .financial
                .continuations
                .iter()
                .filter(|(_, id, _)| *id == tx)
                .copied()
                .collect::<Vec<_>>();
            for key in continuations {
                self.financial.continuations.remove(&key);
                if let Some(vote) = self.financial.votes.remove(&key) {
                    self.financial
                        .outbox
                        .remove(&vote.id)
                        .ok_or(StoreError::Integrity)?;
                    self.outbox.remove(&vote.id).ok_or(StoreError::Integrity)?;
                }
            }
            self.financial.dependencies.remove(&tx);
            self.financial.authored.remove(&tx);
            self.financial.private_counts.remove(&tx);
            retired.push(tx);
        }
        if !retired.is_empty() {
            self.local.retire_checkpointed_financial_facts(&retired)?;
            self.native_checkpoint_projection = None;
        }
        Ok(())
    }

    fn merge_dependency(&mut self, tx: Id, dependency: Dependency) -> Result<(), StoreError> {
        if let Some(old) = self.financial.dependencies.get_mut(&tx) {
            if old.payment != dependency.payment {
                return Err(StoreError::Integrity);
            }
            for (phase, cert) in dependency.certificates {
                if old
                    .certificates
                    .get(&phase)
                    .is_none_or(|prior| cert < *prior)
                {
                    old.certificates.insert(phase, cert);
                }
            }
        } else {
            self.financial.dependencies.insert(tx, dependency);
        }
        Ok(())
    }
    pub(super) fn retain_financial_dependencies(
        &mut self,
        event: &Event,
        checked: Option<&Validated>,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().financial_handover_enabled() {
            return Ok(());
        }
        self.financial.new_optional = false;
        self.financial.completing = matches!(
            event,
            Event::FinancialSeal(_)
                | Event::FinancialReport(_)
                | Event::FinancialInstall(_)
                | Event::FinancialAck(_)
                | Event::FinancialRelease(_)
                | Event::FinancialObserveCompletion(_)
                | Event::FinancialHistoryImport(_)
                | Event::FinancialJoin(_)
                | Event::Continue { .. }
                | Event::ConditionalPublish {
                    authority: Some(_),
                    ..
                }
                | Event::ContinuationSigned { .. }
                | Event::Signed(_)
                | Event::Delivered(_)
                | Event::LearnReservation { .. }
                | Event::Halt { .. }
        );
        if let Some(payment) = checked.and_then(|v| v.payment.as_ref()) {
            let tx = *payment.tx_id();
            if self.ledger.descriptor().dpos_synthetic_candidate()
                && !self.financial.dependencies.contains_key(&tx)
                && self.ledger.applied_checked(&tx)?.is_some()
            {
                // Checked late certificate variants remain in Guard/DB, but
                // cannot promote an exact settled native original into work.
                return Ok(());
            }
            // Capture the P7 classification BEFORE this request merges a new
            // certificate. A first Publish cannot manufacture its own prior
            // lifetime allocation from the certificate in that same request.
            let prior_completion = if self.ledger.descriptor().dpos_b10_lifetime_local() {
                Some(self.p8_completion(payment)?)
            } else {
                None
            };
            if matches!(event, Event::Receipt(_)) {
                self.financial.completing = self
                    .financial
                    .dependencies
                    .get(&tx)
                    .is_none_or(|d| !d.certificates.contains_key(&Phase::Publish));
            }
            let mut dependency = Dependency {
                payment: payment.bytes().to_vec(),
                certificates: BTreeMap::new(),
            };
            if let Some(v) = checked {
                for cert in [v.reserve.as_ref(), v.final_certificate.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    dependency
                        .certificates
                        .insert(cert.phase(), cert.certificate().encode()?);
                }
            }
            self.merge_dependency(tx, dependency)?;
            if let Some(target) = checked.and_then(|v| v.target.as_ref()) {
                let mut certs = BTreeMap::new();
                if let Some(reserve) = checked.and_then(|v| v.reserve.as_ref()) {
                    certs.insert(Phase::Reserve, reserve.certificate().encode()?);
                }
                self.merge_dependency(
                    *target.tx_id(),
                    Dependency {
                        payment: target.bytes().to_vec(),
                        certificates: certs,
                    },
                )?;
            }
            if matches!(
                event,
                Event::Reserve(_)
                    | Event::Publish { .. }
                    | Event::ConditionalPublish {
                        authority: None,
                        ..
                    }
            ) {
                let carried = self.financial.history.imported(&tx)
                    || self.financial.installs.values().any(|manifest| {
                        manifest
                            .reports
                            .iter()
                            .any(|report| report.projection.facts.iter().any(|p| p.tx == tx))
                    });
                self.financial.new_optional = !carried && self.financial.authored.insert(tx);
                self.financial.completing = !self.financial.new_optional;
                if match prior_completion {
                    Some(value) => value,
                    None => self.p8_completion(payment)?,
                } {
                    self.financial.new_optional = false;
                    self.financial.completing = true;
                }
            }
        }
        if let (Event::FeeGroup(raw), Some((checked, _))) =
            (event, checked.and_then(|v| v.group.as_ref()))
        {
            let group = cec_core::conditional::FeeGroup::decode(raw)?;
            let target = checked.payments().first().ok_or(StoreError::Integrity)?;
            let mut certs = BTreeMap::new();
            certs.insert(Phase::Reserve, group.reserve.clone());
            if let Some(publish) = group.publish {
                certs.insert(Phase::Publish, publish);
            }
            self.merge_dependency(
                *target.tx_id(),
                Dependency {
                    payment: target.bytes().to_vec(),
                    certificates: certs,
                },
            )?;
            for (addition, payment) in group
                .additions
                .iter()
                .zip(checked.payments().iter().skip(1))
            {
                let mut certificates = BTreeMap::new();
                certificates.insert(Phase::Reserve, group.reserve.clone());
                certificates.insert(Phase::ConditionalPublish, addition.certificate.clone());
                self.merge_dependency(
                    *payment.tx_id(),
                    Dependency {
                        payment: payment.bytes().to_vec(),
                        certificates,
                    },
                )?;
            }
            self.financial.completing = true;
        }
        if let Event::Stage { .. } = event {
            self.financial.completing = true;
        }
        if let Event::Activate { height, .. } = event {
            let prepared = self.staged.get(height).ok_or(StoreError::NotFound)?.clone();
            self.financial.completing = true;
            for payment in prepared.payments() {
                if !self.financial.dependencies.contains_key(payment.tx_id()) {
                    continue;
                }
                self.merge_dependency(
                    *payment.tx_id(),
                    Dependency {
                        payment: payment.bytes().to_vec(),
                        certificates: BTreeMap::new(),
                    },
                )?;
            }
            for raw in prepared.entries() {
                if let Ok(receipt) = decode_receipt(&self.ledger, raw) {
                    if !self
                        .financial
                        .dependencies
                        .contains_key(&receipt.reserve.tx_id())
                    {
                        continue;
                    }
                    let mut certificates = BTreeMap::new();
                    certificates.insert(
                        receipt.reserve.phase(),
                        receipt.reserve.certificate().encode()?,
                    );
                    certificates.insert(
                        receipt.publish.phase(),
                        receipt.publish.certificate().encode()?,
                    );
                    self.merge_dependency(
                        receipt.reserve.tx_id(),
                        Dependency {
                            payment: receipt.payment.to_vec(),
                            certificates,
                        },
                    )?;
                }
            }
        }
        Ok(())
    }
    fn projection_dependencies(
        &self,
        projection: &cec_core::handover::SafetyProjection,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        projection
            .payment_facts()
            .iter()
            .map(|p| {
                self.financial
                    .dependencies
                    .get(&p.tx)
                    .ok_or(StoreError::HistoryUnavailable)?
                    .encode()
            })
            .collect()
    }
    fn check_report_dependencies(
        &self,
        crypto: &NativeCrypto,
        report: &FinancialReport,
    ) -> Result<Vec<(Id, Dependency)>, StoreError> {
        if self.ledger.descriptor().dpos_b10_retained_frontier_local()
            && report
                .projection
                .intents
                .iter()
                .any(|intent| intent.authority != report.transition.old.tag)
        {
            return Err(StoreError::Integrity);
        }
        if report.dependencies.len() != report.projection.payment_facts().len() {
            return Err(StoreError::Integrity);
        }
        let mut sum = 0usize;
        let mut checked = Vec::new();
        for (fact, raw) in report
            .projection
            .payment_facts()
            .iter()
            .zip(&report.dependencies)
        {
            sum = sum.checked_add(raw.len()).ok_or(StoreError::Limit)?;
            let dependency = Dependency::decode(raw)?;
            let conditional =
                cec_nam::operation::Candidate::decode(&dependency.payment).is_ok_and(|c| {
                    matches!(
                        c.body.kind,
                        cec_nam::operation::Kind::FeeContribution { .. }
                    )
                });
            let payment = if conditional {
                self.ledger
                    .verify_conditional_payment(crypto, &dependency.payment)?
            } else {
                self.ledger.verify_payment(crypto, &dependency.payment)?
            };
            if facts(&payment) != *fact {
                return Err(StoreError::Integrity);
            }
            self.ledger.require_reservation_admission(
                payment.nam_candidate().ok_or(StoreError::Configuration)?,
            )?;
            for (phase, raw) in &dependency.certificates {
                let tag =
                    Certificate::authority_tag_from_bytes(raw)?.ok_or(StoreError::Integrity)?;
                if tag.effective_height > report.transition.old.tag.effective_height {
                    return Err(StoreError::Integrity);
                }
                let roster = certificate_roster(&self.ledger, raw)?;
                let cert =
                    Certificate::decode(raw, &roster)?.verify(&self.ledger.context(), &roster)?;
                let conditional = report
                    .projection
                    .conditional
                    .iter()
                    .find(|b| b.contribution == fact.tx);
                let expected = if let Some(binding) = conditional {
                    match phase {
                        Phase::Reserve => {
                            if cec_nam::fees::exclusion_evidence_id(
                                binding.context,
                                binding.target,
                                raw,
                            )
                            .map_err(|_| StoreError::Integrity)?
                                != binding.exclusion
                            {
                                return Err(StoreError::Integrity);
                            }
                            binding.target
                        }
                        Phase::ConditionalPublish => binding.statement_id()?,
                        _ => return Err(StoreError::Integrity),
                    }
                } else {
                    fact.tx
                };
                if cert.phase() != *phase || cert.tx_id() != expected {
                    return Err(StoreError::Integrity);
                }
            }
            for (tx, phase) in report.projection.certified_transactions() {
                if tx == fact.tx
                    && !dependency.certificates.contains_key(&phase)
                    && self.ledger.applied_checked(&tx)?.is_none()
                {
                    return Err(StoreError::HistoryUnavailable);
                }
            }
            checked.push((fact.tx, dependency));
        }
        for binding in &report.projection.conditional {
            let target = checked
                .iter()
                .find(|(id, _)| *id == binding.target)
                .ok_or(StoreError::HistoryUnavailable)?;
            let contribution = checked
                .iter()
                .find(|(id, _)| *id == binding.contribution)
                .ok_or(StoreError::HistoryUnavailable)?;
            let t = cec_nam::operation::Candidate::decode(&target.1.payment)
                .map_err(|_| StoreError::Integrity)?;
            let c = cec_nam::operation::Candidate::decode(&contribution.1.payment)
                .map_err(|_| StoreError::Integrity)?;
            if !matches!(t.body.kind, cec_nam::operation::Kind::Transfer)
                || t.body.nullifiers.is_empty()
                || t.body.context.identity() != binding.context
                || c.body.context != t.body.context
                || !matches!(c.body.kind,cec_nam::operation::Kind::FeeContribution { target,exclusion } if target==binding.target && exclusion==binding.exclusion)
                || !contribution.1.certificates.contains_key(&Phase::Reserve)
            {
                return Err(StoreError::Integrity);
            }
        }
        for intent in &report.projection.intents {
            if intent.authority.effective_height > report.transition.old.tag.effective_height {
                return Err(StoreError::Integrity);
            }
            historical_roster(&self.ledger, Some(intent.authority))?;
        }
        if sum > handover_capacity(&self.ledger).global_dependency_bytes() {
            return Err(StoreError::Limit);
        }
        Ok(checked)
    }
    pub(super) fn account_financial_credit(
        &mut self,
        _event: &Event,
        records: &codec::CheckedRecords,
    ) -> Result<(), StoreError> {
        if !self.ledger.descriptor().financial_handover_enabled() {
            return Ok(());
        }
        if self.ledger.descriptor().dpos_b10_retained_frontier_local()
            && matches!(
                _event,
                Event::RetainedSegment(_) | Event::FinancialHistoryImport(_)
            )
        {
            // Provisioning is a new physical promise, never a refund of an old
            // original. persist checks actual journal + this whole future reserve
            // under the same lock before the selection becomes durable.
            let needed =
                financial_headroom(&self.ledger, self.local.remaining_handover_allowance()?)?;
            self.financial.credit = self.financial.credit.max(needed);
        } else if self.financial.new_optional {
            self.financial.credit =
                financial_headroom(&self.ledger, self.local.remaining_handover_allowance()?)?;
        } else if self.financial.completing {
            self.financial.credit = self
                .financial
                .credit
                .checked_sub(
                    records
                        .encoded_len()
                        .checked_add(190)
                        .ok_or(StoreError::Limit)?,
                )
                .ok_or(StoreError::Busy)?;
        }
        Ok(())
    }
    pub(super) fn checked_retained_intents(
        &self,
        records: Vec<cec_core::handover::IntentRecord>,
    ) -> Result<Option<cec_core::protocol::OwnerAssertedIntentMembership>, StoreError> {
        if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Ok(None);
        }
        if records.len() > 2 {
            return Err(StoreError::Limit);
        }
        // A current-authority certificate owns its ordinary core path. Every
        // historical certificate must cross the retained owning page boundary;
        // absent rows cannot be converted into a client-provided assertion.
        let records = records
            .into_iter()
            .filter(|record| Some(record.authority) != self.local.authority_tag())
            .collect();
        Ok(Some(self.financial.history.assert_historical_intents(
            self.ledger.context(),
            self.local.handover_completed_root(),
            self.local.completed_handovers(),
            records,
        )?))
    }
    pub(super) fn apply_conditional(
        &mut self,
        event: &Event,
        checked: Option<&Validated>,
        records: &mut Vec<Record>,
    ) -> Result<Option<Outcome>, StoreError> {
        self.require_fast_path()?;
        let Event::ConditionalPublish {
            target,
            payment,
            rc,
            binding,
            authority,
        } = event
        else {
            return Err(StoreError::Integrity);
        };
        let v = checked.ok_or(StoreError::Integrity)?;
        let t = v.target.as_ref().ok_or(StoreError::Integrity)?;
        let p = v.payment.as_ref().ok_or(StoreError::Integrity)?;
        let reserve = v.reserve.as_ref().ok_or(StoreError::Integrity)?;
        // The mutex-owning writer is the last permission boundary before any
        // conditional restriction/intent is installed, including imported duty.
        // Committed permission is immutable and survives its original cutoff.
        self.ledger
            .require_reservation_admission(p.nam_candidate().ok_or(StoreError::Configuration)?)?;
        let statement = binding.statement_id()?;
        let membership = self.checked_retained_intents(
            reserve
                .authority_tag()
                .map(|authority| cec_core::handover::IntentRecord {
                    phase: Phase::Reserve,
                    tx: *t.tx_id(),
                    authority,
                })
                .into_iter()
                .collect(),
        )?;
        let outcome = if let Some(tag) = authority {
            self.require_handover()?;
            if Some(*tag) != self.local.authority_tag() {
                return Err(StoreError::Configuration);
            }
            self.local
                .continue_conditional_publish_with_retained_history(
                    &facts(t),
                    &facts(p),
                    *binding,
                    reserve,
                    membership.as_ref(),
                )?
        } else {
            self.local.conditional_publish_with_retained_history(
                &facts(t),
                &facts(p),
                *binding,
                reserve,
                membership.as_ref(),
            )?
        };
        if matches!(outcome, Outcome::NewIntent | Outcome::ExistingIntent) {
            records.push(Record::new("tx", binding.target, target.clone()));
            records.push(Record::new("tx", binding.contribution, payment.clone()));
            records.push(Record::new(
                "rc",
                keyed_variant(binding.target, rc),
                rc.clone(),
            ));
            let mut binding_key = b"nam/conditional-binding/".to_vec();
            binding_key.extend(statement);
            records.push(Record::new("meta", binding_key, binding.encode()?));
            for nf in p.nullifiers() {
                records.push(Record::new(
                    "reserve_history",
                    *nf,
                    *self
                        .local
                        .reserve_history()
                        .get(nf)
                        .ok_or(StoreError::Integrity)?,
                ));
            }
            if let Some(tag) = authority {
                let inserted = self.financial.continuations.insert((
                    Phase::ConditionalPublish,
                    statement,
                    *tag,
                ));
                if inserted && self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.note_continuation(statement)?;
                }
                records.push(Record::new(
                    "meta",
                    continuation_key(Phase::ConditionalPublish, statement, *tag),
                    continuation_intent(self, Phase::ConditionalPublish, statement, *tag)?,
                ));
            } else {
                self.add_intent((Phase::ConditionalPublish, statement))?;
                let (family, key) = vote_location(Phase::ConditionalPublish, statement);
                if !self
                    .votes
                    .contains_key(&(Phase::ConditionalPublish, statement))
                {
                    records.push(Record::new(
                        family,
                        key,
                        intent_value(self, Phase::ConditionalPublish, statement)?,
                    ));
                }
            }
            records.extend(counter_records(self));
        }
        Ok(Some(outcome))
    }
    pub(super) fn apply_financial(
        &mut self,
        crypto: &NativeCrypto,
        event: &Event,
        seq: u64,
        checked: Option<&Validated>,
        records: &mut Vec<Record>,
    ) -> Result<Option<Outcome>, StoreError> {
        self.require_handover()?;
        let capacity = handover_capacity(&self.ledger);
        match event {
            Event::FinancialJoin(raw) => {
                if !capacity.stable_slots() {
                    return Err(StoreError::Configuration);
                }
                let transition = Transition::decode_with_capacity(raw, capacity)?;
                let (old, target) = self.transition_rosters(&transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                if transition.old.contains_signer(self.signer)
                    || !transition.target.contains_signer(self.signer)
                    || self.local.financial_authority_tag() != Some(transition.old.tag)
                {
                    return Err(StoreError::HistoryUnavailable);
                }
                if let Some((receipt, root)) = self.enrollment_financial {
                    if self.local.completed_handovers() != receipt.count
                        || self.local.handover_completed_root() != root
                    {
                        return Err(StoreError::HistoryUnavailable);
                    }
                }
                self.local.admit_handover_target_with_capacity(
                    &transition,
                    self.signer,
                    capacity,
                )?;
                if self.enrollment_financial.is_some() {
                    self.enrollment_joined = true;
                }
                records.push(Record::new(
                    "meta",
                    financial_key(b"join", transition.id_with_capacity(capacity)?),
                    raw.clone(),
                ));
            }
            Event::FinancialHistoryImport(raw) => {
                if !self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    return Err(StoreError::Configuration);
                }
                let completion = Completion::decode_with_capacity(raw, capacity)?;
                let transition = completion.manifest.transition()?;
                let id = transition.id_with_capacity(capacity)?;
                let (old, target) = self.transition_rosters(transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                completion.verify_with_capacity(&old, &target, capacity)?;
                for report in &completion.manifest.reports {
                    for (tx, dependency) in self.check_report_dependencies(crypto, report)? {
                        self.financial.history.import(tx);
                        self.merge_dependency(tx, dependency)?;
                    }
                }
                self.local
                    .import_retained_handover_history(&completion, self.signer)?;
                self.retire_s01_completed_dependencies(transition)?;
                self.financial.history.retain_intents(&completion)?;
                self.financial.history.record(b"history", id, raw)?;
                let tip = self.financial.history.complete(
                    id,
                    self.local.completed_handovers(),
                    self.local.handover_completed_root(),
                )?;
                records.push(Record::new("meta", b"retained-financial-tip", tip));
                records.push(Record::new(
                    "meta",
                    financial_key(b"history", id),
                    raw.clone(),
                ));
            }
            Event::FinancialObserveCompletion(raw) => {
                if !capacity.stable_slots() {
                    return Err(StoreError::Configuration);
                }
                let completion = Completion::decode_with_capacity(raw, capacity)?;
                let transition = completion.manifest.transition()?;
                let id = transition.id_with_capacity(capacity)?;
                let (old, target) = self.transition_rosters(transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                completion.verify_with_capacity(&old, &target, capacity)?;
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.retire_completed_projection(id)?;
                }
                if transition.target.contains_signer(self.signer)
                    || self.financial.releases.contains_key(&id)
                {
                    return Err(StoreError::HistoryUnavailable);
                }
                if transition.old.contains_signer(self.signer)
                    && (self.financial.reports.get(&id)
                        != completion
                            .manifest
                            .reports
                            .iter()
                            .find(|r| r.signer == self.signer)
                        || !self.financial.reports.contains_key(&id))
                {
                    return Err(StoreError::HistoryUnavailable);
                }
                // If oldinactive too, the core verifier requires the exact
                // intact completed excluded predecessor; no own report exists.

                for report in &completion.manifest.reports {
                    for (tx, dependency) in self.check_report_dependencies(crypto, report)? {
                        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                            self.financial.history.import(tx);
                        }
                        self.merge_dependency(tx, dependency)?;
                    }
                }
                self.prime_native_checkpoint_facts(
                    completion
                        .manifest
                        .reports
                        .iter()
                        .flat_map(|report| report.projection.payment_facts().iter().cloned()),
                )?;
                self.local
                    .observe_excluded_handover_completion_with_capacity(
                        &completion,
                        self.signer,
                        capacity,
                    )?;
                self.retire_s01_completed_dependencies(transition)?;
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.retain_intents(&completion)?;
                    self.financial.history.record(b"observe", id, raw)?;
                    let tip = self.financial.history.complete(
                        id,
                        self.local.completed_handovers(),
                        self.local.handover_completed_root(),
                    )?;
                    records.push(Record::new("meta", b"retained-financial-tip", tip));
                    self.financial.retire_completed_projection(id)?;
                }
                self.financial.releases.insert(id, completion);
                records.push(Record::new(
                    "meta",
                    financial_key(b"observe", id),
                    raw.clone(),
                ));
                self.retire_obsolete_pending();
            }
            Event::FinancialSeal(raw) => {
                let report = FinancialReport::decode_with_capacity(raw, capacity)?;
                let id = report.transition.id_with_capacity(capacity)?;
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.retire_completed_projection(id)?;
                }
                if report.signature != [0; 64]
                    || report.signer != self.signer
                    || report.cut != seq
                    || self.financial.seals.contains_key(&id)
                    || Some(report.transition.old.tag) != self.local.financial_authority_tag()
                {
                    return Err(StoreError::Integrity);
                }
                let (old, target) = self.transition_rosters(&report.transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                let projection = self.local.seal_handover_with_capacity(
                    &report.transition,
                    self.signer,
                    seq,
                    capacity,
                )?;
                if projection != report.projection
                    || self.projection_dependencies(&projection)? != report.dependencies
                {
                    return Err(StoreError::Integrity);
                }
                self.financial.seals.insert(id, report);
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.record(b"seal", id, raw)?;
                }
                records.push(Record::new("meta", financial_key(b"seal", id), raw.clone()));
                self.retire_obsolete_pending();
            }
            Event::FinancialReport(raw) => {
                let report = FinancialReport::decode_with_capacity(raw, capacity)?;
                let id = report.transition.id_with_capacity(capacity)?;
                let seal = self
                    .financial
                    .seals
                    .get(&id)
                    .ok_or(StoreError::HistoryUnavailable)?;
                if report.statement_with_capacity(capacity)?
                    != seal.statement_with_capacity(capacity)?
                    || self.financial.reports.contains_key(&id)
                {
                    return Err(StoreError::Integrity);
                }
                let (old, target) = self.transition_rosters(&report.transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                report.verify_with_capacity(&old, &target, capacity)?;
                self.financial.reports.insert(id, report);
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.record(b"report", id, raw)?;
                }
                records.push(Record::new(
                    "meta",
                    financial_key(b"report", id),
                    raw.clone(),
                ));
            }
            Event::FinancialInstall(raw) => {
                let manifest = Manifest::decode_with_capacity(raw, capacity)?;
                let transition = manifest.transition()?;
                let id = transition.id_with_capacity(capacity)?;
                let (old, target) = self.transition_rosters(transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                manifest.verify_with_capacity(&old, &target, capacity)?;
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.retire_completed_projection(id)?;
                }
                if !transition.target.contains_signer(self.signer)
                    || self.financial.installs.contains_key(&id)
                {
                    return Err(StoreError::Integrity);
                }
                if transition.old.contains_signer(self.signer) {
                    let own = self
                        .financial
                        .reports
                        .get(&id)
                        .ok_or(StoreError::HistoryUnavailable)?;
                    if manifest.reports.iter().find(|r| r.signer == self.signer) != Some(own) {
                        return Err(StoreError::Integrity);
                    }
                } else if !capacity.stable_slots()
                    || self.local.pending_handover_transition() != Some(transition)
                {
                    // A7 can return an original excluded operator. Authenticate
                    // the complete all-old manifest above, then join and
                    // install in this same durable batch. The retained
                    // predecessor and current native target still own admission.
                    if !self.ledger.descriptor().dpos_b10_retained_live_local()
                        || !capacity.stable_slots()
                        || self.enrollment_financial.is_some()
                        || self.local.pending_handover_transition().is_some()
                        || self.financial_transition()? != *transition
                    {
                        return Err(StoreError::HistoryUnavailable);
                    }
                    self.local.admit_handover_target_with_capacity(
                        transition,
                        self.signer,
                        capacity,
                    )?;
                    records.push(Record::new(
                        "meta",
                        financial_key(b"join", id),
                        transition.encode_with_capacity(capacity)?,
                    ));
                }
                for report in &manifest.reports {
                    for (tx, dependency) in self.check_report_dependencies(crypto, report)? {
                        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                            self.financial.history.import(tx);
                        }
                        self.merge_dependency(tx, dependency)?;
                    }
                }
                self.prime_native_checkpoint_facts(
                    manifest
                        .reports
                        .iter()
                        .flat_map(|report| report.projection.payment_facts().iter().cloned()),
                )?;
                self.local
                    .install_handover_with_capacity(&manifest, self.signer, capacity)?;
                self.financial.installs.insert(id, manifest);
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.record(b"install", id, raw)?;
                }
                records.push(Record::new(
                    "meta",
                    financial_key(b"install", id),
                    raw.clone(),
                ));
                self.retire_obsolete_pending();
            }
            Event::FinancialAck(raw) => {
                let ack = InstallAck::decode_with_capacity(raw, capacity)?;
                let id = ack.transition.id_with_capacity(capacity)?;
                if ack.signer != self.signer || self.financial.acks.contains_key(&id) {
                    return Err(StoreError::Integrity);
                }
                let (old, target) = self.transition_rosters(&ack.transition)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                let manifest = self
                    .financial
                    .installs
                    .get(&id)
                    .ok_or(StoreError::HistoryUnavailable)?;
                ack.verify_with_capacity(manifest, &old, &target, capacity)?;
                self.financial.acks.insert(id, ack);
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.record(b"ack", id, raw)?;
                }
                records.push(Record::new("meta", financial_key(b"ack", id), raw.clone()));
            }
            Event::FinancialRelease(raw) => {
                let completion = Completion::decode_with_capacity(raw, capacity)?;
                let id = completion
                    .manifest
                    .transition()?
                    .id_with_capacity(capacity)?;
                let (old, target) = self.transition_rosters(completion.manifest.transition()?)?;
                self.prime_checked_authority(&old)?;
                self.prime_checked_authority(&target)?;
                completion.verify_with_capacity(&old, &target, capacity)?;
                if self.financial.installs.get(&id) != Some(&completion.manifest)
                    || self.financial.acks.get(&id)
                        != completion.acks.iter().find(|ack| ack.signer == self.signer)
                    || self.financial.releases.contains_key(&id)
                {
                    return Err(StoreError::Integrity);
                }
                self.local
                    .release_handover_with_capacity(&completion, capacity)?;
                self.retire_s01_completed_dependencies(completion.manifest.transition()?)?;
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.history.retain_intents(&completion)?;
                    self.financial.history.record(b"release", id, raw)?;
                    let tip = self.financial.history.complete(
                        id,
                        self.local.completed_handovers(),
                        self.local.handover_completed_root(),
                    )?;
                    records.push(Record::new("meta", b"retained-financial-tip", tip));
                    self.financial.retire_completed_projection(id)?;
                }
                self.financial.releases.insert(id, completion);
                records.push(Record::new(
                    "meta",
                    financial_key(b"release", id),
                    raw.clone(),
                ));
            }
            Event::Continue {
                authority,
                phase,
                payment,
                rc,
            } => {
                let validated = checked.ok_or(StoreError::Integrity)?;
                let p = validated.payment.as_ref().ok_or(StoreError::Integrity)?;
                self.ledger.require_reservation_admission(
                    p.nam_candidate().ok_or(StoreError::Configuration)?,
                )?;
                let tx = *p.tx_id();
                let key = (*phase, tx, *authority);
                if Some(*authority) != self.local.authority_tag()
                    || self.financial.continuations.contains(&key)
                    || self
                        .financial
                        .dependencies
                        .get(&tx)
                        .is_none_or(|d| d.payment != *payment)
                {
                    return Err(StoreError::Integrity);
                }
                let outcome = match phase {
                    Phase::Reserve if rc.is_empty() => self.local.continue_reserve(&facts(p))?,
                    Phase::Publish => self.local.continue_publish(
                        &facts(p),
                        validated.reserve.as_ref().ok_or(StoreError::Integrity)?,
                    )?,
                    _ => return Err(StoreError::Configuration),
                };
                if !matches!(outcome, Outcome::NewIntent | Outcome::ExistingIntent) {
                    return Ok(Some(outcome));
                }
                self.financial.continuations.insert(key);
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.note_continuation(tx)?;
                }
                records.push(Record::new(
                    "meta",
                    continuation_key(*phase, tx, *authority),
                    continuation_intent(self, *phase, tx, *authority)?,
                ));
                return Ok(Some(outcome));
            }
            Event::ContinuationSigned { authority, vote } => {
                let vote = Vote::decode(vote)?;
                self.require_conditional_permission(vote.phase, vote.tx)?;
                let key = (vote.phase, vote.tx, *authority);
                if vote.signer != self.signer
                    || !self.financial.continuations.contains(&key)
                    || self.financial.votes.contains_key(&key)
                    || !self
                        .local
                        .continuation_permitted(vote.phase, vote.tx, *authority)
                {
                    return Err(StoreError::Integrity);
                }
                historical_roster(&self.ledger, Some(*authority))?
                    .verify_vote(&self.ledger.context(), &vote)?;
                let pending = PendingVote {
                    id: seq,
                    vote: vote.clone(),
                    delivered: false,
                };
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.financial.note_vote(vote.tx)?;
                    self.financial.history.retain_vote(*authority, &pending)?;
                }
                self.financial.votes.insert(key, pending.clone());
                self.financial.outbox.insert(seq, *authority);
                self.outbox.insert(seq, pending.clone());
                records.push(Record::new(
                    "outbox",
                    seq.to_be_bytes(),
                    outbox_value(&pending),
                ));
                let mut value = vec![1, 1];
                value.extend(authority.encode());
                value.extend(vote.encode());
                records.push(Record::new(
                    "meta",
                    continuation_key(vote.phase, vote.tx, *authority),
                    value,
                ));
            }
            _ => return Err(StoreError::Integrity),
        }
        Ok(None)
    }
}
/// The old blanket padding predates typed prospective owner obligations. In
/// B03 ordinary payments/administration create no future owner claim; Deposit's
/// exact branches and RequestExit's three continuations are already prepaid by
/// exit_completion_room.
/// Other optional shapes retain their older conservative padding.
fn optional_completion_padding(
    new_optional: bool,
    event: &Event,
    capacity: Capacity,
) -> Result<bool, StoreError> {
    if !new_optional {
        return Ok(false);
    }
    if !capacity.stable_slots() {
        return Ok(true);
    }
    let payment = match event {
        Event::Reserve(payment) | Event::Publish { payment, .. } => payment,
        _ => return Ok(true),
    };
    let candidate =
        cec_nam::operation::Candidate::decode(payment).map_err(|_| StoreError::Integrity)?;
    Ok(match candidate.body.kind {
        cec_nam::operation::Kind::Transfer | cec_nam::operation::Kind::DposAdmin { .. } => false,
        cec_nam::operation::Kind::DposClaim { statement } => !matches!(
            cec_nam::dpos::Statement::decode(&statement)
                .map_err(|_| StoreError::Integrity)?
                .action,
            cec_nam::dpos::Action::Deposit | cec_nam::dpos::Action::RequestExit
        ),
        _ => true,
    })
}
/// These operations terminate in ordinary notes or registry state. Their
/// Reserve/Publish dependency is already retained; none creates a future owner
/// claim, scheduled exit, automatic stake or vesting-delivery successor.
/// This is decoded DATA classification only, never proof/authority validation.
fn p3_terminal_event(event: &Event) -> Result<bool, StoreError> {
    let payment = match event {
        Event::Reserve(payment) | Event::Publish { payment, .. } => payment,
        _ => return Ok(false),
    };
    let candidate =
        cec_nam::operation::Candidate::decode(payment).map_err(|_| StoreError::Integrity)?;
    Ok(matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::Register { .. }
            | cec_nam::operation::Kind::Mint { .. }
            | cec_nam::operation::Kind::Burn { .. }
            | cec_nam::operation::Kind::Rotate { .. }
            | cec_nam::operation::Kind::Vesting { .. }
    ))
}
/// Public projection of already authenticated native payment/dependency bytes.
/// No deadline or marker can erase a protected escrow's possible resolution.
#[derive(Clone, Copy)]
struct SwapCompletionRow {
    escrow: Id,
    consumption: Id,
    funding: bool,
    retained_resolution: bool,
}
fn swap_completion_row(
    candidate: &cec_nam::operation::Candidate,
    retained: bool,
) -> Result<Option<SwapCompletionRow>, StoreError> {
    let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
        return Ok(None);
    };
    let statement =
        cec_nam::swap::Statement::decode(statement).map_err(|_| StoreError::Integrity)?;
    let funding = statement.branch == cec_nam::swap::Branch::Funding;
    Ok(Some(SwapCompletionRow {
        escrow: statement.escrow.bytes(),
        consumption: statement.consumption.bytes(),
        funding,
        retained_resolution: retained && !funding,
    }))
}
/// One future financial original per unresolved C/N. A retained exact terminal
/// original occupies that prepaid fact; competing Claim/Refund facts cannot
/// discharge a different escrow. Committed common nullifiers own final discharge.
fn swap_completion_room(
    rows: &[SwapCompletionRow],
    spent: &impl Fn(&Id) -> bool,
) -> Result<usize, StoreError> {
    let mut obligations = BTreeMap::<(Id, Id), (bool, bool)>::new();
    let mut commitments = BTreeMap::new();
    let mut nullifiers = BTreeMap::new();
    for row in rows {
        if commitments
            .insert(row.escrow, row.consumption)
            .is_some_and(|old| old != row.consumption)
            || nullifiers
                .insert(row.consumption, row.escrow)
                .is_some_and(|old| old != row.escrow)
        {
            return Err(StoreError::Integrity);
        }
        let obligation = obligations
            .entry((row.escrow, row.consumption))
            .or_default();
        obligation.0 |= row.funding;
        obligation.1 |= row.retained_resolution;
    }
    Ok(obligations
        .into_iter()
        .filter(|((_, nf), (funding, retained))| *funding && !*retained && !spent(nf))
        .count())
}
fn p5_terminal_event(event: &Event) -> Result<bool, StoreError> {
    let payment = match event {
        Event::Reserve(payment) | Event::Publish { payment, .. } => payment,
        _ => return Ok(false),
    };
    let candidate =
        cec_nam::operation::Candidate::decode(payment).map_err(|_| StoreError::Integrity)?;
    Ok(swap_completion_row(&candidate, true)?.is_some_and(|row| row.retained_resolution))
}
/// A first exact resolution occupies one existing funded escrow promise. A
/// competing resolution is another optional original, never another prepaid
/// slot. Imported and committed funding are deliberately the same debt here.
fn prepaid_swap_resolution(
    resolution: SwapCompletionRow,
    prior: &[SwapCompletionRow],
    spent: &impl Fn(&Id) -> bool,
) -> Result<bool, StoreError> {
    if !resolution.retained_resolution || spent(&resolution.consumption) {
        return Ok(false);
    }
    let before = swap_completion_room(prior, spent)?;
    let mut projected = prior.to_vec();
    projected.push(resolution);
    let after = swap_completion_room(&projected, spent)?;
    Ok(before.checked_sub(after) == Some(1))
}

/// Backpressure is separate from the immutable lifetime/future-fact envelope.
/// Retained originals, imported duties and typed prepaid completions still pass
/// through all ordinary count, byte, note, horizon and journal checks below.
fn check_fresh_optional_capacity(
    new_optional: bool,
    authored: usize,
    limit: Option<usize>,
) -> Result<(), StoreError> {
    if new_optional && limit.is_some_and(|limit| authored > limit) {
        return Err(StoreError::Busy);
    }
    Ok(())
}
fn selected_completion_padding(
    new_optional: bool,
    event: &Event,
    ledger: &Ledger,
    b04: Option<&cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity>,
) -> Result<bool, StoreError> {
    if new_optional && ledger.descriptor().dpos_b10_retained_local() {
        if let Event::Reserve(raw) | Event::Publish { payment: raw, .. } = event {
            let candidate =
                cec_nam::operation::Candidate::decode(raw).map_err(|_| StoreError::Integrity)?;
            if let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind {
                let statement = cec_nam::dpos::Statement::decode(statement)
                    .map_err(|_| StoreError::Integrity)?;
                if retained_genesis_adoption(
                    ledger,
                    &candidate.identity().map_err(|_| StoreError::Integrity)?,
                    &statement,
                )? {
                    // Its exact Active leaf and residual frontier own all future
                    // exit/carry facts. Keep this a fresh optional original.
                    return Ok(false);
                }
                if statement.action == cec_nam::dpos::Action::RequestTarget {
                    if let Some(staking) = ledger.staking() {
                        if checked_economic_eligibility(staking, &statement)? {
                            // The canonical Target already owns its full typed
                            // return, Active exit, Exit and carry/Merge future.
                            // Remove only duplicate blanket padding; it remains
                            // fresh optional work under every ordinary guard.
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }
    if let Some(padding) = retained_capture_padding(
        new_optional,
        ledger.descriptor().dpos_b10_retained_local(),
        event,
    )? {
        return Ok(padding);
    }
    if let Some(padding) = retained_move_padding(
        new_optional,
        ledger.descriptor().dpos_b10_retained_local(),
        event,
    )? {
        return Ok(padding);
    }
    // Select only from the checked ledger. Older profiles retain their exact
    // padding, even though P3 shares their unchanged B03 capacity envelope.
    if new_optional && ledger.descriptor().native_swap_admission() && p5_terminal_event(event)? {
        return Ok(false);
    }
    if new_optional && ledger.descriptor().supply_vesting_admission() && p3_terminal_event(event)? {
        return Ok(false);
    }
    profile_completion_padding(
        new_optional,
        event,
        handover_capacity(ledger),
        b04,
        ledger.descriptor().dpos_s02_candidate(),
    )
}
/// A retained Capture's full source-specific future is already priced by
/// exit_completion_room, including unknown-positive results and carry Merges.
/// It stays fresh optional work; only the old untyped padding is redundant.
fn retained_capture_padding(
    new_optional: bool,
    retained_profile: bool,
    event: &Event,
) -> Result<Option<bool>, StoreError> {
    if !new_optional || !retained_profile {
        return Ok(None);
    }
    let raw = match event {
        Event::Reserve(raw) | Event::Publish { payment: raw, .. } => raw,
        _ => return Ok(None),
    };
    let candidate =
        cec_nam::operation::Candidate::decode(raw).map_err(|_| StoreError::Integrity)?;
    if let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind {
        if cec_nam::dpos::Statement::decode(&statement)
            .map_err(|_| StoreError::Integrity)?
            .action
            == cec_nam::dpos::Action::CaptureReserve
        {
            return Ok(Some(false));
        }
    }
    Ok(None)
}
/// A structurally exact retained Move has one typed completion owner:
/// exit_completion_room reserves realization, the destination's full exit,
/// any source residual and all possible carry Merges. Unknown H/E results keep
/// the conservative branch promise until authenticated outputs replace it.
/// This DATA classifier removes only the duplicate untyped padding; the Move
/// remains fresh optional work and all proof, authority and capacity checks run.
fn retained_move_padding(
    new_optional: bool,
    retained_profile: bool,
    event: &Event,
) -> Result<Option<bool>, StoreError> {
    if !new_optional || !retained_profile {
        return Ok(None);
    }
    let raw = match event {
        Event::Reserve(raw) | Event::Publish { payment: raw, .. } => raw,
        _ => return Ok(None),
    };
    let candidate =
        cec_nam::operation::Candidate::decode(raw).map_err(|_| StoreError::Integrity)?;
    if let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind {
        let statement =
            cec_nam::dpos::Statement::decode(&statement).map_err(|_| StoreError::Integrity)?;
        if statement.action == cec_nam::dpos::Action::RequestMove
            && move_request_metadata_matches(&statement)
        {
            return Ok(Some(false));
        }
    }
    Ok(None)
}
fn profile_completion_padding(
    new_optional: bool,
    event: &Event,
    capacity: Capacity,
    b04: Option<&cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity>,
    s02_candidate: bool,
) -> Result<bool, StoreError> {
    if new_optional
        && s02_candidate
        && matches!(
            event,
            Event::ConditionalPublish {
                authority: None,
                ..
            }
        )
    {
        // Validated binds this event to an exact Transfer Reserve and a
        // FeeContribution. The contribution is a fresh authored dependency
        // with retained input locks and change leaves, and its one group
        // settlement creates no further owner claim or financial original.
        // All exact dependency and actual completion headroom checks still run.
        return Ok(false);
    }
    if new_optional && capacity == Capacity::DposB03Local && b04.is_some() {
        if let Event::Reserve(raw) | Event::Publish { payment: raw, .. } = event {
            let candidate =
                cec_nam::operation::Candidate::decode(raw).map_err(|_| StoreError::Integrity)?;
            if let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind {
                if cec_nam::dpos::Statement::decode(&statement)
                    .map_err(|_| StoreError::Integrity)?
                    .action
                    == cec_nam::dpos::Action::RequestMove
                {
                    // Exact Move branches, retained Active rights, residuals and
                    // all possible carry Merges remain in exit_completion_room.
                    return Ok(false);
                }
            }
        }
    }
    optional_completion_padding(new_optional, event, capacity)
}

impl Inner {
    fn retained_financial_raw(&self, kind: &[u8], id: Id) -> Result<Option<Vec<u8>>, StoreError> {
        if !self
            .state
            .ledger
            .descriptor()
            .dpos_b10_retained_frontier_local()
            || !self.state.financial.history.contains(kind, id)?
        {
            return Ok(None);
        }
        let raw = self
            .store
            .get("meta", &financial_key(kind, id))?
            .ok_or(StoreError::HistoryUnavailable)?;
        self.state.financial.history.check(kind, id, &raw)?;
        Ok(Some(raw))
    }
    pub(super) fn check_financial_capacity(
        &self,
        next: &State,
        records: &codec::CheckedRecords,
        event: &Event,
    ) -> Result<(), StoreError> {
        if !next.ledger.descriptor().financial_handover_enabled() {
            return Ok(());
        }
        // persist checks this prospective state before appending its financial
        // intent or emitting a signature. No accepted original is discarded or
        // immutable lifetime counter reset when fresh admission closes.
        check_fresh_optional_capacity(
            next.financial.new_optional,
            if next.ledger.descriptor().dpos_b10_lifetime_local() {
                // Imported originals keep their first allocation. A handover
                // cannot make a carried duty look like unused fresh-work room.
                next.financial.known_original_count()?
            } else {
                next.financial.authored.len()
            },
            next.ledger.descriptor().dpos_b10_unified_fresh_work_limit(),
        )?;
        if next.financial.new_optional
            && next
                .ledger
                .staking()
                .is_some_and(|s| !s.lifetime_fresh_work_allowed())
        {
            return Err(StoreError::Busy);
        }
        next.check_financial_completion_horizon()?;
        let capacity = handover_capacity(&next.ledger);
        let mut global = 0usize;
        let mut local = 0usize;
        for (tx, dependency) in &next.financial.dependencies {
            let len = dependency
                .payment
                .len()
                .checked_add(capacity_certificate_bytes(&next.ledger, capacity)? * 3 + 128)
                .ok_or(StoreError::Limit)?;
            global = global.checked_add(len).ok_or(StoreError::Limit)?;
            if next.financial.authored.contains(tx) {
                local = local.checked_add(len).ok_or(StoreError::Limit)?;
            }
        }
        if global > capacity.global_dependency_bytes()
            || local > capacity.max_origin_dependency_bytes()
            || next.financial.authored.len() > next.local.installed_local_payment_limit()
            || next.financial.dependencies.len() > capacity.max_payments()
        {
            return Err(StoreError::Busy);
        }
        if next
            .ledger
            .staking()
            .is_some_and(|s| s.config().reserve_capture())
        {
            let swap_remaining = next.swap_completion_room()?;
            let exit_remaining = next
                .exit_completion_room()?
                .checked_add(swap_remaining)
                .ok_or(StoreError::Limit)?;
            let b04 = next.local.b04_local_capacity();
            if b04.is_some() && !next.ledger.descriptor().dpos_b04_local() {
                return Err(StoreError::Integrity);
            }
            let padding =
                selected_completion_padding(next.financial.new_optional, event, &next.ledger, b04)?;
            next.check_exit_note_headroom(swap_remaining)?;
            if next.financial.new_optional || exit_remaining > 0 {
                next.local.check_financial_completion_headroom(
                    exit_remaining
                        .checked_add(if padding { P8_LOCAL_COMPLETIONS } else { 0 })
                        .ok_or(StoreError::Limit)?,
                    exit_remaining
                        .checked_add(if padding { P8_GLOBAL_COMPLETIONS } else { 0 })
                        .ok_or(StoreError::Limit)?,
                )?;
            }
            let dependency = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES
                .checked_add(capacity_certificate_bytes(&next.ledger, capacity)? * 3 + 128)
                .ok_or(StoreError::Limit)?;
            // Existing P8 continuations have a 16KiB candidate bound. Swap
            // retains the ordinary complete candidate bound; prepay its extra
            // bytes without inflating older padding or changing any limit.
            let swap_bytes = cec_nam::operation::MAX_CANDIDATE
                .checked_sub(cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES)
                .and_then(|per| per.checked_mul(swap_remaining))
                .ok_or(StoreError::Limit)?;
            check_p8_dependency_capacity_with_local_limit(
                next.financial.authored.len(),
                next.financial.dependencies.len(),
                local.checked_add(swap_bytes).ok_or(StoreError::Limit)?,
                global.checked_add(swap_bytes).ok_or(StoreError::Limit)?,
                dependency,
                padding,
                exit_remaining,
                capacity,
                next.local.installed_local_payment_limit(),
            )?;
        }
        let _ = event;
        check_selected_journal_headroom(
            &next.ledger,
            self.guard.projected_len(records)?,
            next.financial.credit,
            self.resources,
        )?;
        self.check_retained_storage(next, Some(records))?;
        Ok(())
    }
    pub(super) fn sign_continuation(
        &mut self,
        crypto: &NativeCrypto,
        phase: Phase,
        tx: Id,
        authority: AuthorityTag,
    ) -> Result<VoteOutcome, StoreError> {
        cec_ledger::history_work::before_effect().map_err(cec_ledger::LedgerError::Staking)?;
        self.check_operational_clock()?;
        if self.failed
            || self.state.integrity_halt
            || self.state.local.halted()
            || self.state.terminal_fenced()
        {
            return Ok(VoteOutcome::SafetyHalt);
        }
        self.state.require_conditional_permission(phase, tx)?;
        self.state.require_handover()?;
        if !self
            .state
            .local
            .continuation_permitted(phase, tx, authority)
        {
            return Err(StoreError::Core(cec_core::Error::CertifiedConflict));
        }
        let key = (phase, tx, authority);
        if let Some(vote) = self.state.financial.votes.get(&key) {
            let vote = vote.clone();
            self.check_operational_clock()?;
            self.check_b06_financial_authority()?;
            return Ok(VoteOutcome::Vote(vote));
        }
        if !self.state.financial.continuations.contains(&key) {
            return Err(StoreError::HistoryUnavailable);
        }
        let approved = self
            .store
            .get("meta", &continuation_key(phase, tx, authority))?
            .ok_or(StoreError::HistoryUnavailable)?;
        if approved != continuation_intent(&self.state, phase, tx, authority)? {
            self.failed = true;
            return Err(StoreError::Integrity);
        }
        #[cfg(test)]
        self.hit(crate::tests::Point::BeforeSign)?;
        self.check_operational_clock()?;
        self.check_b06_financial_authority()?;
        let vote = Vote {
            phase,
            tx,
            signer: self.state.signer,
            signature: self.key.sign(&approved[6..]).to_bytes(),
        };
        #[cfg(test)]
        self.hit(crate::tests::Point::AfterSign)?;
        self.persist(
            crypto,
            Event::ContinuationSigned {
                authority,
                vote: vote.encode(),
            },
            None,
        )?;
        #[cfg(test)]
        self.hit(crate::tests::Point::BeforeReturn)?;
        self.check_operational_clock()?;
        self.check_b06_financial_authority()?;
        Ok(VoteOutcome::Vote(
            self.state
                .financial
                .votes
                .get(&key)
                .ok_or(StoreError::Integrity)?
                .clone(),
        ))
    }
}
/// Full remaining fixed-domain reservation, independent of current optional
/// traffic. Every artifact/event is counted twice (row plus journal event), plus
/// bounded per-record/guard framing. Each transition can require two report
/// events, one manifest, one completion and one acknowledgement. The final term
/// reserves every domain candidate's Reserve/Publish/continuation completion
/// and the complete finite native block domain, without relying on a quorum count.
/// Native state size is owned by the staking codec; empty consensus/reward/H+2
/// progress consumes its reserved credit even while financial signing is paused.
// Three phase continuations per domain candidate per remaining authority,
// including the current one. Counts duplicate row/event candidate/certificate
// bytes and 64KiB checked-batch framing; this supplements the old fixed work.
fn s06_continuation_headroom(candidate: usize, transitions: usize) -> Result<u64, StoreError> {
    use cec_core::pndr_s28_capacity::DposS06Local;
    if transitions > DposS06Local::MAX_HANDOVER_TRANSITIONS as usize {
        return Err(StoreError::Limit);
    }
    let candidate = u64::try_from(candidate).map_err(|_| StoreError::Limit)?;
    let per = candidate
        .checked_mul(4)
        .and_then(|n| n.checked_add(2 * DposS06Local::MAX_HANDOVER_CERTIFICATE_BYTES as u64))
        .and_then(|n| n.checked_add(64 * 1024))
        .ok_or(StoreError::Limit)?;
    let authorities = u64::try_from(transitions)
        .map_err(|_| StoreError::Limit)?
        .checked_add(1)
        .ok_or(StoreError::Limit)?;
    (3u64)
        .checked_mul(cec_core::handover::MAX_PAYMENTS as u64)
        .and_then(|n| n.checked_mul(authorities))
        .and_then(|n| n.checked_mul(per))
        .ok_or(StoreError::Limit)
}
pub(super) fn financial_headroom(ledger: &Ledger, transitions: usize) -> Result<u64, StoreError> {
    let h = |n: usize| u64::try_from(n).map_err(|_| StoreError::Limit);
    let capacity = handover_capacity(ledger);
    let maximum = ledger
        .staking()
        .and_then(|s| s.operational_extension())
        .map_or(capacity.max_transitions(), |extension| {
            extension.max_handovers()
        });
    if transitions > maximum as usize {
        return Err(StoreError::Limit);
    }
    let report = h(capacity.max_report_bytes())?;
    let manifest = h(capacity.max_manifest_bytes())?;
    let completion = h(capacity.max_completion_bytes())?;
    let per_transition = report
        .checked_mul(4)
        .and_then(|n| n.checked_add(manifest.checked_mul(2)?))
        .and_then(|n| n.checked_add(completion.checked_mul(2)?))
        .and_then(|n| n.checked_add(64 * 1024))
        .ok_or(StoreError::Limit)?;
    let cert = h(capacity_certificate_bytes(ledger, capacity)?)?;
    let candidates = h(capacity.max_payments())?;
    let phase_work = h(capacity.global_dependency_bytes())?
        .checked_mul(16)
        .and_then(|n| {
            n.checked_add(candidates.checked_mul(cert.checked_mul(16)?.checked_add(64 * 1024)?)?)
        })
        .ok_or(StoreError::Limit)?;
    let continuation = if capacity == Capacity::DposS06Local {
        if cert > cec_core::pndr_s28_capacity::DposS06Local::MAX_HANDOVER_CERTIFICATE_BYTES as u64 {
            return Err(StoreError::Configuration);
        }
        s06_continuation_headroom(
            ledger.descriptor().limits().max_transaction_bytes,
            transitions,
        )?
    } else {
        0
    };
    let staking = ledger.staking().ok_or(StoreError::Configuration)?;
    let processed = staking
        .height()
        .saturating_add(1)
        .saturating_sub(staking.config().initial_height);
    let blocks = if ledger.descriptor().dpos_b10_retained_local() {
        // Provision only the next checked interval. This is not a lifetime
        // reserve, and neither selection nor retry renews an original's quota.
        cec_core::pndr_dpos_b10_a1_binding::interval_end(staking.height())
            .map_err(|_| StoreError::Limit)?
            .checked_sub(staking.height())
            .ok_or(StoreError::Limit)?
    } else {
        staking.lifetime_native_height().saturating_sub(processed)
    };
    // Keep all four encoded copies. The native encoder's field counts bound
    // emitted bytes more tightly than its unchanged outer parsing envelope.
    let per_native_block = h(staking
        .maximum_encoded_bytes()
        .map_err(cec_ledger::LedgerError::Staking)?)?
    .checked_add(h(cec_ledger::MAX_REGISTRY_STATE_BYTES)?)
    .and_then(|n| {
        n.checked_add(cec_ledger::NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES as u64 * 4)
    })
    .and_then(|n| n.checked_add(64 * 1024))
    .ok_or(StoreError::Limit)?;
    let native = blocks
        .checked_mul(per_native_block)
        .and_then(|n| {
            n.checked_add(if ledger.descriptor().dpos_b10_retained_local() {
                Guard::SEGMENT_SELECTION_BYTES
            } else {
                0
            })
        })
        .ok_or(StoreError::Limit)?;
    per_transition
        .checked_mul(u64::try_from(transitions).map_err(|_| StoreError::Limit)?)
        .and_then(|n| n.checked_add(native))
        .and_then(|n| n.checked_add(phase_work))
        .and_then(|n| n.checked_add(continuation))
        .and_then(|n| n.checked_add(ledger.descriptor().limits().max_checkpoint_bytes as u64 * 8))
        .and_then(|n| n.checked_add(journal_halt_headroom(ledger).ok()?))
        .ok_or(StoreError::Limit)
}
impl DurableWriter {
    /// Prepare newly received, bounded quorum dependency DATA outside private
    /// locks. Full native/proof/certificate validation still owns installation;
    /// historical receipts establish only exact reusable public prefix reads.
    fn prepare_report_accounting_history(
        &self,
        reports: &[FinancialReport],
    ) -> Result<(), StoreError> {
        let capacity = Capacity::DposB03Local;
        if reports.len() > capacity.max_slots() {
            return Err(StoreError::Limit);
        }
        let mut bytes = 0usize;
        let mut payments = BTreeMap::new();
        for report in reports {
            if report.dependencies.len() > capacity.max_payments() {
                return Err(StoreError::Limit);
            }
            for raw in &report.dependencies {
                bytes = bytes
                    .checked_add(raw.len())
                    .filter(|n| *n <= capacity.global_dependency_bytes())
                    .ok_or(StoreError::Limit)?;
                let payment = Dependency::decode(raw)?.payment;
                let tx = cec_nam::operation::Candidate::decode(&payment)
                    .and_then(|candidate| candidate.identity())
                    .map_err(|_| StoreError::Integrity)?;
                if payments
                    .insert(tx, payment.clone())
                    .is_some_and(|old| old != payment)
                {
                    return Err(StoreError::Integrity);
                }
                if payments.len() > capacity.max_payments() {
                    return Err(StoreError::Limit);
                }
            }
        }
        let extra = payments.values().map(Vec::as_slice).collect::<Vec<_>>();
        self.prepare_financial_accounting_history(&extra, None)
    }
}
impl DurableWriter {
    /// Stopped-component diagnosis only: run the real prospective admission
    /// reducer and capacity owner on a clone, without persistence or signing.
    #[cfg(feature = "local-fault-tests")]
    pub fn test_retained_claim_capacity_quote(
        &self,
        payment: &[u8],
    ) -> Result<(usize, bool, usize, Option<String>, bool), StoreError> {
        let event = Event::Reserve(payment.to_vec());
        let validated = self.prevalidate(&event)?;
        let g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        if !g.state.ledger.descriptor().dpos_b10_retained_local() {
            return Err(StoreError::Configuration);
        }
        let mut next = g.state.clone();
        let seq = g
            .guard
            .committed_seq
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let (records, _) = next.apply(&self.crypto, &event, seq, Some(&validated), None)?;
        let remaining = next.exit_completion_room()?;
        let padding = selected_completion_padding(
            next.financial.new_optional,
            &event,
            &next.ledger,
            next.local.b04_local_capacity(),
        )?;
        let local_limit = next.local.installed_local_payment_limit();
        let refusal = g
            .check_financial_capacity(&next, &records, &event)
            .err()
            .map(|e| e.to_string());
        Ok((
            remaining,
            padding,
            local_limit,
            refusal,
            next.financial.new_optional,
        ))
    }
    pub fn financial_candidate_status(
        &self,
        tx: Id,
    ) -> Result<FinancialCandidateStatus, StoreError> {
        let g = self.lock()?;
        g.state.require_handover()?;
        let projection = g.state.local.handover_projection()?;
        let settled_archived = g.state.ledger.descriptor().dpos_synthetic_candidate()
            && g.state.financial.history.settled_dependency(tx)?.is_some();
        let a8_evidence = if g.state.ledger.descriptor().dpos_b10_live_membership_local() {
            let historical_duty = Self::historical_payment_duties_locked(&g, tx)?.has_duty()
                || g.state.ledger.applied_checked(&tx)?.is_some()
                || g.payment_data(tx)?.is_some()
                || !g.store.variants("rc", &tx, 1)?.is_empty()
                || !g.store.variants("receipts", &tx, 1)?.is_empty();
            g.check_b06_financial_authority()?;
            Some(A8FinancialCandidateEvidence {
                checked_height: g.state.ledger.height(),
                checked_state_hash: g.state.ledger.state_hash(),
                historical_duty,
                settled_archived,
            })
        } else {
            None
        };
        Ok(FinancialCandidateStatus {
            payment_known: settled_archived || g.state.financial.dependencies.contains_key(&tx),
            fact_known: settled_archived || projection.facts.iter().any(|fact| fact.tx == tx),
            restriction_count: projection
                .restrictions
                .iter()
                .filter(|restriction| restriction.owner == tx)
                .count(),
            a8_evidence,
        })
    }
    /// Recheck cached/outbox delivery against the serialized signing state.
    /// A durable old vote remains evidence after a seal, but is no longer a
    /// current signing response. Both original and continuation votes must match
    /// their exact retained bytes and their own authority-specific intent.
    pub fn validate_vote_emission(&self, pending: &PendingVote) -> Result<(), StoreError> {
        let g = self.lock()?;
        g.state
            .require_conditional_permission(pending.vote.phase, pending.vote.tx)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        if g.failed
            || g.state.integrity_halt
            || g.state.local.halted()
            || g.state.terminal_fenced()
            || !g
                .state
                .vote_emission_permitted(&pending.vote, Some(pending.id))
        {
            return Err(StoreError::SigningHalted);
        }
        Ok(())
    }
    /// Recheck an exact durable response after encoding or an async handoff
    /// discarded its outbox identifier. Delivered retries still require their
    /// own current signing authority.
    pub fn validate_signed_vote_emission(&self, vote: &Vote) -> Result<(), StoreError> {
        let g = self.lock()?;
        g.state
            .require_conditional_permission(vote.phase, vote.tx)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        if g.failed
            || g.state.integrity_halt
            || g.state.local.halted()
            || g.state.terminal_fenced()
            || !g.state.vote_emission_permitted(vote, None)
        {
            return Err(StoreError::SigningHalted);
        }
        Ok(())
    }
    pub fn financial_handover_status(&self) -> Result<FinancialHandoverStatus, StoreError> {
        let g = self.lock()?;
        g.state.require_handover()?;
        let installed = g
            .state
            .financial
            .installed_root(handover_capacity(&g.state.ledger))?;
        Ok(FinancialHandoverStatus {
            lifetime_known_originals: g.state.financial.known_original_count()?,
            active_financial_dependencies: g.state.financial.dependencies.len(),
            archived_financial_dependencies: g.state.financial.archived_dependencies,
            retained_public_generation: g
                .state
                .ledger
                .staking()
                .and_then(|s| s.retained_history_generation()),
            retained_private_generation: g
                .state
                .ledger
                .descriptor()
                .dpos_b10_retained_local()
                .then_some(g.guard.segment_generation),
            effective: if g.state.local.financial_authority_suspended() {
                None
            } else {
                g.state.local.authority_tag()
            },
            financial: g.state.local.financial_authority_tag(),
            ready: g.state.local.financial_ready()
                && !g.failed
                && !g.state.local.halted()
                && !g.state.terminal_fenced()
                && (!g.state.ledger.descriptor().dpos_b10_live_membership_local()
                    || g.check_b06_financial_authority().is_ok()),
            sealed: g
                .state
                .financial
                .seals
                .keys()
                .any(|id| !g.state.financial.releases.contains_key(id)),
            installed,
            reserved_journal_bytes: g.state.financial.credit,
            max_journal_bytes: if g.state.ledger.descriptor().dpos_synthetic_candidate() {
                // Physical upper bound only. Actual admission also prices
                // completion credit, audit overlap and publication headroom.
                let (available, _, _) = retained_available(g.store.db.path())?;
                g.guard
                    .len()?
                    .checked_add(available)
                    .ok_or(StoreError::Limit)?
            } else {
                g.resources.max_journal_bytes
            },
            completed_handovers: g.state.local.completed_handovers(),
            remaining_handovers: g.state.local.remaining_handover_allowance()?,
        })
    }
    pub fn handover_transition(&self) -> Result<Transition, StoreError> {
        self.lock()?.state.financial_transition()
    }
    /// Rejoin a later authenticated target with the SAME retained private
    /// identity/history after voluntary inactivity. This never creates custody.
    pub fn join_financial_target(&self, transition: &Transition) -> Result<(), StoreError> {
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if !capacity.stable_slots() || g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        if g.state.enrollment_financial.is_some() && !g.state.enrollment_joined {
            return Err(StoreError::FastPathDisabled);
        }
        if g.state.local.pending_handover_transition() == Some(transition) {
            return Ok(());
        }
        g.persist(
            &self.crypto,
            Event::FinancialJoin(transition.encode_with_capacity(capacity)?),
            None,
        )?;
        g.check_operational_clock()
    }
    pub(super) fn import_enrollment_bootstrap(
        &self,
        admission: &EnrolledWriterAdmission,
    ) -> Result<(), StoreError> {
        let Some(source) = &admission.financial_bootstrap else {
            return Ok(());
        };
        let expected = admission.financial_receipt.ok_or(StoreError::Integrity)?;
        {
            let g = self.lock()?;
            if g.key.verifying_key().to_bytes() != admission.key
                || g.state.ledger.context() != admission.genesis.context()
                || g.state.ledger.genesis_hash() != admission.genesis.genesis_hash()
                || g.state.enrollment_financial
                    != Some((
                        expected,
                        admission
                            .verified
                            .as_ref()
                            .ok_or(StoreError::Integrity)?
                            .local
                            .handover_completed_root(),
                    ))
            {
                return Err(StoreError::Configuration);
            }
            if g.state.enrollment_joined {
                return Ok(());
            }
            if g.state.local.completed_handovers() > expected.count {
                return Err(StoreError::HistoryUnavailable);
            }
        }
        let mut cursor = source.cursor()?;
        while let Some(completion) = cursor.next()? {
            self.import_financial_history(&completion)?;
        }
        if cursor.receipt()? != expected {
            return Err(StoreError::HistoryUnavailable);
        }
        let g = self.lock()?;
        if g.state.financial.history.completed != expected.count
            || g.state.local.handover_completed_root()
                != admission
                    .verified
                    .as_ref()
                    .ok_or(StoreError::Integrity)?
                    .local
                    .handover_completed_root()
        {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    }
    /// Complete a freshly imported enrollment only AFTER ordinary current B06
    /// authority is attached. Creation/reopen retains the prefix but returns
    /// unjoined and not ready. This performs no special authority bypass.
    pub fn finish_enrollment_bootstrap(
        &self,
        admission: &EnrolledWriterAdmission,
    ) -> Result<(), StoreError> {
        let source = admission
            .financial_bootstrap
            .as_ref()
            .ok_or(StoreError::Configuration)?;
        source.fresh()?;
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        let receipt = admission.financial_receipt.ok_or(StoreError::Integrity)?;
        let root = admission
            .verified
            .as_ref()
            .ok_or(StoreError::Integrity)?
            .local
            .handover_completed_root();
        if g.key.verifying_key().to_bytes() != admission.key
            || g.state.ledger.context() != admission.genesis.context()
            || g.state.ledger.genesis_hash() != admission.genesis.genesis_hash()
            || g.state.enrollment_financial != Some((receipt, root))
        {
            return Err(StoreError::HistoryUnavailable);
        }
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if !capacity.stable_slots() || g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        g.check_b06_financial_authority()?;
        g.check_operational_clock()?;
        // A used writer keeps its original join even after later financial
        // releases. Only the unfinished first join consumes the prefix tip.
        if g.state.enrollment_joined {
            return Ok(());
        }
        if g.state.financial.history.completed != receipt.count
            || g.state.financial.history.tip != root
        {
            return Err(StoreError::HistoryUnavailable);
        }
        g.persist(
            &self.crypto,
            Event::FinancialJoin(admission.transition.encode_with_capacity(capacity)?),
            None,
        )?;
        g.check_operational_clock()
    }
    /// Catch up one complete quorum-verified financial cut for an intact unused,
    /// inactive signer. Missing private custody still fails at ordinary open;
    /// every old report and every target ACK is authenticated before learning.
    pub fn import_financial_history(&self, completion: &Completion) -> Result<(), StoreError> {
        self.prepare_report_accounting_history(&completion.manifest.reports)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        if g.failed
            || g.state.terminal_fenced()
            || !g
                .state
                .ledger
                .descriptor()
                .dpos_b10_retained_frontier_local()
        {
            return Err(StoreError::SigningHalted);
        }
        let capacity = handover_capacity(&g.state.ledger);
        let id = completion
            .manifest
            .transition()?
            .id_with_capacity(capacity)?;
        if let Some(raw) = g.retained_financial_raw(b"history", id)? {
            return if raw == completion.encode_with_capacity(capacity)? {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        g.persist(
            &self.crypto,
            Event::FinancialHistoryImport(completion.encode_with_capacity(capacity)?),
            None,
        )?;
        g.check_operational_clock()
    }
    /// Retain a completed cut as an excluded old signer, without fabricating
    /// a target installation ACK or granting fresh target signing authority.
    pub fn observe_financial_completion(&self, completion: &Completion) -> Result<(), StoreError> {
        self.prepare_report_accounting_history(&completion.manifest.reports)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if !capacity.stable_slots() || g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        let id = completion
            .manifest
            .transition()?
            .id_with_capacity(capacity)?;
        if let Some(raw) = g.retained_financial_raw(b"observe", id)? {
            return if raw == completion.encode_with_capacity(capacity)? {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        if let Some(prior) = g.state.financial.releases.get(&id) {
            return if prior == completion {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        g.persist(
            &self.crypto,
            Event::FinancialObserveCompletion(completion.encode_with_capacity(capacity)?),
            None,
        )?;
        g.check_operational_clock()
    }
    pub fn seal_financial(&self, transition: &Transition) -> Result<FinancialReport, StoreError> {
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        // Current B06 authority owns the irreversible seal/install/release too,
        // not only the later report or ACK signature. Other profiles are unchanged.
        g.check_b06_financial_authority()?;
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        let pending = g.state.financial.pending_transition()?;
        if (capacity == Capacity::DposS06Local || capacity.stable_slots())
            && [pending, g.state.local.pending_handover_transition()]
                .into_iter()
                .flatten()
                .any(|pinned| pinned != transition)
        {
            // A cached report is historical data, not authority to select a
            // different cut while the original transition is unfinished.
            return Err(StoreError::Integrity);
        }
        let id = transition.id_with_capacity(capacity)?;
        if let Some(raw) = g.retained_financial_raw(b"report", id)? {
            let report = FinancialReport::decode_with_capacity(&raw, capacity)?;
            if report.transition != *transition || report.signer != g.state.signer {
                return Err(StoreError::Integrity);
            }
            g.check_operational_clock()?;
            g.check_b06_financial_authority()?;
            return Ok(report);
        }
        if let Some(report) = g.state.financial.reports.get(&id) {
            let report = report.clone();
            g.check_operational_clock()?;
            g.check_b06_financial_authority()?;
            return Ok(report);
        }
        if (g.state.ledger.descriptor().dpos_b06_local()
            || g.state.ledger.descriptor().dpos_b04_local()
            || g.state
                .ledger
                .descriptor()
                .dpos_b10_retained_frontier_local())
            && g.state.financial_transition()? != *transition
        {
            // Select only the owning native/financial chronology or its
            // already pinned unfinished cut.
            return Err(StoreError::Integrity);
        }
        if !g.state.financial.seals.contains_key(&id) {
            if Some(transition.old.tag) != g.state.local.financial_authority_tag() {
                return Err(StoreError::Configuration);
            }
            let (old, target) = g.state.transition_rosters(transition)?;
            let cut = g
                .guard
                .committed_seq
                .checked_add(1)
                .ok_or(StoreError::Limit)?;
            let mut local = g.state.local.clone();
            if g.state
                .ledger
                .descriptor()
                .dpos_b10_retained_frontier_local()
            {
                local.owner_assert_historical_roster(&old)?;
                local.owner_assert_historical_roster(&target)?;
            }
            let projection =
                local.seal_handover_with_capacity(transition, g.state.signer, cut, capacity)?;
            let dependencies = g.state.projection_dependencies(&projection)?;
            let report = FinancialReport {
                transition: transition.clone(),
                signer: g.state.signer,
                cut,
                projection,
                dependencies,
                signature: [0; 64],
            };
            g.persist(
                &self.crypto,
                Event::FinancialSeal(report.encode_with_capacity(capacity)?),
                None,
            )?;
        }
        let raw = g
            .store
            .get("meta", &financial_key(b"seal", id))?
            .ok_or(StoreError::HistoryUnavailable)?;
        let mut report = FinancialReport::decode_with_capacity(&raw, capacity)?;
        if g.state.financial.seals.get(&id) != Some(&report) {
            g.failed = true;
            return Err(StoreError::Integrity);
        }
        let statement = report.statement_with_capacity(capacity)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        cec_ledger::history_work::before_effect().map_err(cec_ledger::LedgerError::Staking)?;
        report.signature = g.key.sign(&statement).to_bytes();
        g.persist(
            &self.crypto,
            Event::FinancialReport(report.encode_with_capacity(capacity)?),
            None,
        )?;
        #[cfg(test)]
        g.hit(crate::tests::Point::BeforeReturn)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        Ok(report)
    }
    pub fn install_financial(&self, manifest: &Manifest) -> Result<InstallAck, StoreError> {
        self.prepare_report_accounting_history(&manifest.reports)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        // Current B06 authority owns the irreversible seal/install/release too,
        // not only the later report or ACK signature. Other profiles are unchanged.
        g.check_b06_financial_authority()?;
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        let transition = manifest.transition()?;
        if !transition.target.contains_signer(g.state.signer) {
            return Err(StoreError::Configuration);
        }
        let id = transition.id_with_capacity(capacity)?;
        if let Some(raw) = g.retained_financial_raw(b"install", id)? {
            if raw != manifest.encode_with_capacity(capacity)? {
                return Err(StoreError::Integrity);
            }
            // An incomplete current install resumes its normal protected import
            // before ACK. A historical complete install returns only its exact ACK.
            if let Some(raw) = g.retained_financial_raw(b"ack", id)? {
                let ack = InstallAck::decode_with_capacity(&raw, capacity)?;
                if ack.transition != *transition || ack.signer != g.state.signer {
                    return Err(StoreError::Integrity);
                }
                g.check_operational_clock()?;
                g.check_b06_financial_authority()?;
                return Ok(ack);
            }
        }
        if let Some(prior) = g.state.financial.installs.get(&id) {
            if prior != manifest {
                return Err(StoreError::Integrity);
            }
        } else {
            g.persist(
                &self.crypto,
                Event::FinancialInstall(manifest.encode_with_capacity(capacity)?),
                None,
            )?;
        }
        if g.state.ledger.descriptor().dpos_s06_local()
            || g.state.ledger.descriptor().dpos_authority_continuity()
            || g.state.ledger.descriptor().swaps_enabled()
        {
            // Append new typed knowledge events instead of changing the bytes
            // produced by replay of historical FinancialInstall events. An
            // interrupted install resumes these exact imports before its ACK.
            for report in &manifest.reports {
                for raw in &report.dependencies {
                    let dependency = Dependency::decode(raw)?;
                    if !matches!(
                        cec_nam::operation::Candidate::decode(&dependency.payment)
                            .map_err(|_| StoreError::Integrity)?
                            .body
                            .kind,
                        cec_nam::operation::Kind::Transfer
                            | cec_nam::operation::Kind::DposClaim { .. }
                            | cec_nam::operation::Kind::Swap { .. }
                    ) {
                        continue; // Other controls keep their existing H01 handling.
                    }
                    let Some(rc) = dependency.certificates.get(&Phase::Reserve) else {
                        continue;
                    };
                    let roster = certificate_roster(&g.state.ledger, rc)?;
                    let cert = Certificate::decode(rc, &roster)?;
                    let tx = g
                        .state
                        .ledger
                        .descriptor()
                        .payment_id(&dependency.payment)?;
                    // A contribution's Reserve evidence belongs to its target.
                    if cert.tx_id() != tx {
                        continue;
                    }
                    let event = Event::LearnReservation {
                        payment: dependency.payment,
                        rc: rc.clone(),
                    };
                    let validated = Validated::new(&g.state.ledger, &self.crypto, &event)?;
                    g.retain_reservation(&self.crypto, event, validated)?;
                }
            }
        }
        if let Some(ack) = g.state.financial.acks.get(&id) {
            let ack = ack.clone();
            g.check_operational_clock()?;
            g.check_b06_financial_authority()?;
            return Ok(ack);
        }
        let raw = g
            .store
            .get("meta", &financial_key(b"install", id))?
            .ok_or(StoreError::HistoryUnavailable)?;
        if raw != manifest.encode_with_capacity(capacity)? {
            g.failed = true;
            return Err(StoreError::Integrity);
        }
        let mut ack = InstallAck {
            transition: transition.clone(),
            manifest_root: manifest.root_with_capacity(capacity)?,
            signer: g.state.signer,
            signature: [0; 64],
        };
        let statement = ack.statement_with_capacity(capacity)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        cec_ledger::history_work::before_effect().map_err(cec_ledger::LedgerError::Staking)?;
        ack.signature = g.key.sign(&statement).to_bytes();
        g.persist(
            &self.crypto,
            Event::FinancialAck(ack.encode_with_capacity(capacity)?),
            None,
        )?;
        #[cfg(test)]
        g.hit(crate::tests::Point::BeforeReturn)?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        Ok(ack)
    }
    pub fn release_financial(&self, completion: &Completion) -> Result<(), StoreError> {
        self.prepare_report_accounting_history(&completion.manifest.reports)?;
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        // Current B06 authority owns the irreversible seal/install/release too,
        // not only the later report or ACK signature. Other profiles are unchanged.
        g.check_b06_financial_authority()?;
        let capacity = handover_capacity(&g.state.ledger);
        g.state.require_handover()?;
        if g.failed || g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        let id = completion
            .manifest
            .transition()?
            .id_with_capacity(capacity)?;
        if let Some(raw) = g.retained_financial_raw(b"release", id)? {
            let matches = raw == completion.encode_with_capacity(capacity)?;
            g.check_operational_clock()?;
            g.check_b06_financial_authority()?;
            return if matches {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        if let Some(prior) = g.state.financial.releases.get(&id) {
            let matches = prior == completion;
            g.check_operational_clock()?;
            g.check_b06_financial_authority()?;
            return if matches {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        g.persist(
            &self.crypto,
            Event::FinancialRelease(completion.encode_with_capacity(capacity)?),
            None,
        )?;
        g.check_operational_clock()?;
        g.check_b06_financial_authority()?;
        Ok(())
    }
    pub fn continue_financial(
        &self,
        phase: Phase,
        payment: &[u8],
        rc: Option<&[u8]>,
    ) -> Result<VoteOutcome, StoreError> {
        self.continue_financial_in_authority(phase, payment, rc, None)
    }

    pub fn continue_reserved_publish(
        &self,
        payment: &[u8],
        rc: &[u8],
        selected: ImportedReservation,
    ) -> Result<VoteOutcome, StoreError> {
        if selected.dependency != codec::digest(b"CEC-A8-CARRIED-RESERVATION-v1\0", &[payment, rc])
        {
            return Err(StoreError::Core(cec_core::Error::RecoveryGuarded));
        }
        self.continue_financial_in_authority(Phase::Publish, payment, Some(rc), Some(selected))
    }

    fn continue_financial_in_authority(
        &self,
        phase: Phase,
        payment: &[u8],
        rc: Option<&[u8]>,
        selected: Option<ImportedReservation>,
    ) -> Result<VoteOutcome, StoreError> {
        let authority = {
            let g = self.lock()?;
            g.check_operational_clock()?;
            g.state.require_handover()?;
            g.state
                .local
                .authority_tag()
                .ok_or(StoreError::Configuration)?
        };
        if selected.is_some_and(|selected| selected.authority != authority) {
            return Err(StoreError::FastPathDisabled);
        }
        self.check_request_size(payment.len(), rc.map_or(0, |b| b.len()))?;
        let event = Event::Continue {
            authority,
            phase,
            payment: payment.to_vec(),
            rc: rc.unwrap_or_default().to_vec(),
        };
        let validated = self.prevalidate(&event)?;
        let p = validated.payment.as_ref().ok_or(StoreError::Integrity)?;
        let tx = *p.tx_id();
        let mut g = self.lock()?;
        g.check_operational_clock()?;
        if g.state.ledger.descriptor().dpos_b10_live_membership_local() {
            g.check_b06_financial_authority()?;
        }
        if selected.is_some_and(|selected| {
            !g.state.ledger.descriptor().dpos_b10_live_membership_local()
                || g.state.ledger.context() != selected.context
                || g.state.local.authority_tag() != Some(selected.authority)
                || g.state.financial.history.latest != Some(selected.handover)
        }) {
            return Err(StoreError::FastPathDisabled);
        }
        validated.check_current(&g.state.ledger, &event)?;
        g.state
            .ledger
            .require_reservation_admission(p.nam_candidate().ok_or(StoreError::Configuration)?)?;
        if g.state.ledger.descriptor().dpos_synthetic_candidate()
            && g.state.ledger.applied_checked(&tx)?.is_some()
        {
            return Ok(VoteOutcome::AlreadyCheckpointed);
        }
        if !g
            .state
            .financial
            .continuations
            .contains(&(phase, tx, authority))
        {
            let result = g
                .persist(&self.crypto, event, Some(&validated))?
                .ok_or(StoreError::Integrity)?;
            if result == Outcome::AlreadyCheckpointed {
                return Ok(VoteOutcome::AlreadyCheckpointed);
            }
            if result == Outcome::SafetyHalt {
                return Ok(VoteOutcome::SafetyHalt);
            }
        }
        g.sign_continuation(&self.crypto, phase, tx, authority)
    }

    /// Select the exact reservation carried into the current installed cut.
    /// A valid alternative certificate, a post-cut learned certificate, or a
    /// payment that lacks the private completed handover does not select this route.
    pub fn select_imported_reservation(
        &self,
        payment: &[u8],
        rc: &[u8],
    ) -> Result<ImportedReservation, StoreError> {
        self.check_request_size(payment.len(), rc.len())?;
        let (authority, context, id, manifest) = {
            let g = self.lock()?;
            let ledger = &g.state.ledger;
            if !ledger.descriptor().dpos_b10_live_membership_local() {
                return Err(StoreError::FastPathDisabled);
            }
            let tx = ledger.descriptor().payment_id(payment)?;
            if ledger.applied_checked(&tx)?.is_some() {
                return Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed));
            }
            g.check_b06_financial_authority()?;
            let authority = g
                .state
                .local
                .financial_authority_tag()
                .ok_or(StoreError::Configuration)?;
            if !g.state.local.financial_ready()
                || Some(authority) != g.state.local.authority_tag()
                || !g.state.financial.history.imported(&tx)
                || g.store.get("rc", &keyed_variant(tx, rc))?.as_deref() != Some(rc)
            {
                return Err(StoreError::Core(cec_core::Error::RecoveryGuarded));
            }
            let original =
                Certificate::authority_tag_from_bytes(rc)?.ok_or(StoreError::Configuration)?;
            if original.effective_height >= authority.effective_height {
                return Err(StoreError::Core(cec_core::Error::InvalidCertificate));
            }
            let id = g
                .state
                .financial
                .history
                .latest
                .ok_or(StoreError::HistoryUnavailable)?;
            let manifest = g
                .retained_financial_raw(b"install", id)?
                .ok_or(StoreError::HistoryUnavailable)?;
            (authority, ledger.context(), id, manifest)
        };
        let capacity = Capacity::DposB03Local;
        let manifest = Manifest::decode_with_capacity(&manifest, capacity)?;
        let transition = manifest.transition()?;
        if transition.id_with_capacity(capacity)? != id || transition.target.tag != authority {
            return Err(StoreError::Integrity);
        }
        for raw in manifest
            .reports
            .iter()
            .flat_map(|report| &report.dependencies)
        {
            let dependency = Dependency::decode(raw)?;
            if dependency.payment == payment
                && dependency
                    .certificates
                    .get(&Phase::Reserve)
                    .map(Vec::as_slice)
                    == Some(rc)
            {
                return Ok(ImportedReservation {
                    authority,
                    context,
                    handover: id,
                    dependency: codec::digest(b"CEC-A8-CARRIED-RESERVATION-v1\0", &[payment, rc]),
                });
            }
        }
        Err(StoreError::Core(cec_core::Error::RecoveryGuarded))
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    fn manifest(old_height: u64, target_height: u64) -> Manifest {
        let keys = (1..=4)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .map(|key| (key.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let old = Roster::from_weighted_keys(&members, old_height, [old_height as u8; 32]).unwrap();
        let target =
            Roster::from_weighted_keys(&members, target_height, [target_height as u8; 32]).unwrap();
        let transition = Transition::new(
            cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            &old,
            &target,
            [4; 32],
        )
        .unwrap();
        let reports = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| {
                let mut report = FinancialReport {
                    transition: transition.clone(),
                    signer: signer as u32,
                    cut: 1,
                    projection: Default::default(),
                    dependencies: vec![],
                    signature: [0; 64],
                };
                report.signature = key.sign(&report.statement().unwrap()).to_bytes();
                report
            })
            .collect();
        Manifest::new(reports, &old, &target).unwrap()
    }

    #[test]
    fn p5_installed_status_follows_target_height_not_hash_order() {
        let early = manifest(1, 242);
        let late = manifest(242, 482);
        let expected = late.root().unwrap();
        let mut state = FinancialState::default();
        assert_eq!(state.installed_root(Capacity::Legacy).unwrap(), None);
        // Transition IDs are hashes, with no chronological ordering guarantee.
        state.installs.insert([255; 32], early);
        state.installs.insert([0; 32], late);
        assert_eq!(
            state.installed_root(Capacity::Legacy).unwrap(),
            Some(expected)
        );
    }
}

/// A handover imports owner-proof-checked dependencies without granting them
/// economic authority. Only accepted realizations, or the exact canonical
/// current result vector, may trade prepaid target work for their successors.
/// Unknown/invalid dependencies remain retained and count toward byte/row caps;
/// excluding them here preserves the original target's worst-case promises.
#[cfg(test)]
fn target_completion_statements(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    canonical_outputs: &impl Fn(&cec_nam::dpos::Metadata) -> Option<Vec<cec_nam::dpos::Metadata>>,
    canonical_request: &impl Fn(&cec_nam::dpos::Statement) -> bool,
) -> Vec<(Id, cec_nam::dpos::Statement)> {
    target_completion_statements_with_genesis(
        statements,
        is_applied,
        &|_, input| canonical_outputs(input),
        &|_, statement| canonical_request(statement),
        false,
    )
}
fn target_completion_statements_with_genesis(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    canonical_outputs: &impl Fn(&Id, &cec_nam::dpos::Metadata) -> Option<Vec<cec_nam::dpos::Metadata>>,
    canonical_request: &impl Fn(&Id, &cec_nam::dpos::Statement) -> bool,
    retained_genesis: bool,
) -> Vec<(Id, cec_nam::dpos::Statement)> {
    use cec_nam::dpos::Action;
    statements
        .iter()
        .filter(|(tx, s)| {
            if is_applied(tx) {
                return true;
            }
            let outputs = || s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>();
            if matches!(
                s.action,
                Action::RealizeReserve
                    | Action::RequestReserve
                    | Action::RealizeEntry
                    | Action::RefundEntry
            ) {
                return canonical_request(tx, s);
            }
            if matches!(s.action, Action::RealizeTarget | Action::RealizeMove) {
                return s.inputs.len() == 1
                    && canonical_outputs(tx, &s.inputs[0])
                        .is_some_and(|expected| expected == outputs());
            }
            // The target Exit branch reuses these ordinary continuations.
            // Imported owner proofs cannot establish maturity, a frozen result
            // or carry accounting; unresolved facts must pass the accountant.
            if matches!(
                s.action,
                Action::RealizeExit | Action::Settle | Action::Redeem | Action::Merge
            ) {
                return canonical_request(tx, s);
            }
            // An optional move is a fresh promise even when its source already
            // has protected lineage. Unknown imported intent cannot erase it.
            if s.action == Action::RequestMove {
                return true;
            }
            let entry_lineage = s.inputs.iter().flat_map(|m| &m.exposures).any(|history| {
                statements.iter().any(|(_, prior)| {
                    prior.action == Action::RealizeEntry
                        && prior
                            .outputs
                            .iter()
                            .flat_map(|(_, m)| &m.exposures)
                            .any(|original| original.history == history.history)
                })
            });
            let genesis_lineage = retained_genesis
                && s.inputs.iter().flat_map(|m| &m.exposures).any(|history| {
                    statements.iter().any(|(_, prior)| {
                        prior.action == Action::Adopt
                            && prior.commission_selection.is_none()
                            && prior.entitlement == history.history
                    })
                });
            if (entry_lineage || genesis_lineage)
                && matches!(s.action, Action::RequestExit | Action::RequestTarget)
            {
                return canonical_request(tx, s);
            }
            if !s
                .inputs
                .iter()
                .any(|m| m.target_lineage != [0; 32] || m.move_lineage != [0; 32])
            {
                return true;
            }
            match s.action {
                Action::Split => {
                    s.inputs.len() == 1
                        && s.outputs.len() == 2
                        && cec_nam::dpos::split_metadata(&s.inputs[0], s.outputs[0].1.units)
                            .is_ok_and(|expected| expected == outputs())
                }
                // This operation has no maintained economic implementation.
                Action::AttachSelectedHistory => false,
                Action::RequestExit | Action::RequestTarget => canonical_request(tx, s),
                _ => true,
            }
        })
        .cloned()
        .collect()
}

// The same prospective calculation owns count and byte admission. Completed
// facts use their prepaid room, while all later optional traffic preserves it.
// Pure projections of the same retained, verified writer dependencies. Callers
// supply current inclusion, spend and local-intent facts; no new state is stored.
#[cfg(test)]
fn exit_completion_room(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
) -> Result<usize, StoreError> {
    exit_completion_room_with_targets(statements, is_applied, &|_| None)
}
#[cfg(test)]
fn exit_completion_room_with_targets(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    target_branches: &impl Fn(Id) -> Option<(bool, bool)>,
) -> Result<usize, StoreError> {
    exit_completion_room_with_reserves(statements, is_applied, target_branches, &|_, _| None)
}
/// Pure local shape check for a move replacing an already protected Active
/// branch. Owner proof alone cannot select arbitrary replacement metadata.
fn move_request_metadata_matches(s: &cec_nam::dpos::Statement) -> bool {
    use cec_nam::dpos::{Class, Units};
    let Some(input) = s.inputs.first().filter(|_| s.inputs.len() == 1) else {
        return false;
    };
    let Some((_, pending)) = s.outputs.last() else {
        return false;
    };
    let Some(nf) = s.nullifiers.first() else {
        return false;
    };
    if input.class != Class::Active
        || input.role != cec_nam::genesis_partition::Role::Delegation
        || s.move_destination
            .is_none_or(|pool| pool == input.pool || pool == [0; 32])
        || pending.units == Units::ZERO
        || pending.units > input.units
    {
        return false;
    }
    let mut expected = if pending.units == input.units {
        vec![input.clone()]
    } else {
        let Ok(units) = input.units.checked_sub(pending.units) else {
            return false;
        };
        let Ok(split) = cec_nam::dpos::split_metadata(input, units) else {
            return false;
        };
        split
    };
    let reserved = expected.last_mut().unwrap();
    reserved.class = Class::MoveReserved;
    reserved.reservation = nf.bytes();
    if expected.len() == 2 && expected[0].target_lineage == [0; 32] {
        expected[0].target_lineage = nf.bytes();
    }
    expected == s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>()
}

/// One original nullifier owns all competing request policies. Inclusion wins;
/// unresolved alternatives retain the largest finite completion shape.
fn selected_exit_requests<'a>(
    statements: &'a [(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
) -> Result<BTreeMap<Id, (&'a Id, &'a cec_nam::dpos::Statement)>, StoreError> {
    use cec_nam::dpos::{Action, Class};
    let weight = |s: &cec_nam::dpos::Statement| match s.action {
        Action::RequestTarget => 8,
        Action::RequestMove => {
            7 + 5 * s
                .outputs
                .iter()
                .filter(|(_, m)| m.class == Class::Active)
                .count()
        }
        _ => 3,
    };
    let mut selected = BTreeMap::new();
    for (tx, request) in statements {
        if !matches!(
            request.action,
            Action::RequestExit
                | Action::RequestTarget
                | Action::RequestReserve
                | Action::RequestMove
        ) {
            continue;
        }
        let nf = request
            .nullifiers
            .first()
            .ok_or(StoreError::Integrity)?
            .bytes();
        let replace =
            selected
                .get(&nf)
                .is_none_or(|(prior_tx, prior): &(&Id, &cec_nam::dpos::Statement)| {
                    !is_applied(prior_tx) && (is_applied(tx) || weight(request) > weight(prior))
                });
        if replace {
            selected.insert(nf, (tx, request));
        }
    }
    Ok(selected)
}

/// Captures prepay their entire non-voting asset lifecycle before the result is
/// known. Only the authenticated EMPTY result removes it; a positive result
/// trades its exact materialization and request for the shared exit chain.
#[cfg(test)]
fn exit_completion_room_with_reserves(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    target_branches: &impl Fn(Id) -> Option<(bool, bool)>,
    captured: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<(Id, Option<cec_nam::dpos::Metadata>)>,
) -> Result<usize, StoreError> {
    exit_completion_room_with_moves(
        statements,
        is_applied,
        target_branches,
        captured,
        &|_, _| None,
    )
}
#[cfg(test)]
fn exit_completion_room_with_moves(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    target_branches: &impl Fn(Id) -> Option<(bool, bool)>,
    captured: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<(Id, Option<cec_nam::dpos::Metadata>)>,
    moved: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<Vec<cec_nam::dpos::Metadata>>,
) -> Result<usize, StoreError> {
    exit_completion_room_with_entries(
        statements,
        is_applied,
        target_branches,
        captured,
        moved,
        &|_, _| None,
    )
}
#[cfg(test)]
fn exit_completion_room_with_entries(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    target_branches: &impl Fn(Id) -> Option<(bool, bool)>,
    captured: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<(Id, Option<cec_nam::dpos::Metadata>)>,
    moved: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<Vec<cec_nam::dpos::Metadata>>,
    entered: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<Vec<cec_nam::dpos::Metadata>>,
) -> Result<usize, StoreError> {
    exit_completion_room_with_genesis(
        statements,
        is_applied,
        target_branches,
        captured,
        moved,
        entered,
        &[],
    )
}
fn exit_completion_room_with_genesis(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    target_branches: &impl Fn(Id) -> Option<(bool, bool)>,
    captured: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<(Id, Option<cec_nam::dpos::Metadata>)>,
    moved: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<Vec<cec_nam::dpos::Metadata>>,
    entered: &impl Fn(&Id, &cec_nam::dpos::Statement) -> Option<Vec<cec_nam::dpos::Metadata>>,
    genesis_roots: &[(Id, cec_nam::dpos::Metadata)],
) -> Result<usize, StoreError> {
    use cec_nam::dpos::{Action, Class};
    let mut used = BTreeSet::new();
    let mut remaining = 0usize;
    let mut carries = BTreeMap::new();
    let mut mature = BTreeMap::<Id, usize>::new();
    // A funded source reserves realization, a full Active exit, residual refund
    // and both possible carry branches before its E-price is known. Only the
    // authenticated result or an exact retained successor trades that promise.
    let mut deposits = BTreeMap::new();
    for (tx, deposit) in statements {
        if deposit.action == Action::Deposit
            && deposits
                .get(&deposit.entitlement)
                .is_none_or(|(prior, _)| !is_applied(prior) && is_applied(tx))
        {
            deposits.insert(deposit.entitlement, (*tx, deposit));
        }
    }
    for (tx, deposit) in deposits.values() {
        let pending = &deposit.outputs.first().ok_or(StoreError::Integrity)?.1;
        let realization = statements.iter().find(|(_, candidate)| {
            candidate.action == Action::RealizeEntry
                && candidate.inputs == vec![pending.clone()]
                && exit_predecessor_retained(candidate, statements, is_applied)
        });
        if let Some((_, realized)) = realization {
            if let Some((_, residual)) = realized
                .outputs
                .iter()
                .find(|(_, m)| m.class == Class::EntryResidual)
            {
                let refund = statements.iter().find(|(_, candidate)| {
                    candidate.action == Action::RefundEntry
                        && candidate.inputs == vec![residual.clone()]
                        && exit_predecessor_retained(candidate, statements, is_applied)
                });
                if let Some((_, refunded)) = refund {
                    let output = &refunded.outputs.first().ok_or(StoreError::Integrity)?.1;
                    *mature
                        .entry(output.identity().map_err(|_| StoreError::Integrity)?)
                        .or_default() += 1;
                } else {
                    remaining = remaining.checked_add(1).ok_or(StoreError::Limit)?;
                }
                *carries
                    .entry((residual.pool, residual.role as u8))
                    .or_insert(0usize) += 1;
            }
            // Realized Active leaves and every exact transformation are counted
            // in the shared frontier below, alongside target/move rights.
        } else {
            let outputs = entered(tx, deposit);
            let active = outputs
                .as_ref()
                .is_none_or(|out| out.iter().any(|m| m.class == Class::Active));
            let residual = outputs
                .as_ref()
                .is_none_or(|out| out.iter().any(|m| m.class == Class::EntryResidual));
            remaining = remaining
                .checked_add(1 + usize::from(active) * 4 + usize::from(residual))
                .ok_or(StoreError::Limit)?;
            *carries
                .entry((pending.pool, pending.role as u8))
                .or_insert(0usize) += usize::from(active) + usize::from(residual);
        }
    }
    let mut sources = BTreeMap::new();
    for (tx, capture) in statements {
        if capture.action == Action::CaptureReserve
            && sources
                .get(&capture.entitlement)
                .is_none_or(|(prior, _)| !is_applied(prior) && is_applied(tx))
        {
            sources.insert(capture.entitlement, (*tx, capture));
        }
    }
    for (tx, capture) in sources.values() {
        let selection = capture.reserve_selection.ok_or(StoreError::Integrity)?;
        let result = captured(tx, capture);
        // None means unknown, while Some((_, None)) is authenticated EMPTY.
        if result
            .as_ref()
            .is_some_and(|(_, metadata)| metadata.is_none())
        {
            continue;
        }
        let realization = result.as_ref().and_then(|(identity, expected)| {
            statements.iter().find(|(_, s)| {
                s.action == Action::RealizeReserve
                    && s.entitlement == *identity
                    && s.binding == capture.binding
                    && s.profile == capture.profile
                    && s.nam_context == capture.nam_context
                    && s.genesis_owner == capture.genesis_owner
                    && s.outputs.len() == 1
                    && Some(&s.outputs[0].1) == expected.as_ref()
            })
        });
        if let Some((_, realized)) = realization {
            if statements.iter().any(|(_, request)| {
                request.action == Action::RequestReserve
                    && exit_predecessor_retained(request, statements, is_applied)
                    && request.inputs == vec![realized.outputs[0].1.clone()]
            }) {
                // The request loop below owns its three remaining transitions
                // and the eventual carry, exactly once.
                continue;
            }
        }
        remaining = remaining
            .checked_add(if realization.is_some() { 4 } else { 5 })
            .ok_or(StoreError::Limit)?;
        *carries
            .entry((
                selection.pool,
                cec_nam::genesis_partition::Role::SelfBond as u8,
            ))
            .or_insert(0usize) += 1;
    }
    // Competing policies on one private source are alternatives, never
    // independent assets. Prefer its accepted instruction; until then prepay
    // the more expensive target shape independently of hash/map order.
    let selected = selected_exit_requests(statements, is_applied)?;
    let mut ambiguous_move_sources = BTreeSet::new();
    for (nf, (tx, _)) in &selected {
        if is_applied(tx) {
            continue;
        }
        let destinations = statements
            .iter()
            .filter(|(_, s)| {
                s.action == Action::RequestMove
                    && s.nullifiers
                        .first()
                        .is_some_and(|input| input.bytes() == *nf)
            })
            .map(|(_, s)| s.move_destination.ok_or(StoreError::Integrity))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if destinations.len() > 1 {
            ambiguous_move_sources.insert(*nf);
        }
    }
    // A still-unknown destination is one alternative carry, not one carry per
    // candidate. Its arbitrary selected pool must not hide a Merge with an
    // existing carry. Reserve its at-most-one Merge directly until an applied
    // request selects the policy; mere proof/import knowledge cannot release it.
    remaining = remaining
        .checked_add(ambiguous_move_sources.len())
        .ok_or(StoreError::Limit)?;
    for (request_tx, request) in selected.values() {
        let pending = &request.outputs.last().ok_or(StoreError::Integrity)?.1;
        let key = (pending.pool, pending.role as u8);
        let mut predecessor = *request;
        let actions: &[Action];
        if matches!(request.action, Action::RequestTarget | Action::RequestMove) {
            let moving = request.action == Action::RequestMove;
            let realization = statements.iter().find(|(_, s)| {
                s.action
                    == if moving {
                        Action::RealizeMove
                    } else {
                        Action::RealizeTarget
                    }
                    && s.inputs.len() == 1
                    && s.inputs[0] == *pending
                    && !used.contains(&s.nullifiers[0].bytes())
                    && exit_predecessor_retained(s, statements, is_applied)
            });
            if let Some((_, realized)) = realization {
                used.insert(realized.nullifiers[0].bytes());
                // Actual returned Active leaves and their later transformations
                // are counted below. An authenticated no-exit shape has no
                // Settle/Redeem or carry promise, but still occupied its return.
                if !realized
                    .outputs
                    .iter()
                    .any(|(_, m)| m.class == cec_nam::dpos::Class::Exit)
                {
                    continue;
                }
                predecessor = realized;
                remaining = remaining.checked_add(2).ok_or(StoreError::Limit)?;
                let exit = realized
                    .outputs
                    .iter()
                    .find(|(_, m)| m.class == Class::Exit)
                    .ok_or(StoreError::Integrity)?;
                *carries
                    .entry((exit.1.pool, exit.1.role as u8))
                    .or_insert(0usize) += 1;
                actions = &[Action::Settle, Action::Redeem];
            } else if moving {
                // Only the exact accepted request/result can remove an absent
                // residual or select NO_MOVE's productive source return.
                if let Some(outputs) = moved(request_tx, request) {
                    remaining = remaining.checked_add(1).ok_or(StoreError::Limit)?;
                    for metadata in outputs {
                        let future = match metadata.class {
                            Class::Active => 4,
                            Class::Exit => 2,
                            _ => return Err(StoreError::Integrity),
                        };
                        remaining = remaining.checked_add(future).ok_or(StoreError::Limit)?;
                        *carries
                            .entry((metadata.pool, metadata.role as u8))
                            .or_insert(0usize) += 1;
                    }
                } else {
                    remaining = remaining.checked_add(7).ok_or(StoreError::Limit)?;
                    *carries.entry(key).or_insert(0usize) += 1;
                    let destination = request.move_destination.ok_or(StoreError::Integrity)?;
                    if !ambiguous_move_sources.contains(&request.nullifiers[0].bytes()) {
                        *carries
                            .entry((destination, pending.role as u8))
                            .or_insert(0usize) += 1;
                    }
                }
                continue;
            } else {
                let (active, exit) = target_branches(pending.reservation).unwrap_or((true, true));
                remaining = remaining
                    .checked_add(1 + usize::from(active) * 4 + usize::from(exit) * 2)
                    .ok_or(StoreError::Limit)?;
                *carries.entry(key).or_insert(0usize) += usize::from(active) + usize::from(exit);
                continue;
            }
        } else {
            remaining = remaining.checked_add(3).ok_or(StoreError::Limit)?;
            *carries.entry(key).or_insert(0usize) += 1;
            actions = &[Action::RealizeExit, Action::Settle, Action::Redeem];
        }
        for &action in actions {
            let Some((_, successor)) = statements.iter().find(|(_, s)| {
                s.action == action
                    && s.inputs.len() == 1
                    && predecessor.outputs.iter().any(|(_, m)| *m == s.inputs[0])
                    && !used.contains(&s.nullifiers[0].bytes())
                    && exit_predecessor_retained(s, statements, is_applied)
            }) else {
                break;
            };
            used.insert(successor.nullifiers[0].bytes());
            remaining -= 1;
            predecessor = successor;
        }
        if predecessor.action == Action::Redeem {
            let metadata = &predecessor.outputs[0].1;
            *mature
                .entry(metadata.identity().map_err(|_| StoreError::Integrity)?)
                .or_default() += 1;
        }
    }
    // A returned retained branch prepays its ordinary full-exit request as
    // well as all three continuations. Lineage is owner-proof constrained;
    // equal metadata within a lineage is a multiset of the same owner's rights.
    // Split/history changes are optional and replace exactly one prepaid leaf.
    for (_, metadata) in target_active_frontier_with_genesis(statements, is_applied, genesis_roots)?
    {
        remaining = remaining.checked_add(4).ok_or(StoreError::Limit)?;
        *carries
            .entry((metadata.pool, metadata.role as u8))
            .or_insert(0usize) += 1;
    }
    let mut merged_inputs = BTreeSet::new();
    // Transaction IDs are hashes, so consume the bounded public lineage in
    // dependency order rather than relying on map order. A Merge unrelated
    // to these exact redemption branches cannot discharge their promise.
    loop {
        let mut progress = false;
        for (_, merge) in statements {
            if merge.action != Action::Merge
                || !exit_predecessor_retained(merge, statements, is_applied)
                || merge
                    .nullifiers
                    .iter()
                    .any(|nf| merged_inputs.contains(&nf.bytes()))
            {
                continue;
            }
            let mut next_mature = mature.clone();
            let mut linked = true;
            for input in &merge.inputs {
                let id = input.identity().map_err(|_| StoreError::Integrity)?;
                if let Some(count) = next_mature.get_mut(&id).filter(|n| **n > 0) {
                    *count -= 1;
                } else {
                    linked = false;
                    break;
                }
            }
            if !linked {
                continue;
            }
            let output = merge.outputs[0]
                .1
                .identity()
                .map_err(|_| StoreError::Integrity)?;
            *next_mature.entry(output).or_default() += 1;
            mature = next_mature;
            merged_inputs.extend(merge.nullifiers.iter().map(|nf| nf.bytes()));
            let key = (merge.inputs[0].pool, merge.inputs[0].role as u8);
            let count = carries.get_mut(&key).ok_or(StoreError::Integrity)?;
            *count = count.checked_sub(1).ok_or(StoreError::Integrity)?;
            progress = true;
        }
        if !progress {
            break;
        }
    }
    remaining = carries.values().try_fold(remaining, |sum, count| {
        sum.checked_add(count.saturating_sub(1))
            .ok_or(StoreError::Limit)
    })?;
    Ok(remaining)
}
/// Classify only the exact full withdrawal of an applied canonical Reserve
/// realization. The caller owns inclusion and financial-owner authentication;
/// this projection supplies no proof, current spend or capacity authorization.
fn retained_reserve_full_withdrawal(
    statement: &cec_nam::dpos::Statement,
    statements: &[(Id, cec_nam::dpos::Statement)],
    committed_result: &impl Fn(
        &Id,
        &cec_nam::dpos::Statement,
    ) -> Option<cec_ledger::staking::ReserveResult>,
) -> bool {
    use cec_nam::dpos::{Action, Class};
    if statement.action != Action::RequestReserve
        || statement.inputs.len() != 1
        || statement.outputs.len() != 1
        || statement.nullifiers.len() != 1
        || statement.genesis_owner.bytes() != [0; 32]
    {
        return false;
    }
    let input = &statement.inputs[0];
    if input.class != Class::BondedReserve {
        return false;
    }
    let mut pending = input.clone();
    pending.class = Class::ReserveReserved;
    pending.reservation = statement.nullifiers[0].bytes();
    if statement.outputs[0].1 != pending {
        return false;
    }
    statements.iter().any(|(tx, parent)| {
        if parent.action != Action::RealizeReserve
            || !parent.inputs.is_empty()
            || !parent.nullifiers.is_empty()
            || parent.outputs.len() != 1
            || parent.outputs[0].1 != *input
            || parent.binding != statement.binding
            || parent.profile != statement.profile
            || parent.nam_context != statement.nam_context
        {
            return false;
        }
        let Some(result) = committed_result(tx, parent) else {
            return false;
        };
        result.identity == parent.entitlement
            && result
                .realized_height
                .is_some_and(|height| height > result.applied_height)
            && result.metadata().is_ok_and(|metadata| metadata == *input)
    })
}

/// Narrow provenance check for the NEW A1 full historical Shares exit. The
/// owning caller supplies an applied parent and its actual canonical credit;
/// current proof/input/maturity/capacity checks remain with the monetary owner.
fn retained_commission_full_exit(
    statement: &cec_nam::dpos::Statement,
    statements: &[(Id, cec_nam::dpos::Statement)],
    committed_credit: &impl Fn(
        &Id,
        &cec_nam::dpos::Statement,
    ) -> Option<cec_ledger::staking::CommissionCredit>,
) -> bool {
    use cec_nam::dpos::{Action, Class};
    if statement.action != Action::RequestExit
        || statement.inputs.len() != 1
        || statement.outputs.len() != 1
    {
        return false;
    }
    let input = &statement.inputs[0];
    let output = &statement.outputs[0].1;
    if input.class != Class::Active
        || output.class != Class::Reserved
        || output.units != input.units
        || output.pool != input.pool
        || output.role != input.role
    {
        return false;
    }
    statements.iter().any(|(tx, parent)| {
        if parent.action != Action::Adopt
            || parent.commission_selection.is_none()
            || !parent.inputs.is_empty()
            || parent.outputs.len() != 1
            || parent.outputs[0].1 != *input
            || parent.binding != statement.binding
            || parent.profile != statement.profile
            || parent.nam_context != statement.nam_context
        {
            return false;
        }
        let Some(credit) = committed_credit(tx, parent) else {
            return false;
        };
        credit.kind == cec_ledger::staking::CommissionKind::Shares
            && credit.from_height > 0
            && credit.from_height <= credit.through_height
            && credit.applied_height > credit.through_height
            && !credit.after_reward
            && credit.identity == parent.entitlement
            && credit.metadata == *input
            && Some(credit.selection()) == parent.commission_selection
    })
}

/// Only this retained descriptor prepays a genuine genesis delegation's Active
/// future. The genesis owner/metadata are authenticated by the normal ledger;
/// retained owner proofs alone cannot invent an entitlement or its inclusion.
fn retained_genesis_adoption_matches(
    s: &cec_nam::dpos::Statement,
    retained_profile: bool,
    binding: Id,
    context: Id,
    expected: Option<(cec_nam::note::FieldBytes, cec_nam::dpos::Metadata)>,
) -> bool {
    use cec_nam::dpos::{Action, Class};
    retained_profile
        && s.action == Action::Adopt
        && s.binding == binding
        && s.nam_context == context
        && s.profile == cec_nam::dpos::Artifacts::profile()
        && s.commission_selection.is_none()
        && s.reserve_selection.is_none()
        && s.inputs.is_empty()
        && s.nullifiers.is_empty()
        && s.outputs.len() == 1
        && expected.is_some_and(|(owner, metadata)| {
            s.genesis_owner == owner
                && metadata.class == Class::Active
                && metadata.role == cec_nam::genesis_partition::Role::Delegation
                && metadata.units != cec_nam::dpos::Shares::ZERO
                && s.outputs[0].1 == metadata
        })
}

fn retained_genesis_adoption(
    ledger: &Ledger,
    tx: &Id,
    s: &cec_nam::dpos::Statement,
) -> Result<bool, StoreError> {
    let Some(staking) = ledger.staking() else {
        return Ok(false);
    };
    let expected = staking
        .entitlement(s.entitlement)
        .ok()
        .and_then(|e| Some((e.owner, staking.initial_metadata(s.entitlement).ok()?)));
    let matches = retained_genesis_adoption_matches(
        s,
        ledger.descriptor().dpos_b10_retained_local(),
        staking.binding(),
        ledger.descriptor().nam_genesis().context().identity(),
        expected,
    );
    Ok(matches
        && if ledger.applied_checked(tx)?.is_some() {
            staking
                .source_consumed_checked(s.entitlement)
                .map_err(cec_ledger::LedgerError::Staking)?
        } else {
            checked_economic_eligibility(staking, s)?
        })
}

/// Competing proof-valid adoptions of one source are alternatives. An applied
/// original wins; its immutable economic source is counted once, even after a
/// later request consumes the original claim and leaves an Active residual.
fn retained_genesis_active_roots(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    canonical: &impl Fn(&Id, &cec_nam::dpos::Statement) -> bool,
) -> Vec<(Id, cec_nam::dpos::Metadata)> {
    let mut roots = BTreeMap::<Id, (Id, cec_nam::dpos::Metadata)>::new();
    for (tx, s) in statements {
        if canonical(tx, s)
            && roots
                .get(&s.entitlement)
                .is_none_or(|(prior, _)| !is_applied(prior) && is_applied(tx))
        {
            roots.insert(s.entitlement, (*tx, s.outputs[0].1.clone()));
        }
    }
    roots.into_values().collect()
}

/// Current private-ownership rights with target, move or funded-entry provenance,
/// reconstructed only from retained verified statements. The immutable request's source is unique
/// to one owner. Ordinary transformations preserve that lineage in their proof.
#[cfg(test)]
fn target_active_frontier(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
) -> Result<Vec<(Id, cec_nam::dpos::Metadata)>, StoreError> {
    target_active_frontier_with_genesis(statements, is_applied, &[])
}
fn target_active_frontier_with_genesis(
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    genesis_roots: &[(Id, cec_nam::dpos::Metadata)],
) -> Result<Vec<(Id, cec_nam::dpos::Metadata)>, StoreError> {
    use cec_nam::dpos::{Action, Class};
    let mut leaves = genesis_roots.to_vec();
    let mut consumed = BTreeSet::new();
    for (tx, s) in selected_exit_requests(statements, is_applied)?.values() {
        if s.action == Action::RequestMove {
            leaves.extend(
                s.outputs
                    .iter()
                    .filter(|(_, m)| m.class == Class::Active)
                    .map(|(_, m)| (**tx, m.clone())),
            );
        }
    }
    for (tx, s) in statements {
        if matches!(
            s.action,
            Action::RealizeTarget | Action::RealizeMove | Action::RealizeEntry
        ) && exit_predecessor_retained(s, statements, is_applied)
            && consumed.insert(s.nullifiers[0].bytes())
        {
            leaves.extend(
                s.outputs
                    .iter()
                    .filter(|(_, m)| m.class == Class::Active)
                    .map(|(_, m)| (*tx, m.clone())),
            );
        }
    }
    let mut transforms = BTreeMap::new();
    for (tx, s) in statements {
        if s.inputs.len() != 1
            || !matches!(
                s.action,
                Action::Split
                    | Action::AttachSelectedHistory
                    | Action::RequestExit
                    | Action::RequestTarget
                    | Action::RequestMove
            )
            || (s.action == Action::RequestMove && !move_request_metadata_matches(s))
        {
            continue;
        }
        let active_count = |s: &cec_nam::dpos::Statement| {
            s.outputs
                .iter()
                .filter(|(_, m)| m.class == Class::Active)
                .count()
        };
        let replace = transforms.get(&s.nullifiers[0].bytes()).is_none_or(
            |(prior_tx, prior): &(&Id, &cec_nam::dpos::Statement)| {
                !is_applied(prior_tx) && (is_applied(tx) || active_count(s) > active_count(prior))
            },
        );
        if replace {
            transforms.insert(s.nullifiers[0].bytes(), (tx, s));
        }
    }
    loop {
        let mut progress = false;
        for (tx, s) in transforms.values() {
            if consumed.contains(&s.nullifiers[0].bytes()) {
                continue;
            }
            let Some(index) = leaves
                .iter()
                .position(|(producer, m)| is_applied(producer) && *m == s.inputs[0])
            else {
                continue;
            };
            leaves.remove(index);
            consumed.insert(s.nullifiers[0].bytes());
            if s.action != Action::RequestMove {
                leaves.extend(
                    s.outputs
                        .iter()
                        .filter(|(_, m)| m.class == Class::Active)
                        .map(|(_, m)| (**tx, m.clone())),
                );
            }
            progress = true;
        }
        if !progress {
            break;
        }
    }
    Ok(leaves)
}
fn exit_predecessor_retained(
    statement: &cec_nam::dpos::Statement,
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
) -> bool {
    exit_predecessor_retained_with_genesis(statement, statements, is_applied, &[])
}
fn exit_predecessor_retained_with_genesis(
    statement: &cec_nam::dpos::Statement,
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    genesis_roots: &[(Id, cec_nam::dpos::Metadata)],
) -> bool {
    use cec_nam::dpos::Action;
    if statement.action == Action::Merge {
        return statement.inputs.len() == 2
            && statement.inputs.iter().all(|input| {
                statements.iter().any(|(tx, prior)| {
                    matches!(
                        prior.action,
                        Action::Redeem | Action::Merge | Action::RefundEntry
                    ) && is_applied(tx)
                        && prior.outputs.iter().any(|(_, metadata)| metadata == input)
                })
            });
    }
    if statement.action == Action::RequestExit {
        return statement.inputs.len() == 1
            && statement.outputs.len() == 1
            && target_active_frontier_with_genesis(
                &statements
                    .iter()
                    .filter(|(_, s)| s.nullifiers != statement.nullifiers)
                    .cloned()
                    .collect::<Vec<_>>(),
                is_applied,
                genesis_roots,
            )
            .is_ok_and(|leaves| {
                leaves
                    .iter()
                    .any(|(tx, m)| is_applied(tx) && *m == statement.inputs[0])
            });
    }
    let actions: &[Action] = match statement.action {
        Action::RealizeEntry => &[Action::Deposit],
        Action::RefundEntry => &[Action::RealizeEntry],
        Action::RealizeTarget => &[Action::RequestTarget],
        Action::RealizeMove => &[Action::RequestMove],
        Action::RequestReserve => &[Action::RealizeReserve],
        Action::RealizeExit => &[Action::RequestExit, Action::RequestReserve],
        Action::Settle => &[
            Action::RealizeExit,
            Action::RealizeTarget,
            Action::RealizeMove,
        ],
        Action::Redeem => &[Action::Settle],
        _ => return false,
    };
    statement.inputs.len() == 1
        && statements.iter().any(|(tx, prior)| {
            actions.contains(&prior.action)
                && prior.binding == statement.binding
                && prior.profile == statement.profile
                && prior.nam_context == statement.nam_context
                // Deposit discloses its funding association, whereas a private
                // realization deliberately carries no public owner tag. Its
                // genuine proof authenticates spending the exact pending claim.
                && (prior.genesis_owner == statement.genesis_owner
                    || (prior.action == Action::Deposit && statement.action == Action::RealizeEntry))
                && is_applied(tx)
                && prior
                    .outputs
                    .iter()
                    .any(|(_, metadata)| *metadata == statement.inputs[0])
        })
}
#[cfg(test)]
fn exit_note_reserve(
    initial: u64,
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    is_spent: &impl Fn(&Id) -> bool,
    has_local_reservation: &impl Fn(&Id) -> bool,
    is_valid: &impl Fn(&cec_nam::dpos::Statement) -> bool,
) -> Result<u64, StoreError> {
    exit_note_reserve_at(
        initial,
        statements,
        is_applied,
        is_spent,
        has_local_reservation,
        &|_, statement| is_valid(statement),
    )
}
fn exit_note_reserve_at(
    initial: u64,
    statements: &[(Id, cec_nam::dpos::Statement)],
    is_applied: &impl Fn(&Id) -> bool,
    is_spent: &impl Fn(&Id) -> bool,
    has_local_reservation: &impl Fn(&Id) -> bool,
    is_valid: &impl Fn(&Id, &cec_nam::dpos::Statement) -> bool,
) -> Result<u64, StoreError> {
    use cec_nam::dpos::Action;
    let mut reserved = initial as i64;
    let mut increases = BTreeMap::<Id, i64>::new();
    let mut traded = BTreeSet::new();
    let mut capture_sources = statements
        .iter()
        .filter(|(tx, s)| s.action == Action::CaptureReserve && is_applied(tx))
        .map(|(_, s)| s.entitlement)
        .collect::<BTreeSet<_>>();
    let mut entry_sources = statements
        .iter()
        .filter(|(tx, s)| s.action == Action::Deposit && is_applied(tx))
        .map(|(_, s)| s.entitlement)
        .collect::<BTreeSet<_>>();
    for (tx, s) in statements {
        if s.action == Action::Deposit && !is_applied(tx) && entry_sources.insert(s.entitlement) {
            reserved = reserved.checked_add(11).ok_or(StoreError::Integrity)?;
        }
        if s.action == Action::CaptureReserve
            && !is_applied(tx)
            && capture_sources.insert(s.entitlement)
        {
            // Six prospective claim slots plus the immutable result-history
            // slot move together into native_completion_reserve at execution.
            reserved = reserved.checked_add(7).ok_or(StoreError::Integrity)?;
        }
        if is_applied(tx)
            || s.nullifiers.is_empty()
            || s.nullifiers.iter().any(|nf| is_spent(&nf.bytes()))
        {
            continue;
        }
        let nf = s.nullifiers[0].bytes();
        let delta = s
            .outputs
            .iter()
            .map(|(_, m)| i64::from(m.reserved_slots()))
            .sum::<i64>()
            - s.inputs
                .iter()
                .map(|m| i64::from(m.reserved_slots()))
                .sum::<i64>();
        if matches!(
            s.action,
            Action::RequestExit | Action::RequestTarget | Action::RequestMove
        ) && delta > 0
        {
            increases
                .entry(nf)
                .and_modify(|old| *old = (*old).max(delta))
                .or_insert(delta);
        }
        // Zero-output continuations and merely learned facts release no
        // signing room. Only an exact locally obligated one-note payout
        // trades current unspent reservations, at most once per input set.
        if matches!(
            s.action,
            Action::Redeem | Action::Merge | Action::RefundEntry
        ) && s.payout_atoms > 0
            && delta == -1
            && has_local_reservation(tx)
            && is_valid(tx, s)
            && s.nullifiers.iter().all(|nf| !traded.contains(&nf.bytes()))
        {
            traded.extend(s.nullifiers.iter().map(|nf| nf.bytes()));
            reserved -= 1;
        }
    }
    reserved += increases.values().sum::<i64>();
    u64::try_from(reserved).map_err(|_| StoreError::Integrity)
}

#[cfg(test)]
fn check_p8_dependency_capacity(
    authored: usize,
    dependencies: usize,
    local: usize,
    global: usize,
    per: usize,
    optional: bool,
    exit_remaining: usize,
) -> Result<(), StoreError> {
    check_p8_dependency_capacity_with_capacity(
        authored,
        dependencies,
        local,
        global,
        per,
        optional,
        exit_remaining,
        Capacity::Legacy,
    )
}
fn check_p8_dependency_capacity_with_capacity(
    authored: usize,
    dependencies: usize,
    local: usize,
    global: usize,
    per: usize,
    optional: bool,
    exit_remaining: usize,
    capacity: Capacity,
) -> Result<(), StoreError> {
    check_p8_dependency_capacity_with_local_limit(
        authored,
        dependencies,
        local,
        global,
        per,
        optional,
        exit_remaining,
        capacity,
        capacity.max_local_payments(),
    )
}
fn check_p8_dependency_capacity_with_local_limit(
    authored: usize,
    dependencies: usize,
    local: usize,
    global: usize,
    per: usize,
    optional: bool,
    exit_remaining: usize,
    capacity: Capacity,
    local_limit: usize,
) -> Result<(), StoreError> {
    if local_limit != capacity.max_local_payments()
        && !(capacity == Capacity::DposB03Local
            && [
                cec_core::pndr_dpos_b04_capacity::MAX_LOCAL_PAYMENTS,
                cec_core::pndr_dpos_b10_a8_binding::LOCAL_FINANCIAL_FACTS,
            ]
            .contains(&local_limit))
    {
        return Err(StoreError::Integrity);
    }
    let local_slots = exit_remaining
        .checked_add(if optional { P8_LOCAL_COMPLETIONS } else { 0 })
        .ok_or(StoreError::Busy)?;
    let global_slots = exit_remaining
        .checked_add(if optional { P8_GLOBAL_COMPLETIONS } else { 0 })
        .ok_or(StoreError::Busy)?;
    if authored
        .checked_add(local_slots)
        .is_none_or(|n| n > local_limit)
        || dependencies
            .checked_add(global_slots)
            .is_none_or(|n| n > capacity.max_payments())
        || local_slots
            .checked_mul(per)
            .and_then(|n| local.checked_add(n))
            .is_none_or(|n| n > capacity.max_origin_dependency_bytes())
        || global_slots
            .checked_mul(per)
            .and_then(|n| global.checked_add(n))
            .is_none_or(|n| n > capacity.global_dependency_bytes())
    {
        return Err(StoreError::Busy);
    }
    Ok(())
}
#[cfg(test)]
mod p8_capacity_tests {
    use super::*;
    #[test]
    fn s02_conditional_originals_keep_exact_headroom_for_all_eight_slots() {
        // This fixture constructs the event and prospective writer counters.
        // Proof, target Reserve and binding validation belong to Validated.
        let contribution = Event::ConditionalPublish {
            target: vec![1],
            payment: vec![2],
            rc: vec![3],
            binding: cec_core::conditional::ConditionalBinding {
                context: [1; 32],
                target: [2; 32],
                contribution: [3; 32],
                exclusion: [4; 32],
                slot: 7,
            },
            authority: None,
        };
        let capacity = Capacity::DposB03Local;
        let historical =
            profile_completion_padding(true, &contribution, capacity, None, false).unwrap();
        let current = profile_completion_padding(true, &contribution, capacity, None, true).unwrap();
        assert!(historical);
        assert!(!current);
        assert!(
            profile_completion_padding(true, &Event::Receipt(vec![]), capacity, None, true).unwrap()
        );

        let per = 16 * 1024 + 3 * (41 + AuthorityTag::SIZE + 4 + 32 * 64) + 128;
        let local_limit = cec_core::pndr_dpos_b10_a8_binding::LOCAL_FINANCIAL_FACTS;
        let originals = 1 + cec_core::conditional::MAX_CONTRIBUTIONS;
        let check = |padding, typed_debt, bytes| {
            check_p8_dependency_capacity_with_local_limit(
                originals,
                originals,
                bytes,
                bytes,
                per,
                padding,
                typed_debt,
                capacity,
                local_limit,
            )
        };
        let exact_bytes = originals * per;
        assert!(matches!(
            check(historical, 0, exact_bytes),
            Err(StoreError::Busy)
        ));
        let typed_debt = local_limit - originals;
        assert!(check(current, typed_debt, exact_bytes).is_ok());
        assert!(matches!(
            check(current, typed_debt + 1, exact_bytes),
            Err(StoreError::Busy)
        ));
        let byte_bound = capacity.max_origin_dependency_bytes() - typed_debt * per;
        assert!(check(current, typed_debt, byte_bound).is_ok());
        assert!(matches!(
            check(current, typed_debt, byte_bound + 1),
            Err(StoreError::Busy)
        ));
    }
    #[test]
    fn a8_local_provision_retains_count_byte_and_fresh_work_checks() {
        let capacity = Capacity::DposB03Local;
        let per = 16 * 1024 + 3 * (41 + AuthorityTag::SIZE + 4 + 32 * 64) + 128;
        let local_limit = cec_core::pndr_dpos_b10_a8_binding::LOCAL_FINANCIAL_FACTS;
        let quote = |authored, dependencies, local, global| {
            check_p8_dependency_capacity_with_local_limit(
                authored,
                dependencies,
                local,
                global,
                per,
                false,
                12,
                capacity,
                local_limit,
            )
        };
        let local = capacity.max_origin_dependency_bytes() - 12 * per;
        let global = capacity.global_dependency_bytes() - 12 * per;
        assert!(quote(7, 500, local, global).is_ok());
        assert!(matches!(
            quote(8, 500, local, global),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            quote(7, 501, local, global),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            quote(7, 500, local + 1, global),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            quote(7, 500, local, global + 1),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            check_fresh_optional_capacity(true, 9, Some(8)),
            Err(StoreError::Busy)
        ));
    }

    #[test]
    fn p7_only_previously_verified_reserve_dependency_is_prepaid() {
        // Classification DATA; validation/replay owns cryptographic RC validity.
        let tx = [1; 32];
        let mut facts = FinancialState::default();
        facts.dependencies.insert(
            tx,
            Dependency {
                payment: vec![1],
                certificates: BTreeMap::new(),
            },
        );
        assert!(!facts.retained_reserve_completion(tx, &[1]));
        let old = facts.clone();
        facts
            .dependencies
            .get_mut(&tx)
            .unwrap()
            .certificates
            .insert(Phase::Reserve, vec![2]);
        assert!(!old.retained_reserve_completion(tx, &[1]));
        assert!(facts.retained_reserve_completion(tx, &[1]));
        assert!(!facts.retained_reserve_completion(tx, &[3]));
        assert!(!facts.retained_reserve_completion([3; 32], &[1]));
    }

    #[test]
    fn p7_imported_original_keeps_aggregate_allocation_without_renewal() {
        let mut facts = FinancialState::default();
        facts.authored.insert([1; 32]);
        facts.dependencies.insert([1; 32], Dependency::default());
        facts.dependencies.insert([2; 32], Dependency::default());
        assert_eq!(facts.known_original_count().unwrap(), 2);
        check_fresh_optional_capacity(true, facts.known_original_count().unwrap(), Some(2))
            .unwrap();
        // A third otherwise fresh original is counted prospectively before any
        // intent/signature. Existing exact typed completion is still exempt.
        facts.authored.insert([3; 32]);
        facts.dependencies.insert([3; 32], Dependency::default());
        assert_eq!(facts.known_original_count().unwrap(), 3);
        assert!(matches!(
            check_fresh_optional_capacity(true, facts.known_original_count().unwrap(), Some(2)),
            Err(StoreError::Busy)
        ));
        check_fresh_optional_capacity(false, facts.known_original_count().unwrap(), Some(2))
            .unwrap();
    }

    #[test]
    fn p6_fresh_work_boundary_retains_completion_and_existing_capacity() {
        // DATA arithmetic. The genuine writer/refusal/reopen case supplies the
        // monetary proof, serialized persist and durable-history evidence.
        let limit = Some(cec_core::pndr_dpos_b10_p6_binding::MAX_FRESH_WORK);
        assert_eq!(limit, Some(2));
        check_fresh_optional_capacity(true, 2, limit).unwrap();
        assert!(matches!(
            check_fresh_optional_capacity(true, 3, limit),
            Err(StoreError::Busy)
        ));
        // The same retained original and actual prepaid completion do not need
        // fresh admission. Completing does not erase immutable authored facts.
        check_fresh_optional_capacity(false, 3, limit).unwrap();
        assert!(check_fresh_optional_capacity(true, 3, limit).is_err());
        check_fresh_optional_capacity(true, 3, None).unwrap(); // Historical profiles.

        let capacity = Capacity::DposB03Local;
        let certificate =
            41 + AuthorityTag::SIZE + capacity.max_slots().div_ceil(8) + capacity.max_slots() * 64;
        let original = cec_nam::operation::MAX_CANDIDATE + 3 * certificate + 128;
        let future = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
        // Price both genuine selected families plus unchanged worst-case
        // optional padding, using all32 lifetime slots rather than active4.
        check_p8_dependency_capacity_with_capacity(
            2,
            2,
            2 * original,
            2 * original,
            future,
            true,
            0,
            capacity,
        )
        .unwrap();
        assert_eq!(capacity.max_local_payments(), 16);
        check_p8_dependency_capacity_with_capacity(16, 16, 0, 0, 1, false, 0, capacity).unwrap();
        assert!(
            check_p8_dependency_capacity_with_capacity(17, 17, 0, 0, 1, false, 0, capacity)
                .is_err()
        );
        // Fresh-work backpressure grants no exemption from real future debt,
        // dependency bytes or journal credit, even on a completion event.
        assert!(
            check_p8_dependency_capacity_with_capacity(16, 16, 0, 0, 1, false, 1, capacity)
                .is_err()
        );
        assert!(
            check_p8_dependency_capacity_with_capacity(
                2,
                2,
                capacity.max_origin_dependency_bytes(),
                0,
                1,
                false,
                1,
                capacity,
            )
            .is_err()
        );
        assert!(check_journal_headroom(100, 1, 100).is_err());
    }

    #[test]
    fn p6_swap_completion_trades_only_one_exact_existing_funding_promise() {
        // Resource DATA only, selected after genuine proof/beneficiary checks.
        let funding = SwapCompletionRow {
            escrow: [1; 32],
            consumption: [2; 32],
            funding: true,
            retained_resolution: false,
        };
        let resolution = SwapCompletionRow {
            funding: false,
            retained_resolution: true,
            ..funding
        };
        assert!(prepaid_swap_resolution(resolution, &[funding], &|_| false).unwrap());
        // A committed row and an imported duplicate still describe one debt.
        assert!(prepaid_swap_resolution(resolution, &[funding, funding], &|_| false).unwrap());
        assert!(!prepaid_swap_resolution(funding, &[funding], &|_| false).unwrap());
        assert!(!prepaid_swap_resolution(resolution, &[], &|_| false).unwrap());
        assert!(!prepaid_swap_resolution(resolution, &[funding], &|_| true).unwrap());
        // Retained Claim or Refund already occupies the one prepaid slot; an
        // alternative original cannot bypass fresh admission by citing it.
        assert!(!prepaid_swap_resolution(resolution, &[funding, resolution], &|_| false).unwrap());
        let unrelated = SwapCompletionRow {
            escrow: [3; 32],
            consumption: [4; 32],
            ..funding
        };
        assert!(!prepaid_swap_resolution(resolution, &[unrelated], &|_| false).unwrap());
        let crossed = SwapCompletionRow {
            consumption: [4; 32],
            ..resolution
        };
        assert!(prepaid_swap_resolution(crossed, &[funding], &|_| false).is_err());
        let prior = [funding, unrelated];
        assert!(prepaid_swap_resolution(resolution, &prior, &|_| false).unwrap());
        let projected = [funding, unrelated, resolution];
        assert_eq!(swap_completion_room(&projected, &|_| false).unwrap(), 1);
        // Prospective staged resolution without a retained original cannot
        // manufacture completion capacity or erase the committed promise.
        let staged_only = SwapCompletionRow {
            retained_resolution: false,
            ..resolution
        };
        assert_eq!(
            swap_completion_room(&[funding, staged_only], &|_| false).unwrap(),
            1
        );
    }

    #[test]
    fn p5_swap_funding_prepays_resolution_and_terminal_fact_trades_only_its_debt() {
        use cec_nam::{
            note::FieldBytes,
            operation::{AdmissionPolicy, Candidate, Context},
            swap::{Branch, Statement},
        };
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap()
        };
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        // DATA only. These canonical candidates test debt arithmetic and branch
        // classification, without claiming genuine proof or authorization.
        let candidate = |escrow: u8, branch: Branch, admission| {
            let statement = Statement {
                context: context.identity(),
                profile: [5; 32],
                native_bindings: [6; 32],
                refund_after: 100,
                intent: field(30),
                branch,
                root: field(31),
                escrow: field(escrow),
                consumption: field(escrow + 1),
                fee: 0,
                nullifiers: vec![field(if branch == Branch::Funding {
                    40
                } else {
                    escrow + 1
                })],
                outputs: vec![field(if branch == Branch::Funding {
                    escrow
                } else {
                    41
                })],
                preimage: (branch == Branch::Claim).then_some([7; 32]),
            };
            Candidate {
                body: statement.body(context.clone(), admission).unwrap(),
                proof: vec![1],
                signature: None,
            }
        };
        let first = candidate(10, Branch::Funding, AdmissionPolicy::ThroughHeight(1));
        let second = candidate(20, Branch::Funding, AdmissionPolicy::NoExpiration);
        let first_row = swap_completion_row(&first, true).unwrap().unwrap();
        let second_row = swap_completion_row(&second, true).unwrap().unwrap();
        let mut rows = vec![first_row, second_row];
        let debt = swap_completion_room(&rows, &|_| false).unwrap();
        assert_eq!(debt, 2);
        assert_eq!(2 + debt + P8_LOCAL_COMPLETIONS, 16);
        let capacity = Capacity::DposB03Local;
        assert_eq!(capacity.max_local_payments(), 16);
        check_p8_dependency_capacity_with_capacity(2, 2, 0, 0, 1, true, debt, capacity).unwrap();
        assert!(
            check_p8_dependency_capacity_with_capacity(3, 3, 0, 0, 1, true, debt, capacity)
                .is_err()
        );
        // Match the actual future-byte projection: existing P8 bytes pay the
        // common certificate/framing costs, plus the ordinary Swap candidate
        // bound's excess. Count limits and byte limits both remain unchanged.
        let certificate =
            41 + AuthorityTag::SIZE + capacity.max_slots().div_ceil(8) + capacity.max_slots() * 64;
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + certificate * 3 + 128;
        let extra = (cec_nam::operation::MAX_CANDIDATE
            - cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES)
            * debt;
        check_p8_dependency_capacity_with_capacity(
            2,
            2,
            2 * per + extra,
            2 * per + extra,
            per,
            true,
            debt,
            capacity,
        )
        .unwrap();

        // The expired first policy does not discharge anything: the function
        // accepts no deadline/current-height input. Repeated committed/imported
        // funding and the prospective same-block funding each retain one debt.
        rows.push(first_row);
        assert_eq!(swap_completion_room(&rows, &|_| false).unwrap(), 2);
        assert_eq!(swap_completion_room(&[second_row], &|_| false).unwrap(), 1);
        let mut staged = vec![first_row];
        staged.push(second_row);
        assert_eq!(swap_completion_room(&staged, &|_| false).unwrap(), 2);
        for branch in [Branch::Claim, Branch::Refund] {
            for admission in [
                AdmissionPolicy::NoExpiration,
                AdmissionPolicy::ThroughHeight(1),
            ] {
                let terminal = candidate(10, branch, admission);
                let event = Event::Reserve(terminal.encode().unwrap());
                assert!(p5_terminal_event(&event).unwrap());
                // Historical profiles still retain their conservative padding.
                assert!(optional_completion_padding(true, &event, capacity).unwrap());
                let mut known = rows.clone();
                known.push(swap_completion_row(&terminal, true).unwrap().unwrap());
                assert_eq!(swap_completion_room(&known, &|_| false).unwrap(), 1);
                // A non-retained Stage alone cannot stand in for a financial
                // original; committed consumption is a separate discharge.
                let mut stage_only = rows.clone();
                stage_only.push(swap_completion_row(&terminal, false).unwrap().unwrap());
                assert_eq!(swap_completion_room(&stage_only, &|_| false).unwrap(), 2);
                assert_eq!(
                    swap_completion_room(&stage_only, &|nf| *nf == field(11).bytes()).unwrap(),
                    1
                );
            }
        }
        let claim = candidate(10, Branch::Claim, AdmissionPolicy::ThroughHeight(1));
        let refund = candidate(10, Branch::Refund, AdmissionPolicy::ThroughHeight(2));
        rows.push(swap_completion_row(&claim, true).unwrap().unwrap());
        rows.push(swap_completion_row(&refund, true).unwrap().unwrap());
        assert_eq!(swap_completion_room(&rows, &|_| false).unwrap(), 1);
        // Two old funding facts + two terminal alternatives + the other escrow's
        // outstanding resolution fits the same capacity, without another 12.
        check_p8_dependency_capacity_with_capacity(4, 4, 0, 0, 1, false, 1, capacity).unwrap();
        assert!(!p5_terminal_event(&Event::Reserve(first.encode().unwrap())).unwrap());
        assert!(!p5_terminal_event(&Event::Receipt(vec![])).unwrap());
        let mut crossed = first_row;
        crossed.consumption = field(50).bytes();
        assert!(swap_completion_room(&[first_row, crossed], &|_| false).is_err());
    }
    #[test]
    fn p3_terminal_families_remove_only_blanket_completion_padding() {
        use cec_nam::{
            genesis_partition::{AllocationKey, TRILLION},
            note::FieldBytes,
            operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
            supply::SupplyPolicy,
        };
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap()
        };
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[41; 32])
            .verifying_key()
            .to_bytes();
        let vesting = cec_nam::vesting::Statement {
            nam_context: context.identity(),
            binding: [5; 32],
            profile: cec_core::pndr_dpos_b10_p3_binding::profile(),
            locked: [6; 32],
            allocation: AllocationKey {
                asset: [0; 32],
                ordinal: 3,
            },
            owner: field(7),
            tranche: 1,
            eligible_height: 1,
            amount: TRILLION,
            output: field(8),
        }
        .encode()
        .unwrap();
        let kinds = [
            Kind::Register {
                asset: [9; 32],
                precision: 0,
                policy: SupplyPolicy::LifetimeCap(1000),
                issuer,
                nonce: 0,
            },
            Kind::Mint {
                asset: [9; 32],
                amount: 1,
                nonce: 1,
            },
            Kind::Burn {
                asset: [9; 32],
                amount: 1,
                nonce: 1,
            },
            Kind::Rotate {
                asset: [9; 32],
                new_issuer: issuer,
                nonce: 1,
            },
            Kind::Vesting { statement: vesting },
        ];
        // Grammar-only DATA: no proof is generated or asserted valid, no key
        // signs, no claim is fabricated and no financial effect is exercised.
        for kind in kinds {
            let control = matches!(kind, Kind::Register { .. } | Kind::Rotate { .. });
            let burning = matches!(kind, Kind::Burn { .. });
            let signature = kind.needs_signature().then_some([0; 64]);
            let candidate = Candidate {
                body: Body {
                    context: context.clone(),
                    admission: AdmissionPolicy::ThroughHeight(5),
                    root: if control { field(0) } else { field(10) },
                    nullifiers: if burning { vec![field(11)] } else { vec![] },
                    outputs: if control || burning {
                        vec![]
                    } else {
                        vec![field(8)]
                    },
                    fee: 0,
                    kind,
                },
                proof: if control { vec![] } else { vec![1] },
                signature,
            }
            .encode()
            .unwrap();
            for event in [
                Event::Reserve(candidate.clone()),
                Event::Publish {
                    payment: candidate,
                    rc: vec![],
                },
            ] {
                assert!(p3_terminal_event(&event).unwrap());
                // The historical conservative path itself is unchanged. Only
                // the checked P3 descriptor dispatch selects its deletion.
                for capacity in [
                    Capacity::Legacy,
                    Capacity::DposB03Local,
                    Capacity::DposB08Local,
                    Capacity::DposS06Local,
                ] {
                    assert!(optional_completion_padding(true, &event, capacity).unwrap());
                    assert!(
                        profile_completion_padding(true, &event, capacity, None, false).unwrap()
                    );
                }
                assert!(
                    !optional_completion_padding(false, &event, Capacity::DposB03Local).unwrap()
                );
            }
        }
        assert!(!p3_terminal_event(&Event::Receipt(vec![])).unwrap());
        assert!(p3_terminal_event(&Event::Reserve(vec![1])).is_err());
        let capacity = Capacity::DposB03Local;
        assert_eq!(
            (P8_LOCAL_COMPLETIONS, capacity.max_local_payments()),
            (12, 16)
        );
        let check = |authored, padding, actual_future_debt| {
            check_p8_dependency_capacity_with_capacity(
                authored,
                authored,
                0,
                0,
                1,
                padding,
                actual_future_debt,
                capacity,
            )
        };
        // Four prior authored originals plus the fifth original formerly
        // prepaid twelve nonexistent successors: 4 + 1 + 12 = 17 > 16.
        for authored in 1..=4 {
            assert!(check(authored, true, 0).is_ok());
        }
        assert!(check(5, true, 0).is_err());
        assert!(check(5, false, 0).is_ok());
        assert!(check(16, false, 0).is_ok());
        assert!(check(17, false, 0).is_err());
        // Genuine typed debt remains additive and cannot be discarded by the
        // terminal-family classification; the exact sixteen-slot edge stays.
        assert!(check(5, false, 11).is_ok());
        assert!(check(5, false, 12).is_err());
    }
    #[test]
    #[ignore = "read-only original B04 candidates plus independently selected supplement and successor authorization"]
    fn b04_retained_half_move_fits_checked_twenty_and_refuses_twenty_one() {
        // Preserve the original sixteen-slot refusal as an unchanged control.
        b04_retained_half_move_exceeds_local_fact_cap_without_duplicate_padding();
        let root = std::path::PathBuf::from(std::env::var_os("CEC_B04_CAPACITY_ROOT").unwrap());
        let supplement =
            std::fs::read(std::env::var_os("CEC_B04_CAPACITY_SUPPLEMENT").unwrap()).unwrap();
        let authorization =
            std::fs::read(std::env::var_os("CEC_B04_CAPACITY_AUTHORIZATION").unwrap()).unwrap();
        let permit =
            cec_core::cj::parse(&authorization, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)
                .unwrap();
        assert_eq!(
            permit["schema_version"],
            cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
        );
        let pin: Id = hex::decode(
            permit["local_capacity_extension_sha256_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let extension =
            cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity::verify(&supplement, pin)
                .unwrap();
        assert!(
            cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity::verify(
                &supplement,
                [1; 32]
            )
            .is_err()
        );
        let mut rows = Vec::new();
        let mut lengths = Vec::new();
        let mut original = Vec::new();
        for height in [3, 9, 11] {
            let raw = std::fs::read(root.join(format!("financial-h{height}/candidate"))).unwrap();
            let candidate = cec_nam::operation::Candidate::decode(&raw).unwrap();
            let tx = candidate.identity().unwrap();
            let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind else {
                panic!("retained claim required")
            };
            rows.push((tx, cec_nam::dpos::Statement::decode(&statement).unwrap()));
            lengths.push(raw.len());
            if height == 11 {
                original = raw;
            }
        }
        extension.check_candidate(&original).unwrap();
        let remaining = exit_completion_room(&rows, &|tx| *tx != rows[2].0).unwrap();
        assert_eq!(remaining, 14);
        let capacity = Capacity::DposB03Local;
        let limit = extension.local_payment_limit();
        assert_eq!(limit, 20);
        let slots = capacity.max_slots();
        let cert = 41 + AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
        let actual = lengths
            .iter()
            .map(|len| len + 3 * cert + 128)
            .sum::<usize>();
        let check = |a, d, l, g| {
            check_p8_dependency_capacity_with_local_limit(
                a, d, l, g, per, false, remaining, capacity, limit,
            )
        };
        assert!(
            check(3, 3, actual, actual).is_ok(),
            "actual seventeen facts fit checked twenty"
        );
        let local = capacity.max_origin_dependency_bytes() - remaining * per;
        let global = capacity.global_dependency_bytes() - remaining * per;
        assert!(check(6, 512 - remaining, local, global).is_ok());
        for (a, d, l, g) in [
            (7, 3, actual, actual),
            (3, 513 - remaining, actual, actual),
            (3, 3, local + 1, actual),
            (3, 3, actual, global + 1),
        ] {
            assert!(check(a, d, l, g).is_err());
        }
        for event in [
            Event::Reserve(original.clone()),
            Event::Publish {
                payment: original,
                rc: vec![],
            },
        ] {
            assert!(
                !profile_completion_padding(true, &event, capacity, Some(&extension), false)
                    .unwrap()
            );
            assert!(profile_completion_padding(true, &event, capacity, None, false).unwrap());
            assert!(
                profile_completion_padding(true, &event, Capacity::Legacy, Some(&extension), false)
                    .unwrap()
            );
            assert!(
                profile_completion_padding(
                    true,
                    &event,
                    Capacity::DposS06Local,
                    Some(&extension),
                    false,
                )
                .unwrap()
            );
        }
    }

    #[test]
    #[ignore = "read-only original B04 public candidates; CEC_B04_CAPACITY_ROOT selects native/financial"]
    fn b04_retained_half_move_exceeds_local_fact_cap_without_duplicate_padding() {
        use cec_nam::{
            dpos::{Action, Class, Statement},
            operation::{Candidate, Kind},
        };
        let root = std::path::PathBuf::from(std::env::var_os("CEC_B04_CAPACITY_ROOT").unwrap());
        let mut rows = Vec::new();
        let mut bytes = Vec::new();
        for (height, action) in [
            (3, Action::Deposit),
            (9, Action::RealizeEntry),
            (11, Action::RequestMove),
        ] {
            let raw = std::fs::read(root.join(format!("financial-h{height}/candidate"))).unwrap();
            let candidate = Candidate::decode(&raw).unwrap();
            let tx = candidate.identity().unwrap();
            let Kind::DposClaim { statement } = candidate.body.kind else {
                panic!("exact retained original B04 claim required");
            };
            let statement = Statement::decode(&statement).unwrap();
            assert!(statement.action == action);
            rows.push((tx, statement));
            bytes.push(raw);
        }
        assert_eq!(
            rows.iter()
                .map(|(tx, _)| *tx)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        let move_tx = rows[2].0;
        let applied = |tx: &Id| *tx != move_tx;
        let deposit = &rows[0].1;
        let realized = &rows[1].1;
        let movement = &rows[2].1;
        assert!(realized.inputs == vec![deposit.outputs[0].1.clone()]);
        assert!(exit_predecessor_retained(realized, &rows, &applied));
        let active = &realized
            .outputs
            .iter()
            .find(|(_, m)| m.class == Class::Active)
            .unwrap()
            .1;
        let residual = &realized
            .outputs
            .iter()
            .find(|(_, m)| m.class == Class::EntryResidual)
            .unwrap()
            .1;
        assert_eq!(realized.outputs.len(), 2);
        assert!(movement.inputs == vec![active.clone()]);
        assert!(move_request_metadata_matches(movement));
        assert_eq!(movement.outputs.len(), 2);
        let retained = &movement.outputs[0].1;
        let pending = &movement.outputs[1].1;
        assert!(retained.class == Class::Active && pending.class == Class::MoveReserved);
        assert_eq!(pending.units.get(), active.units.get() / 2);
        assert_eq!(retained.pool, residual.pool);
        assert!(retained.role == residual.role && pending.role == residual.role);
        assert_ne!(movement.move_destination.unwrap(), residual.pool);
        assert!(residual.units.get() > 0);
        let frontier = target_active_frontier(&rows, &applied).unwrap();
        assert_eq!(frontier.len(), 1);
        assert!(frontier[0].1 == *retained);
        let remaining = exit_completion_room(&rows, &applied).unwrap();
        // One entry-residual refund; seven unknown Move continuations;
        // four retained-Active exit facts; two possible source-pool Merges.
        // Neither a prospective Move result nor a missing residual is invented.
        assert_eq!(remaining, 1 + 7 + 4 + 2);
        let capacity = Capacity::DposB03Local;
        assert_eq!(
            (capacity.max_local_payments(), capacity.max_payments()),
            (16, 512)
        );
        assert_eq!(rows.len() + remaining, 17);
        assert_eq!(rows.len() + remaining + P8_LOCAL_COMPLETIONS, 29);
        let slots = capacity.max_slots();
        let certificate = 41 + AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
        let actual = bytes
            .iter()
            .map(|raw| raw.len() + 3 * certificate + 128)
            .sum::<usize>();
        let check = |authored, local| {
            check_p8_dependency_capacity_with_capacity(
                authored,
                rows.len(),
                local,
                actual,
                per,
                false,
                remaining,
                capacity,
            )
        };
        assert!(
            check(rows.len(), actual).is_err(),
            "17 exact future facts exceed 16 even without blanket padding"
        );
        // Count and byte headroom remain independent requirements; these are
        // boundary arithmetic over the same actual fourteen-fact promise.
        let available = capacity.max_local_payments() - remaining;
        let local_bytes = capacity.max_origin_dependency_bytes() - remaining * per;
        assert!(check(available, local_bytes).is_ok());
        assert!(check(available + 1, local_bytes).is_err());
        assert!(check(available, local_bytes + 1).is_err());
        for event in [
            Event::Reserve(bytes[2].clone()),
            Event::Publish {
                payment: bytes[2].clone(),
                rc: vec![],
            },
        ] {
            assert!(optional_completion_padding(true, &event, capacity).unwrap());
            assert!(optional_completion_padding(true, &event, Capacity::Legacy).unwrap());
            assert!(optional_completion_padding(true, &event, Capacity::DposS06Local).unwrap());
        }
    }

    #[test]
    #[ignore = "read-only regression over the selected B05 retained genuine owner candidates"]
    fn b03_request_exit_prepays_three_continuations_without_blanket_padding() {
        use cec_nam::{
            dpos::{Action, Statement},
            operation::{Candidate, Kind},
        };
        use std::fs;
        let root = std::path::PathBuf::from(std::env::var_os("CEC_B05_CAPACITY_ROOT").unwrap());
        assert_eq!(root.canonicalize().unwrap(), root);
        let mut rows = Vec::new();
        let mut lengths = Vec::new();
        let mut request = None;
        for entry in fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if !path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("owner-candidate-")
            {
                continue;
            }
            assert_eq!(path.canonicalize().unwrap(), path);
            let bytes = fs::read(path).unwrap();
            let candidate = Candidate::decode(&bytes).unwrap();
            let tx = candidate.identity().unwrap();
            let Kind::DposClaim { statement } = candidate.body.kind else {
                panic!("expected retained owner claim");
            };
            let statement = Statement::decode(&statement).unwrap();
            if !matches!(statement.action, Action::Adopt | Action::RequestExit) {
                continue;
            }
            if statement.action == Action::RequestExit {
                assert!(request.replace((tx, bytes.clone())).is_none());
            }
            lengths.push(bytes.len());
            rows.push((tx, statement));
        }
        assert_eq!(rows.len(), 2, "exact original adoption and refused exit");
        let (request_tx, request) = request.unwrap();
        let remaining = exit_completion_room(&rows, &|tx| *tx != request_tx).unwrap();
        assert_eq!(
            remaining, 3,
            "RealizeExit, Settle and Redeem remain promised"
        );
        let capacity = Capacity::DposB03Local;
        assert_eq!(capacity.max_local_payments(), 16);
        assert_eq!(rows.len() + remaining + P8_LOCAL_COMPLETIONS, 17);
        let slots = capacity.max_slots();
        let cert = 41 + AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
        let actual = lengths.iter().map(|len| len + 3 * cert + 128).sum();
        for event in [
            Event::Reserve(request.clone()),
            Event::Publish {
                payment: request,
                rc: vec![],
            },
        ] {
            let padding = optional_completion_padding(true, &event, capacity).unwrap();
            assert!(!padding);
            assert!(
                check_p8_dependency_capacity_with_capacity(
                    2, 2, actual, actual, per, padding, remaining, capacity
                )
                .is_ok()
            );
            assert!(
                check_p8_dependency_capacity_with_capacity(
                    2, 2, actual, actual, per, true, remaining, capacity
                )
                .is_err()
            );
            assert!(optional_completion_padding(true, &event, Capacity::Legacy).unwrap());
            assert!(optional_completion_padding(true, &event, Capacity::DposS06Local).unwrap());
        }
        // The selected fact limit, byte limits and all three future slots still
        // apply independently after deleting only the duplicate blanket margin.
        let check = |a, d, l, g| {
            check_p8_dependency_capacity_with_capacity(a, d, l, g, per, false, remaining, capacity)
        };
        let a = capacity.max_local_payments() - remaining;
        let d = capacity.max_payments() - remaining;
        let l = capacity.max_origin_dependency_bytes() - remaining * per;
        let g = capacity.global_dependency_bytes() - remaining * per;
        assert!(check(a, d, l, g).is_ok());
        for (a, d, l, g) in [
            (a + 1, d, l, g),
            (a, d + 1, l, g),
            (a, d, l + 1, g),
            (a, d, l, g + 1),
        ] {
            assert!(check(a, d, l, g).is_err());
        }
    }
    #[test]
    fn b03_prepaid_deposit_completion_fits_selected_origin_and_refuses_exhaustion() {
        let capacity = Capacity::DposB03Local;
        let slots = capacity.max_slots();
        let cert = 41 + AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
        let original = cec_nam::operation::MAX_CANDIDATE + 3 * cert + 128;
        // One exact old payment plus the funded entry's full eleven future
        // branches are prepaid before admission. No generic twelve is added.
        assert!(
            check_p8_dependency_capacity_with_capacity(
                1, 1, original, original, per, false, 11, capacity,
            )
            .is_ok()
        );
        assert!(
            check_p8_dependency_capacity_with_capacity(
                1, 1, original, original, per, true, 11, capacity,
            )
            .is_err()
        );
        let exact = capacity.max_origin_dependency_bytes() - 11 * per;
        assert!(
            check_p8_dependency_capacity_with_capacity(
                1, 1, exact, exact, per, false, 11, capacity,
            )
            .is_ok()
        );
        assert!(
            check_p8_dependency_capacity_with_capacity(
                1,
                1,
                exact + 1,
                exact + 1,
                per,
                false,
                11,
                capacity,
            )
            .is_err()
        );
        assert!(
            check_p8_dependency_capacity_with_capacity(
                1,
                1,
                original,
                original,
                per,
                false,
                capacity.max_local_payments(),
                capacity,
            )
            .is_err()
        );
    }
    #[test]
    fn s06_pending_transition_refuses_conflicting_unreleased_seals() {
        use cec_core::certificate::Roster;
        let keys = (1..=4)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .map(|key| (key.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let old = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
        let report = |height, snapshot, reference| {
            let target = Roster::from_weighted_keys(&members, height, snapshot).unwrap();
            let transition = Transition::new(
                cec_core::wire::Context {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                },
                &old,
                &target,
                reference,
            )
            .unwrap();
            let mut report = FinancialReport {
                transition,
                signer: 0,
                cut: 1,
                projection: Default::default(),
                dependencies: vec![],
                signature: [0; 64],
            };
            report.signature = keys[0]
                .sign(
                    &report
                        .statement_with_capacity(Capacity::DposS06Local)
                        .unwrap(),
                )
                .to_bytes();
            report
                .verify_with_capacity(&old, &target, Capacity::DposS06Local)
                .unwrap();
            report
        };
        let first = report(7, [5; 32], [6; 32]);
        let second = report(12, [7; 32], [8; 32]);
        let first_id = first.transition.id().unwrap();
        let mut state = FinancialState::default();
        assert!(state.pending_transition().unwrap().is_none());
        state.seals.insert(first_id, first.clone());
        assert_eq!(state.pending_transition().unwrap(), Some(&first.transition));
        state
            .seals
            .insert(second.transition.id().unwrap(), second.clone());
        assert!(matches!(
            state.pending_transition(),
            Err(StoreError::Integrity)
        ));
        state.seals.remove(&first_id);
        assert_eq!(
            state.pending_transition().unwrap(),
            Some(&second.transition)
        );
    }
    /// Genuine protocol signatures; candidate facts are COMPONENT DATA, with no
    /// proof, history, wallet or monetary execution. The joined P4 history owns
    /// those boundaries. This exercises the unchanged predecessor completion gate.
    #[test]
    fn s08_p4_unfinished_four_to_four_cut_survives_later_three_member_target() {
        use cec_core::certificate::Roster;
        let capacity = Capacity::Legacy;
        let context = cec_core::wire::Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let keys = (1..=4)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .map(|k| (k.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let old = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
        let rotated = Roster::from_weighted_keys(&members, 7, [5; 32]).unwrap();
        let mut removed_members = members.clone();
        removed_members[3].1 = 0;
        let removed = Roster::from_weighted_keys(&removed_members, 10, [6; 32]).unwrap();
        let first = Transition::new(context, &old, &rotated, [7; 32]).unwrap();
        let second = Transition::new(context, &rotated, &removed, [8; 32]).unwrap();
        let overtaking = Transition::new(context, &old, &removed, [9; 32]).unwrap();
        let candidate = PaymentFacts {
            tx: [20; 32],
            nullifiers: vec![[21; 32]],
            output_count: 1,
            authority: None,
        };
        let mut states = Vec::new();
        let mut reports = Vec::new();
        for (signer, key) in keys.iter().enumerate() {
            let mut state = LocalState::new(context, 0, &old).unwrap();
            state.enable_handover_with_capacity(capacity).unwrap();
            state.reserve(&candidate).unwrap();
            state.transition_authority(&rotated).unwrap();
            let projection = state
                .seal_handover_with_capacity(&first, signer as u32, 1, capacity)
                .unwrap();
            let mut report = FinancialReport {
                transition: first.clone(),
                signer: signer as u32,
                cut: 1,
                projection,
                dependencies: vec![],
                signature: [0; 64],
            };
            report.signature = key
                .sign(&report.statement_with_capacity(capacity).unwrap())
                .to_bytes();
            report
                .verify_with_capacity(&old, &rotated, capacity)
                .unwrap();
            reports.push(report);
            states.push(state);
        }
        let manifest =
            Manifest::new_with_capacity(reports.clone(), &old, &rotated, capacity).unwrap();
        let root = manifest.root_with_capacity(capacity).unwrap();
        let mut knowledge = FinancialState::default();
        knowledge
            .seals
            .insert(first.id().unwrap(), reports[0].clone());
        knowledge
            .installs
            .insert(first.id().unwrap(), manifest.clone());
        states[0]
            .install_handover_with_capacity(&manifest, 0, capacity)
            .unwrap();
        for (signer, state) in states.iter_mut().enumerate() {
            state.transition_authority(&removed).unwrap();
            assert_eq!(state.pending_handover_transition(), Some(&first));
            assert!(!state.financial_ready());
            assert_eq!(
                state
                    .seal_handover_with_capacity(&first, signer as u32, 1, capacity)
                    .unwrap(),
                reports[signer].projection
            );
            assert!(
                state
                    .seal_handover_with_capacity(&overtaking, signer as u32, 2, capacity)
                    .is_err()
            );
            assert!(
                state
                    .seal_handover_with_capacity(&second, signer as u32, 2, capacity)
                    .is_err()
            );
            assert!(state.reserve(&candidate).is_err());
        }
        assert_eq!(knowledge.pending_transition().unwrap(), Some(&first));
        assert_eq!(knowledge.installed_root(capacity).unwrap(), Some(root));
        assert_eq!(
            knowledge.seals[&first.id().unwrap()].projection,
            reports[0].projection
        );
        let acks = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| {
                let mut ack = InstallAck {
                    transition: first.clone(),
                    signer: signer as u32,
                    manifest_root: root,
                    signature: [0; 64],
                };
                ack.signature = key.sign(&ack.statement().unwrap()).to_bytes();
                ack
            })
            .collect::<Vec<_>>();
        // Three of the promised four ACKs cannot release the first cut even
        // though only three members remain in the newest native target.
        let incomplete = Completion {
            manifest: manifest.clone(),
            acks: acks[..3].to_vec(),
        };
        assert!(
            states[0]
                .release_handover_with_capacity(&incomplete, capacity)
                .is_err()
        );
        assert_eq!(states[0].pending_handover_transition(), Some(&first));
        let complete = Completion { manifest, acks };
        for (signer, state) in states.iter_mut().enumerate() {
            state
                .install_handover_with_capacity(&complete.manifest, signer as u32, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&complete, capacity)
                .unwrap();
            assert_eq!(state.pending_handover_transition(), None);
            assert_eq!(state.financial_authority_tag(), rotated.authority_tag());
            assert!(!state.financial_ready());
            let projection = state
                .seal_handover_with_capacity(&second, signer as u32, 2, capacity)
                .unwrap();
            assert_eq!(projection.facts, vec![candidate.clone()]);
        }
    }
    #[test]
    fn s06_dependency_budget_keeps_terminal_lanes_and_exact_limits() {
        let capacity = Capacity::DposS06Local;
        let per = 17526;
        let debt = 32;
        let local_slots = debt + P8_LOCAL_COMPLETIONS;
        let global_slots = debt + P8_GLOBAL_COMPLETIONS;
        assert_eq!((P8_LOCAL_COMPLETIONS, P8_GLOBAL_COMPLETIONS), (12, 48));
        assert_eq!(
            (
                capacity.local_dependency_bytes(),
                capacity.global_dependency_bytes()
            ),
            (1024 * 1024, 4 * 1024 * 1024)
        );
        let a = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
        let d = cec_core::handover::MAX_PAYMENTS - global_slots;
        let l = capacity.local_dependency_bytes() - local_slots * per;
        let g = capacity.global_dependency_bytes() - global_slots * per;
        let check = |a, d, l, g| {
            check_p8_dependency_capacity_with_capacity(a, d, l, g, per, true, debt, capacity)
        };
        assert!(check(a, d, l, g).is_ok());
        for (a, d, l, g) in [
            (a + 1, d, l, g),
            (a, d + 1, l, g),
            (a, d, l + 1, g),
            (a, d, l, g + 1),
        ] {
            assert!(check(a, d, l, g).is_err());
        }
        assert!(check_p8_dependency_capacity(a, d, l, g, per, true, debt).is_err());
        // No allocation or saturating subtraction may hide overflow.
        assert!(check(0, 0, usize::MAX, 0).is_err());
        assert!(
            check_p8_dependency_capacity_with_capacity(0, 0, 0, 0, per, true, usize::MAX, capacity)
                .is_err()
        );
    }

    #[test]
    fn s06_control_budget_reserves_report_framing_and_journal_delta() {
        use cec_core::pndr_s28_capacity::DposS06Local;
        let legacy = Capacity::Legacy;
        let s06 = Capacity::DposS06Local;
        // The independent field maxima still use all four original slots.
        let projection = b"CEC-HANDOVER-SAFETY-v3\0".len()
            + 8
            + 8
            + 1
            + 4 * 4
            + 256 * (32 + 1 + 3 * 32 + 1 + 41 + 1)
            + 256 * 64 * 75
            + s06.max_intents() * 73
            + 256 * 129;
        let transition = b"CEC-HANDOVER-TRANSITION-v2\0".len() + 96 + 2 * (40 + 4 * 40) + 32;
        let framing =
            b"CEC-HANDOVER-REPORT-v2\0".len() + 4 + transition + 4 + 8 + 4 + 4 + 256 * 4 + 64;
        assert_eq!(framing, 1690);
        assert_eq!((s06.max_transitions(), s06.max_intents()), (50, 39_168));
        assert_eq!(projection, 4_165_176);
        assert_eq!(
            projection,
            DposS06Local::MAX_HANDOVER_ENCODED_PROJECTION_BYTES
        );
        assert_eq!(s06.max_projection_bytes(), 4 * 1024 * 1024);
        assert_eq!(
            projection + framing + s06.global_dependency_bytes(),
            s06.max_report_bytes()
        );
        assert_eq!(s06.max_report_bytes(), 8_361_170);
        assert_eq!(s06.max_manifest_bytes(), 33_448_776);
        assert_eq!(s06.max_completion_bytes(), 33_452_872);
        assert_eq!(legacy.max_transitions(), 8);
        assert_eq!(legacy.max_report_bytes(), 4 * 1024 * 1024);
        // A fifty-first authority allowance would break both structural and
        // atomic-record limits. Do not round the selected report up to 8MiB.
        let next_projection = projection + 256 * 3 * 73;
        let next_report = next_projection + framing + s06.global_dependency_bytes();
        let next_completion = 4 * next_report + 8192;
        assert!(next_projection > s06.max_projection_bytes());
        assert!(2 * next_completion + 64 * 1024 > codec::MAX_RECORD_BYTES);
        assert_eq!(2 * s06.max_completion_bytes() + 64 * 1024, 66_971_280);
        assert!(2 * s06.max_completion_bytes() + 64 * 1024 < codec::MAX_RECORD_BYTES);

        let control = u64::from(s06.max_transitions())
            * (4 * s06.max_report_bytes()
                + 2 * s06.max_manifest_bytes()
                + 2 * s06.max_completion_bytes()
                + 64 * 1024) as u64;
        assert_eq!(control, 8_365_675_600);
        let continuation = s06_continuation_headroom(67_000, 50).unwrap();
        assert_eq!(continuation, 13_090_415_616);
        assert!(s06_continuation_headroom(67_000, 51).is_err());
        assert!(s06_continuation_headroom(usize::MAX, 50).is_err());
        // Complete five-block native-domain reservation: four original pools
        // and signer slots, 4096 claim slots, and 821 power-history slots.
        // Writer fixtures independently check this against the real ledger.
        let native_state = 6_295_008u64;
        let native = DposS06Local::MAX_NATIVE_HEIGHT
            * (native_state
                + cec_ledger::MAX_REGISTRY_STATE_BYTES as u64
                + 4 * cec_ledger::NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES as u64
                + 64 * 1024);
        assert_eq!(native, 38_067_159_040);
        let phase_work = 16 * s06.global_dependency_bytes() as u64
            + 256 * (16 * DposS06Local::MAX_HANDOVER_CERTIFICATE_BYTES as u64 + 64 * 1024);
        let credit =
            control + continuation + native + phase_work + 8 * 1024 * 1024 + 2 * 131_072 + 4096;
        assert_eq!(credit, 59_617_175_632);
        let ceiling = 64 * 1024 * 1024 * 1024;
        let journal = ceiling - credit;
        assert_eq!(journal, 9_102_301_104);
        assert!(check_journal_headroom(journal, credit, ceiling).is_ok());
        assert!(check_journal_headroom(journal + 1, credit, ceiling).is_err());
        assert!(check_journal_headroom(u64::MAX, 1, u64::MAX).is_err());
    }
    #[test]
    fn s06_maximum_controls_and_continuation_credit_cover_actual_encoded_batches() {
        use cec_core::pndr_s28_capacity::DposS06Local;
        use cec_core::{
            certificate::{AuthorityTag, Certificate, Roster, Vote},
            conditional::ConditionalBinding,
            handover::{Report, SafetyProjection},
            wire::Context,
        };
        let capacity = Capacity::DposS06Local;
        let keys = (1..=4)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .map(|k| (k.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let old = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
        let next = Roster::from_weighted_keys(&members, 2, [5; 32]).unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let transition = Transition::new(context, &old, &next, [6; 32]).unwrap();
        let reports = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| {
                let mut report = Report {
                    transition: transition.clone(),
                    signer: signer as u32,
                    cut: 1,
                    projection: SafetyProjection::default(),
                    dependencies: vec![],
                    signature: [0; 64],
                };
                let pieces = capacity
                    .max_report_bytes()
                    .div_ceil(cec_core::handover::MAX_DEPENDENCY_BYTES);
                let base = report.encode_with_capacity(capacity).unwrap().len();
                let mut remaining = capacity.max_report_bytes() - base - pieces * 4;
                for _ in 0..pieces {
                    let length = remaining.min(cec_core::handover::MAX_DEPENDENCY_BYTES);
                    report.dependencies.push(vec![7; length]);
                    remaining -= length;
                }
                assert_eq!(remaining, 0);
                report.signature = key
                    .sign(&report.statement_with_capacity(capacity).unwrap())
                    .to_bytes();
                assert_eq!(
                    report.encode_with_capacity(capacity).unwrap().len(),
                    capacity.max_report_bytes()
                );
                report
            })
            .collect();
        // Framing DATA uses authentic signatures. Deliberately padded dependency
        // bytes do not claim monetary validity or writer dependency admission.
        let manifest = Manifest::new_with_capacity(reports, &old, &next, capacity).unwrap();
        let root = manifest.root_with_capacity(capacity).unwrap();
        let acks = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| {
                let mut ack = InstallAck {
                    transition: transition.clone(),
                    signer: signer as u32,
                    manifest_root: root,
                    signature: [0; 64],
                };
                ack.signature = key.sign(&ack.statement().unwrap()).to_bytes();
                ack
            })
            .collect();
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&old, &next, capacity)
            .unwrap();
        let raw = completion.encode_with_capacity(capacity).unwrap();
        assert!(raw.len() <= capacity.max_completion_bytes());
        let event = Event::FinancialRelease(raw.clone());
        let records = vec![
            Record::new("meta", financial_key(b"release", [8; 32]), raw),
            Record::new("meta", codec::event_key(1), event.encode().unwrap()),
        ];
        let checked = codec::CheckedRecords::new(records.clone()).unwrap();
        assert_eq!(
            checked.encoded_len() as usize,
            codec::encode_records(&records).unwrap().len()
        );
        assert!(
            checked.encoded_len() + 190 <= 2 * capacity.max_completion_bytes() as u64 + 64 * 1024
        );
        assert_eq!(2 * capacity.max_completion_bytes() + 64 * 1024, 66_971_280);
        // Exercise the actual aggregate codec boundary, including its framing.
        let mut exact = records;
        let extra = Record::new("meta", b"boundary".to_vec(), Vec::new());
        let extra_framing = 1 + 4 + extra.key.len() + 4;
        let room = codec::MAX_RECORD_BYTES - checked.encoded_len() as usize - extra_framing;
        exact.push(Record {
            value: vec![0; room],
            ..extra
        });
        assert_eq!(
            codec::encode_records(&exact).unwrap().len(),
            codec::MAX_RECORD_BYTES
        );
        exact.last_mut().unwrap().value.push(0);
        assert!(codec::CheckedRecords::new(exact).is_err());

        let tx = [9; 32];
        let votes = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| Vote {
                phase: Phase::Reserve,
                tx,
                signer: signer as u32,
                signature: key
                    .sign(&old.statement(&context, Phase::Reserve, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        let certificate = Certificate::collect(&context, &old, Phase::Reserve, tx, &votes).unwrap();
        let rc = certificate.encode().unwrap();
        assert_eq!(rc.len(), DposS06Local::MAX_HANDOVER_CERTIFICATE_BYTES);
        let binding = ConditionalBinding {
            context: [10; 32],
            target: tx,
            contribution: [11; 32],
            exclusion: [12; 32],
            slot: 0,
        };
        let authority: AuthorityTag = old.authority_tag().unwrap();
        let target = vec![1; 67000];
        let funding = vec![2; 67000];
        let event = Event::ConditionalPublish {
            target: target.clone(),
            payment: funding.clone(),
            rc: rc.clone(),
            binding,
            authority: Some(authority),
        };
        let mut intent = vec![1, 0];
        intent.extend(0u32.to_le_bytes());
        intent.extend(old.statement(
            &context,
            Phase::ConditionalPublish,
            binding.statement_id().unwrap(),
        ));
        let mut records = vec![
            Record::new("tx", tx, target),
            Record::new("tx", binding.contribution, funding),
            Record::new("rc", keyed_variant(tx, &rc), rc),
            Record::new(
                "meta",
                b"nam/conditional-binding/"
                    .iter()
                    .copied()
                    .chain(binding.statement_id().unwrap())
                    .collect::<Vec<_>>(),
                binding.encode().unwrap(),
            ),
            Record::new(
                "meta",
                continuation_key(
                    Phase::ConditionalPublish,
                    binding.statement_id().unwrap(),
                    authority,
                ),
                intent,
            ),
        ];
        for nf in [[13; 32], [14; 32], [15; 32]] {
            records.push(Record::new("reserve_history", nf, binding.contribution));
        }
        for key in [
            b"reserve_count".as_slice(),
            b"reserve_budget",
            b"obligated_leaves",
        ] {
            records.push(Record::new("meta", key, 0u64.to_le_bytes()));
        }
        records.push(Record::new("meta", b"signing_halted", [0]));
        // The same actual event and row shapes as apply_conditional, followed
        // by its journal event; monetary payload bytes here are framing DATA.
        records.push(Record::new(
            "meta",
            codec::event_key(2),
            event.encode().unwrap(),
        ));
        let encoded = codec::encode_records(&records).unwrap();
        let per = s06_continuation_headroom(67000, 0).unwrap() / (3 * 256);
        assert!(encoded.len() as u64 + 190 <= per);
        assert!(check_journal_headroom(0, encoded.len() as u64 + 190, per).is_ok());
        assert!(
            check_journal_headroom(0, encoded.len() as u64 + 190, encoded.len() as u64 + 189)
                .is_err()
        );
    }

    /// The maintained S06 recovery journey retains both owners' independent
    /// rights together. These DATA rows test the existing projection's bound;
    /// they do not authenticate money, proofs or native inclusion.
    #[test]
    fn s06_full_recovery_frontier_exceeds_legacy_dependency_budget() {
        use cec_nam::{
            dpos::{Action, Class, Exposure, Units},
            genesis_partition::Role,
            note::FieldBytes,
        };
        let field = |n| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap()
        };
        let exits = projected_exit_statements();
        let moves = projected_move_statements(true);
        let mut rows = Vec::new();
        // Alice's effective topup remains independently Active; the original
        // genesis operator right is already Reserved for its full exit.
        for (source, role, active, principal, id) in [
            (
                42,
                Role::SelfBond,
                {
                    let mut active = exits[0].1.inputs[0].clone();
                    active.role = Role::SelfBond;
                    active.units = Units::new(7000).unwrap().into();
                    active
                },
                5,
                140,
            ),
            (41, Role::Delegation, moves[0].1.inputs[0].clone(), 20, 142),
        ] {
            let mut deposit = exits[0].1.clone();
            deposit.action = Action::Deposit;
            deposit.entitlement = [source; 32];
            deposit.inputs.clear();
            deposit.nullifiers.clear();
            let mut pending = active.clone();
            pending.role = role;
            pending.class = Class::PendingEntry;
            pending.units = Units::from_atoms(principal).unwrap().into();
            pending.reservation = deposit.entitlement;
            pending.exposures = vec![Exposure::new(deposit.entitlement, pending.units)];
            deposit.outputs = vec![(field(id), pending.clone())];
            rows.push(([id; 32], deposit));
            let mut realize = exits[2].1.clone();
            realize.action = Action::RealizeEntry;
            realize.inputs = vec![pending];
            realize.nullifiers = vec![field(id + 1)];
            realize.outputs = vec![(field(id + 1), active)];
            rows.push(([id + 1; 32], realize));
        }
        let mut operator_exit = exits[0].1.clone();
        operator_exit.nullifiers = vec![field(145)];
        operator_exit.inputs[0].role = Role::SelfBond;
        operator_exit.outputs[0].1.role = Role::SelfBond;
        operator_exit.outputs[0].1.reservation = field(145).bytes();
        rows.push(([145; 32], operator_exit));
        // Bob's proper-half Move is accepted but privately unrealized. The
        // other half is independently split into Active and Reserved rights.
        rows.push(moves[0].clone());
        let mut independent = exits[0].1.clone();
        let remainder = moves[0].1.outputs[0].1.clone();
        independent.inputs = vec![remainder.clone()];
        independent.nullifiers = vec![field(146)];
        let mut active = remainder.clone();
        active.units = Units::new(1250).unwrap().into();
        let mut reserved = active.clone();
        reserved.class = Class::Reserved;
        reserved.reservation = field(146).bytes();
        independent.outputs = vec![(field(147), active), (field(148), reserved)];
        rows.push(([146; 32], independent));
        // The late topup has no E result at the loss: both possible output
        // branches and their eventual same-pool carry merges stay promised.
        let mut late = rows[2].1.clone();
        late.entitlement = [43; 32];
        late.outputs[0].1.pool = [2; 32];
        late.outputs[0].1.units = Units::from_atoms(1).unwrap().into();
        late.outputs[0].1.reservation = late.entitlement;
        late.outputs[0].1.exposures =
            vec![Exposure::new(late.entitlement, late.outputs[0].1.units)];
        rows.push(([149; 32], late));
        let applied = |tx: &Id| *tx != [149; 32];
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        assert_eq!(per, 17526);
        for residual in [false, true] {
            let outputs = moves[1]
                .1
                .outputs
                .iter()
                .filter(|(_, metadata)| residual || metadata.class == Class::Active)
                .map(|(_, metadata)| metadata.clone())
                .collect::<Vec<_>>();
            let debt = exit_completion_room_with_entries(
                &rows,
                &applied,
                &|_| None,
                &|_, _| None,
                &|tx, _| (*tx == moves[0].0).then(|| outputs.clone()),
                &|_, _| None,
            )
            .unwrap();
            assert_eq!(debt, if residual { 32 } else { 29 });
            let local = 8;
            // Even deleting the duplicated third margin cannot fit, before
            // charging one byte of actual retained dependency history.
            assert_eq!((debt + local) * per, if residual { 701040 } else { 648462 });
            assert!(
                check_p8_dependency_capacity(rows.len(), rows.len(), 0, 0, per, true, debt)
                    .is_err()
            );
            // Preserving all three terminal lanes leaves <16KiB at 768KiB
            // in the positive-residual branch, below already-retained history.
            assert_eq!(
                (debt + P8_LOCAL_COMPLETIONS) * per,
                if residual { 771144 } else { 718566 }
            );
            // The finite S06 budget keeps every terminal lane and enough
            // historical envelope for twenty old facts, including the actual
            // outstanding reservation. It does not waive either fact count.
            assert!(
                check_p8_dependency_capacity_with_capacity(
                    20,
                    20,
                    256 * 1024,
                    1024 * 1024,
                    per,
                    true,
                    debt,
                    Capacity::DposS06Local,
                )
                .is_ok()
            );
        }
    }

    fn projected_exit_statements() -> Vec<(Id, cec_nam::dpos::Statement)> {
        use cec_nam::{
            dpos::{Action, Class, Metadata, Units, Witness},
            genesis_partition::Role,
            note::FieldBytes,
        };
        let field = |n| {
            let mut b = [0; 32];
            b[0] = n;
            FieldBytes::new(b).unwrap()
        };
        let active = Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::Active,
            units: Units::new(5000).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        };
        let template = Witness::adoption(
            [2; 32],
            [3; 32],
            [4; 32],
            field(7).field(),
            active.clone(),
            [5; 32],
            field(8),
        )
        .unwrap()
        .statement
        .clone();
        let mut rows = Vec::new();
        for branch in 0..2u8 {
            let mut request = template.clone();
            request.action = Action::RequestExit;
            request.inputs = vec![active.clone()];
            request.nullifiers = vec![field(20 + branch)];
            let mut reserved = active.clone();
            reserved.class = Class::Reserved;
            reserved.units = Units::new(2500).unwrap().into();
            reserved.reservation = field(20 + branch).bytes();
            reserved.effective_height = u64::from(branch) + 1;
            request.outputs = vec![(field(30 + branch), reserved.clone())];
            rows.push(([10 + branch; 32], request));
            let mut predecessor = reserved;
            for (i, action, class) in [
                (0, Action::RealizeExit, Class::Exit),
                (1, Action::Settle, Class::Resolved),
                (2, Action::Redeem, Class::Mature),
            ] {
                let mut s = template.clone();
                s.action = action;
                s.inputs = vec![predecessor.clone()];
                s.nullifiers = vec![field(40 + branch * 3 + i)];
                let mut output = predecessor;
                output.class = class;
                output.reservation = [0; 32];
                output.maturity_seconds = if class == Class::Mature { 0 } else { 604801 };
                s.outputs = vec![(field(50 + branch * 3 + i), output.clone())];
                rows.push(([60 + branch * 3 + i; 32], s));
                predecessor = output;
            }
        }
        // Present requests first, then continuations; production maps are unordered.
        let mut ordered = vec![rows[0].clone(), rows[4].clone()];
        ordered.extend_from_slice(&rows[1..4]);
        ordered.extend_from_slice(&rows[5..8]);
        let mut merge = template;
        merge.action = Action::Merge;
        merge.inputs = vec![
            rows[3].1.outputs[0].1.clone(),
            rows[7].1.outputs[0].1.clone(),
        ];
        merge.nullifiers = vec![field(70), field(71)];
        let mut output = merge.inputs[0].clone();
        output.units = Units::new(904).unwrap().into();
        output.effective_height = 2;
        merge.outputs = vec![(field(72), output)];
        merge.payout_atoms = 1;
        merge.payout_commitment = Some(field(73));
        ordered.push(([80; 32], merge));
        ordered
    }
    #[test]
    fn funded_entry_prepays_unknown_branches_and_trades_exact_successors() {
        use cec_nam::dpos::{Action, Class, Exposure, Units};
        let template = projected_exit_statements();
        let mut deposit = template[0].1.clone();
        let source = [90; 32];
        deposit.action = Action::Deposit;
        deposit.entitlement = source;
        deposit.inputs.clear();
        deposit.nullifiers.clear();
        let mut pending = template[0].1.inputs[0].clone();
        pending.class = Class::PendingEntry;
        pending.units = Units::from_atoms(2).unwrap().into();
        pending.reservation = source;
        pending.exposures = vec![Exposure::new(source, pending.units)];
        deposit.outputs = vec![(template[0].1.outputs[0].0, pending.clone())];
        let mut active = pending.clone();
        active.class = Class::Active;
        active.reservation = [0; 32];
        active.exposures = vec![Exposure::new([91; 32], active.units)];
        let mut residual = active.clone();
        residual.class = Class::EntryResidual;
        residual.units = Units::new(3000).unwrap().into();
        residual.exposures = vec![Exposure::new([91; 32], residual.units)];
        let mut realization = template[2].1.clone();
        realization.action = Action::RealizeEntry;
        realization.genesis_owner = cec_nam::note::FieldBytes::new([0; 32]).unwrap();
        assert!(deposit.genesis_owner != realization.genesis_owner);
        let mut raw_nf = [0; 32];
        raw_nf[0] = 91;
        realization.nullifiers = vec![cec_nam::note::FieldBytes::new(raw_nf).unwrap()];
        realization.inputs = vec![pending];
        realization.outputs = vec![
            (deposit.outputs[0].0, active.clone()),
            (template[2].1.outputs[0].0, residual.clone()),
        ];
        let mut refund = template[3].1.clone();
        refund.action = Action::RefundEntry;
        refund.genesis_owner = realization.genesis_owner;
        raw_nf[0] = 92;
        refund.nullifiers = vec![cec_nam::note::FieldBytes::new(raw_nf).unwrap()];
        refund.inputs = vec![residual.clone()];
        let mut carry = residual.clone();
        carry.class = Class::Mature;
        carry.exposures.clear();
        refund.outputs = vec![(template[3].1.outputs[0].0, carry.clone())];
        let mut request = template[0].1.clone();
        request.inputs = vec![active.clone()];
        request.genesis_owner = realization.genesis_owner;
        let mut reserved = active;
        reserved.class = Class::Reserved;
        reserved.reservation = request.nullifiers[0].bytes();
        request.outputs = vec![(request.outputs[0].0, reserved.clone())];
        let mut rows = vec![
            ([1; 32], deposit),
            ([2; 32], realization),
            ([3; 32], refund),
            ([4; 32], request),
        ];
        let mut predecessor = reserved;
        for (index, action, class) in [
            (0, Action::RealizeExit, Class::Exit),
            (1, Action::Settle, Class::Resolved),
            (2, Action::Redeem, Class::Mature),
        ] {
            let mut next = template[2 + index].1.clone();
            next.action = action;
            next.genesis_owner = cec_nam::note::FieldBytes::new([0; 32]).unwrap();
            next.inputs = vec![predecessor.clone()];
            let mut output = predecessor;
            output.class = class;
            output.reservation = [0; 32];
            if class == Class::Mature {
                output.units = Units::new(1000).unwrap().into();
                output.exposures.clear();
            }
            next.outputs = vec![(next.outputs[0].0, output.clone())];
            rows.push(([5 + index as u8; 32], next));
            predecessor = output;
        }
        let mut merge = template.last().unwrap().1.clone();
        merge.genesis_owner = cec_nam::note::FieldBytes::new([0; 32]).unwrap();
        merge.inputs = vec![carry, predecessor.clone()];
        predecessor.units = Units::new(4000).unwrap().into();
        merge.outputs = vec![(merge.outputs[0].0, predecessor)];
        rows.push(([8; 32], merge));
        for count in 1..=rows.len() {
            let applied = rows[..count - 1]
                .iter()
                .map(|(tx, _)| *tx)
                .collect::<BTreeSet<_>>();
            assert_eq!(
                exit_completion_room(&rows[..count], &|tx| applied.contains(tx)).unwrap(),
                8 - count,
                "retained count {count}"
            );
        }
        // A proof-valid but currently refused entry exit cannot trade away
        // the accepted Active branch's prepaid full-exit promise.
        let applied = rows[..3].iter().map(|(tx, _)| *tx).collect::<BTreeSet<_>>();
        let filtered = target_completion_statements(
            &rows[..4],
            &|tx| applied.contains(tx),
            &|_| None,
            &|_| false,
        );
        assert_eq!(
            exit_completion_room(&filtered, &|tx| applied.contains(tx)).unwrap(),
            5
        );
        let no = |_: &Id| false;
        assert_eq!(
            exit_note_reserve(0, &rows[..1], &no, &no, &no, &|_| false).unwrap(),
            11
        );
        // An unknown E result keeps both branches. Only the authenticated
        // NO_ENTRY shape may remove Active work; it still promises a refund.
        let unknown = exit_completion_room_with_entries(
            &rows[..1],
            &no,
            &|_| None,
            &|_, _| None,
            &|_, _| None,
            &|_, _| None,
        )
        .unwrap();
        let no_entry = exit_completion_room_with_entries(
            &rows[..1],
            &no,
            &|_| None,
            &|_, _| None,
            &|_, _| None,
            &|_, _| Some(vec![residual.clone()]),
        )
        .unwrap();
        assert_eq!(unknown, 7);
        assert_eq!(no_entry, 2);
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        assert!(
            check_p8_dependency_capacity(
                64 - unknown,
                256 - unknown,
                LOCAL_DEPENDENCY_BYTES - unknown * per,
                GLOBAL_DEPENDENCY_BYTES - unknown * per,
                per,
                false,
                unknown
            )
            .is_ok()
        );
        assert!(
            check_p8_dependency_capacity(65 - unknown, 256 - unknown, 0, 0, per, false, unknown)
                .is_err()
        );
    }
    // DATA projections exercise finite occupancy, not monetary validity. The
    // joined genuine fixture checks the same public shapes through the writer.
    fn projected_move_statements(partial: bool) -> Vec<(Id, cec_nam::dpos::Statement)> {
        use cec_nam::dpos::{Action, Class, Units};
        let rows = projected_exit_statements();
        let mut request = rows[0].1.clone();
        request.action = Action::RequestMove;
        request.move_destination = Some([2; 32]);
        request.outputs[0].1.class = Class::MoveReserved;
        request.outputs[0].1.units = if partial {
            Units::new(2500).unwrap().into()
        } else {
            request.inputs[0].units
        };
        if partial {
            let mut remainder = request.inputs[0].clone();
            remainder.units = Units::new(2500).unwrap().into();
            remainder.target_lineage = request.nullifiers[0].bytes();
            request
                .outputs
                .insert(0, (rows[1].1.outputs[0].0, remainder));
        }
        let mut realization = rows[1].1.clone();
        realization.action = Action::RealizeMove;
        realization.move_destination = None;
        realization.inputs = vec![request.outputs.last().unwrap().1.clone()];
        let mut destination = request.inputs[0].clone();
        destination.pool = [2; 32];
        destination.units = request.outputs.last().unwrap().1.units;
        destination.move_lineage = [31; 32];
        let mut residual = destination.clone();
        residual.pool = request.inputs[0].pool;
        residual.class = Class::Exit;
        residual.units = Units::new(1).unwrap().into();
        residual.maturity_seconds = 604801;
        realization.outputs = vec![
            (rows[2].1.outputs[0].0, destination),
            (rows[3].1.outputs[0].0, residual),
        ];
        vec![(rows[0].0, request), (rows[1].0, realization)]
    }

    #[test]
    fn a4_retained_move_uses_typed_branches_without_duplicate_padding() {
        use cec_nam::{
            dpos::{Action, Class},
            operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
        };
        // Public DATA only. Proof/signing/E authentication remain in the owning
        // paths; an unobserved E supplies no canonical outputs to this quote.
        let encode = |s: &cec_nam::dpos::Statement| {
            let context = Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            };
            let mut statement = s.clone();
            statement.nam_context = context.identity();
            statement.entitlement = [0; 32];
            statement.genesis_owner = cec_nam::note::FieldBytes::new([0; 32]).unwrap();
            statement.root = statement.native_root;
            Candidate {
                body: Body {
                    context,
                    root: statement.native_root,
                    nullifiers: statement.nullifiers.clone(),
                    outputs: vec![],
                    fee: 0,
                    admission: AdmissionPolicy::NoExpiration,
                    kind: Kind::DposClaim {
                        statement: statement.encode().unwrap(),
                    },
                },
                proof: vec![1],
                signature: None,
            }
            .encode()
            .unwrap()
        };
        for partial in [false, true] {
            let rows = projected_move_statements(partial);
            let raw = encode(&rows[0].1);
            for event in [
                Event::Reserve(raw.clone()),
                Event::Publish {
                    payment: raw.clone(),
                    rc: vec![],
                },
            ] {
                assert_eq!(
                    retained_move_padding(true, true, &event).unwrap(),
                    Some(false)
                );
                assert_eq!(retained_move_padding(true, false, &event).unwrap(), None);
                assert_eq!(retained_move_padding(false, true, &event).unwrap(), None);
                assert!(optional_completion_padding(true, &event, Capacity::DposB03Local).unwrap());
            }
            let unknown = exit_completion_room(&rows[..1], &|_| false).unwrap();
            // Realize1 + destination exit4 + residual2; a partial source adds
            // Active exit4 and its same-source carry Merge1.
            assert_eq!(unknown, if partial { 12 } else { 7 });
            let cap = Capacity::DposB03Local;
            let cert = 41 + AuthorityTag::SIZE + cap.max_slots().div_ceil(8) + 64 * cap.max_slots();
            let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
            assert_eq!(per, 22911);
            // Adopt + Request remain occupied. Fresh-work counters are intact.
            check_p8_dependency_capacity_with_capacity(
                2,
                2,
                2 * per,
                2 * per,
                per,
                false,
                unknown,
                cap,
            )
            .unwrap();
            assert!(
                check_p8_dependency_capacity_with_capacity(
                    2,
                    2,
                    2 * per,
                    2 * per,
                    per,
                    true,
                    unknown,
                    cap
                )
                .is_err()
            );
            let local = cap.max_origin_dependency_bytes() - unknown * per;
            let global = cap.global_dependency_bytes() - unknown * per;
            let authored = cap.max_local_payments() - unknown;
            let dependencies = cap.max_payments() - unknown;
            check_p8_dependency_capacity_with_capacity(
                authored,
                dependencies,
                local,
                global,
                per,
                false,
                unknown,
                cap,
            )
            .unwrap();
            for (a, d, l, g) in [
                (authored + 1, dependencies, local, global),
                (authored, dependencies + 1, local, global),
                (authored, dependencies, local + 1, global),
                (authored, dependencies, local, global + 1),
            ] {
                assert!(
                    check_p8_dependency_capacity_with_capacity(
                        a, d, l, g, per, false, unknown, cap
                    )
                    .is_err()
                );
            }
            let accepted = |tx: &Id| *tx == rows[0].0;
            let outputs = rows[1]
                .1
                .outputs
                .iter()
                .map(|(_, m)| m.clone())
                .collect::<Vec<_>>();
            let quote = |outputs: Option<Vec<cec_nam::dpos::Metadata>>| {
                exit_completion_room_with_moves(
                    &rows[..1],
                    &accepted,
                    &|_| None,
                    &|_, _| None,
                    &|_, _| outputs.clone(),
                )
                .unwrap()
            };
            assert_eq!(quote(None), unknown); // Missing/wrong E never drops debt.
            assert_eq!(quote(Some(outputs.clone())), unknown);
            assert_eq!(
                quote(Some(vec![outputs[0].clone()])),
                unknown - if partial { 3 } else { 2 }
            );
            let retained = target_completion_statements(&rows, &accepted, &|_| None, &|_| false);
            assert_eq!(retained.len(), 1); // Proof-only realization cannot release work.
            let realized = target_completion_statements(
                &rows,
                &accepted,
                &|input| (*input == rows[1].1.inputs[0]).then(|| outputs.clone()),
                &|_| false,
            );
            assert_eq!(
                exit_completion_room(&realized, &accepted).unwrap(),
                unknown - 1
            );
            assert_eq!(
                retained_move_padding(true, true, &Event::Reserve(encode(&rows[1].1))).unwrap(),
                None
            );
            // An unsupported shape keeps the old margin even if it decodes.
            let mut malformed = rows[0].1.clone();
            malformed.outputs.last_mut().unwrap().1.pool = [3; 32];
            assert!(!move_request_metadata_matches(&malformed));
            assert_eq!(
                retained_move_padding(true, true, &Event::Reserve(encode(&malformed))).unwrap(),
                None
            );
            assert_eq!(rows[0].1.action, Action::RequestMove);
            assert_eq!(outputs[0].class, Class::Active);
            assert_ne!(outputs[0].pool, outputs[1].pool);
        }
        check_fresh_optional_capacity(true, 2, Some(2)).unwrap();
        assert!(check_fresh_optional_capacity(true, 3, Some(2)).is_err());
    }

    #[test]
    fn p9_unknown_move_keeps_max_alternative_and_exact_original_source() {
        use cec_nam::dpos::Action;
        let rows = projected_move_statements(true);
        assert!(move_request_metadata_matches(&rows[0].1));
        let no = |_: &Id| false;
        assert_eq!(exit_completion_room(&rows[..1], &no).unwrap(), 12);
        let mut alternatives = vec![projected_exit_statements()[0].clone(), rows[0].clone()];
        alternatives[0].0 = [240; 32];
        for _ in 0..2 {
            assert_eq!(exit_completion_room(&alternatives, &no).unwrap(), 12);
            // Canonical acceptance of the competing ordinary policy selects
            // only that policy, rather than adding a fictitious second asset.
            assert_eq!(
                exit_completion_room(&alternatives, &|tx| *tx == [240; 32]).unwrap(),
                3
            );
            alternatives.reverse();
        }
        let dependencies = alternatives
            .iter()
            .map(|(tx, s)| HorizonDependency {
                tx: *tx,
                native_nullifiers: vec![],
                claim: Some(s.clone()),
            })
            .collect::<Vec<_>>();
        let one = vec![HorizonDependency {
            tx: rows[0].0,
            native_nullifiers: vec![],
            claim: Some(rows[0].1.clone()),
        }];
        let pending = pending_horizon_blocks(&one, &no, &no, &no, &no, &|_| false).unwrap();
        assert_eq!(
            pending_horizon_blocks(&dependencies, &no, &no, &no, &no, &|_| false).unwrap(),
            pending
        );
        check_completion_block_budget(100, 100 + pending as u64, 0, pending).unwrap();
        assert!(check_completion_block_budget(100, 99 + pending as u64, 0, pending).is_err());
        let mut inherited = rows[0].1.clone();
        inherited.inputs[0].move_lineage = [77; 32];
        // Learning an optional move with unconfirmed economics cannot erase
        // its request obligation merely because the source has prior lineage.
        let projected =
            target_completion_statements(&[(rows[0].0, inherited)], &no, &|_| None, &|_| false);
        assert_eq!(projected[0].1.action, Action::RequestMove);
    }

    #[test]
    fn p9_move_result_branches_and_proof_only_observation_preserve_debt() {
        use cec_nam::dpos::{Action, Class};
        let rows = projected_move_statements(true);
        let accepted_request = |tx: &Id| *tx == rows[0].0;
        let no_outputs = |_: &cec_nam::dpos::Metadata| None;
        // A genuine owner proof with unknown economics cannot select a result.
        let unknown =
            target_completion_statements(&rows, &accepted_request, &no_outputs, &|_| false);
        assert_eq!(unknown.len(), 1);
        assert_eq!(
            exit_completion_room(&unknown, &accepted_request).unwrap(),
            12
        );
        let exact = rows[1]
            .1
            .outputs
            .iter()
            .map(|(_, m)| m.clone())
            .collect::<Vec<_>>();
        let known = target_completion_statements(
            &rows,
            &accepted_request,
            &|input| (*input == rows[1].1.inputs[0]).then(|| exact.clone()),
            &|_| false,
        );
        assert_eq!(known.len(), 2);
        // One retained realization occupies its prepaid row; both Active
        // source/destination futures, residual chain and source Merge remain.
        assert_eq!(exit_completion_room(&known, &accepted_request).unwrap(), 11);
        let result_room = |outputs: Vec<cec_nam::dpos::Metadata>| {
            exit_completion_room_with_moves(
                &rows[..1],
                &accepted_request,
                &|_| None,
                &|_, _| None,
                &|_, _| Some(outputs.clone()),
            )
            .unwrap()
        };
        assert_eq!(result_room(exact.clone()), 12);
        // Authenticated R=0 removes just the residual chain/carry work.
        assert_eq!(result_room(vec![exact[0].clone()]), 9);
        let mut returned = rows[1].1.inputs[0].clone();
        returned.class = Class::Active;
        returned.reservation = [0; 32];
        returned.move_lineage = [31; 32];
        assert_eq!(result_room(vec![returned]), 10);
        let frontier = target_active_frontier(&known, &accepted_request).unwrap();
        assert_eq!(frontier.len(), 2);
        assert!(frontier.iter().any(|(_, m)| m.pool == [1; 32]));
        assert!(frontier.iter().any(|(_, m)| m.pool == [2; 32]));
        assert!(exit_predecessor_retained(
            &rows[1].1,
            &known,
            &accepted_request
        ));
        let mut wrong = rows[1].1.clone();
        wrong.binding = [99; 32];
        assert!(!exit_predecessor_retained(
            &wrong,
            &known,
            &accepted_request
        ));
        let mut settle = rows[1].1.clone();
        settle.action = Action::Settle;
        settle.inputs = vec![exact[1].clone()];
        assert!(exit_predecessor_retained(&settle, &known, &|_| true));
    }

    #[test]
    fn p9_source_destination_residual_and_source_carry_trade_one_fact_each() {
        use cec_nam::dpos::{Action, Class, Units};
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            cec_nam::note::FieldBytes::new(bytes).unwrap()
        };
        let mut rows = projected_move_statements(true);
        let mut next = 100u8;
        let source = rows[0].1.outputs[0].1.clone();
        let destination = rows[1].1.outputs[0].1.clone();
        let residual = rows[1].1.outputs[1].1.clone();
        let mut source_mature = Vec::new();
        // The residual owes Settle/Redeem; each Active branch additionally
        // owes its full ordinary request/realization before those same facts.
        for initial in [residual, source, destination] {
            let source_pool = initial.pool == [1; 32];
            let mut predecessor = initial;
            let actions = if predecessor.class == Class::Active {
                vec![
                    Action::RequestExit,
                    Action::RealizeExit,
                    Action::Settle,
                    Action::Redeem,
                ]
            } else {
                vec![Action::Settle, Action::Redeem]
            };
            for action in actions {
                let before = exit_completion_room(&rows, &|_| true).unwrap();
                let mut statement = rows[1].1.clone();
                statement.action = action;
                statement.inputs = vec![predecessor.clone()];
                statement.nullifiers = vec![field(next)];
                let mut output = predecessor;
                output.class = match action {
                    Action::RequestExit => Class::Reserved,
                    Action::RealizeExit => Class::Exit,
                    Action::Settle => Class::Resolved,
                    Action::Redeem => Class::Mature,
                    _ => unreachable!(),
                };
                output.reservation = if action == Action::RequestExit {
                    field(next).bytes()
                } else {
                    [0; 32]
                };
                output.maturity_seconds = if matches!(output.class, Class::Exit | Class::Resolved) {
                    604801
                } else {
                    0
                };
                statement.outputs = vec![(field(next + 1), output.clone())];
                rows.push(([next; 32], statement));
                next += 2;
                assert_eq!(exit_completion_room(&rows, &|_| true).unwrap(), before - 1);
                predecessor = output;
            }
            if source_pool {
                source_mature.push(predecessor);
            }
        }
        assert_eq!(exit_completion_room(&rows, &|_| true).unwrap(), 1);
        let mut merge = rows[1].1.clone();
        merge.action = Action::Merge;
        merge.inputs = source_mature;
        merge.nullifiers = vec![field(next), field(next + 1)];
        let mut output = merge.inputs[0].clone();
        output.units = Units::new(2501).unwrap().into();
        merge.outputs = vec![(field(next + 2), output)];
        rows.push(([next; 32], merge));
        assert_eq!(exit_completion_room(&rows, &|_| true).unwrap(), 0);
    }

    #[test]
    fn p9_unknown_destination_alternatives_keep_one_merge_until_applied_selection() {
        use cec_nam::dpos::Class;
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            cec_nam::note::FieldBytes::new(bytes).unwrap()
        };
        for partial in [false, true] {
            let mut moving = projected_move_statements(partial)[0].clone();
            moving.0 = [220; 32];
            let mut alternate = moving.clone();
            alternate.0 = [221; 32];
            alternate.1.move_destination = Some([3; 32]);
            let mut existing = projected_exit_statements()[0].clone();
            existing.0 = [222; 32];
            existing.1.nullifiers = vec![field(223)];
            existing.1.inputs[0].pool = [2; 32];
            existing.1.outputs[0].1.pool = [2; 32];
            existing.1.outputs[0].1.reservation = field(223).bytes();
            let mut rows = vec![alternate.clone(), moving.clone(), existing];
            let worst = if partial { 16 } else { 11 };
            let selected_new_pool = if partial { 15 } else { 10 };
            // A->B needs one extra Merge with B's existing carry; A->C does
            // not. Both owner-proof-only alternatives promise that maximum,
            // independently of statement/hash ordering, with no second asset.
            for _ in 0..2 {
                assert_eq!(exit_completion_room(&rows, &|_| false).unwrap(), worst);
                assert_eq!(
                    exit_completion_room(&rows, &|tx| *tx == alternate.0).unwrap(),
                    selected_new_pool
                );
                assert_eq!(
                    exit_completion_room(&rows, &|tx| *tx == moving.0).unwrap(),
                    worst
                );
                rows.reverse();
            }
            // Another imported copy is the same destination alternative, not
            // another independently reserved Merge or native asset.
            let mut duplicate = alternate;
            duplicate.0 = [224; 32];
            rows.push(duplicate);
            assert_eq!(exit_completion_room(&rows, &|_| false).unwrap(), worst);
            assert_eq!(
                rows.iter()
                    .filter(|(_, s)| s
                        .outputs
                        .iter()
                        .any(|(_, m)| m.class == Class::MoveReserved))
                    .count(),
                3
            );
        }
    }

    #[test]
    fn p9_move_native_and_financial_caps_remain_exact() {
        let rows = projected_move_statements(true);
        let no = |_: &Id| false;
        let initial = 100;
        let increase = rows[0]
            .1
            .outputs
            .iter()
            .map(|(_, m)| u64::from(m.reserved_slots()))
            .sum::<u64>()
            - u64::from(rows[0].1.inputs[0].reserved_slots());
        assert_eq!(
            exit_note_reserve(initial, &rows[..1], &no, &no, &no, &|_| false).unwrap(),
            initial + increase
        );
        let mut alternatives = rows[..1].to_vec();
        alternatives.push(projected_exit_statements()[0].clone());
        assert_eq!(
            exit_note_reserve(initial, &alternatives, &no, &no, &no, &|_| false).unwrap(),
            initial + increase
        );
        let projected =
            target_completion_statements(&rows, &|tx| *tx == rows[0].0, &|_| None, &|_| false);
        assert_eq!(
            exit_note_reserve(
                initial,
                &projected,
                &|tx| *tx == rows[0].0,
                &no,
                &no,
                &|_| false
            )
            .unwrap(),
            initial
        );
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        let room = exit_completion_room(&rows[..1], &no).unwrap();
        let local_room = room + P8_LOCAL_COMPLETIONS;
        let global_room = room + P8_GLOBAL_COMPLETIONS;
        let a = cec_core::handover::MAX_LOCAL_PAYMENTS - local_room;
        let d = cec_core::handover::MAX_PAYMENTS - global_room;
        let l = LOCAL_DEPENDENCY_BYTES - local_room * per;
        let g = GLOBAL_DEPENDENCY_BYTES - global_room * per;
        check_p8_dependency_capacity(a, d, l, g, per, true, room).unwrap();
        for (aa, dd, ll, gg) in [
            (a + 1, d, l, g),
            (a, d + 1, l, g),
            (a, d, l + 1, g),
            (a, d, l, g + 1),
        ] {
            assert!(check_p8_dependency_capacity(aa, dd, ll, gg, per, true, room).is_err());
        }
    }

    fn horizon_transfer(tx: u8, input: u8) -> HorizonDependency {
        HorizonDependency {
            tx: [tx; 32],
            native_nullifiers: vec![[input; 32]],
            claim: None,
        }
    }
    #[test]
    fn s06_p7_horizon_exact_transfer_identity_retry_and_prospective_state() {
        // Projection seam DATA. Every retained dependency has already passed
        // proof verification; these callbacks stand for authenticated indices.
        let dependencies = [
            horizon_transfer(1, 11),
            horizon_transfer(1, 11),
            horizon_transfer(2, 12),
        ];
        let no = |_: &Id| false;
        let uncovered = |_: &cec_nam::dpos::Statement| false;
        let pending =
            pending_horizon_blocks(&dependencies, &no, &no, &no, &no, &uncovered).unwrap();
        assert_eq!(pending, 2); // same-ID exact retries never double reserve
        assert!(check_completion_block_budget(4093, 4095, 0, pending).is_ok());
        assert!(check_completion_block_budget(4094, 4095, 0, pending).is_err());
        assert!(check_completion_block_budget(4093, 4095, 1, pending).is_err());
        assert!(check_completion_block_budget(4093, 4095, usize::MAX, pending).is_err());
        // An unrelated applied payment, or an unrelated spent input, does not
        // discharge either exact accepted transaction promise.
        assert_eq!(
            pending_horizon_blocks(
                &dependencies,
                &|id| *id == [99; 32],
                &|nf| *nf == [99; 32],
                &no,
                &no,
                &uncovered
            )
            .unwrap(),
            2
        );
        let included = |id: &Id| *id == [1; 32];
        let conflict = |nf: &Id| *nf == [12; 32];
        assert_eq!(
            pending_horizon_blocks(&dependencies, &included, &no, &no, &no, &uncovered).unwrap(),
            1
        );
        assert_eq!(
            pending_horizon_blocks(&dependencies, &included, &conflict, &no, &no, &uncovered)
                .unwrap(),
            0
        );
        // At a prospective terminal Stage, its exact applied/spend delta must
        // be used. The unchanged committed head alone would permit the block.
        assert!(check_completion_block_budget(4094, 4095, 0, 1).is_ok());
        assert!(check_completion_block_budget(4095, 4095, 0, 1).is_err());
        assert!(check_completion_block_budget(4095, 4095, 0, 0).is_ok());
    }
    #[test]
    fn s06_p7_horizon_unknown_capture_optional_share_target_and_imported_lineage() {
        use cec_nam::dpos::{Action, Class};
        let rows = projected_reserve_statements();
        let no = |_: &Id| false;
        let uncovered = |_: &cec_nam::dpos::Statement| false;
        let claim = |tx, s: &cec_nam::dpos::Statement| HorizonDependency {
            tx,
            native_nullifiers: vec![],
            claim: Some(s.clone()),
        };
        let captures = [claim(rows[0].0, &rows[0].1), claim([199; 32], &rows[0].1)];
        assert_eq!(
            pending_horizon_blocks(&captures, &no, &no, &no, &no, &uncovered).unwrap(),
            8
        );
        // Source conflict is canonical consumption, never a zero quote or an
        // imported owner's assertion that materialization has happened.
        assert_eq!(
            pending_horizon_blocks(
                &captures,
                &no,
                &no,
                &no,
                &|source| *source == rows[0].1.entitlement,
                &uncovered
            )
            .unwrap(),
            0
        );
        let mut request = projected_exit_statements()[0].clone();
        let ordinary = claim(request.0, &request.1);
        assert_eq!(
            pending_horizon_blocks(&[ordinary], &no, &no, &no, &no, &uncovered).unwrap(),
            248
        );
        request.1.action = Action::RequestTarget;
        request.1.outputs[0].1.class = Class::TargetReserved;
        let alternative = [
            claim(rows[0].0, &rows[0].1),
            claim([200; 32], &request.1),
            claim([201; 32], &projected_exit_statements()[0].1),
            horizon_transfer(3, 13),
        ];
        let pending = pending_horizon_blocks(&alternative, &no, &no, &no, &no, &uncovered).unwrap();
        assert_eq!(pending, 8 + 496 + 1);
        // Both optional protected Active branches retain their own later
        // maturity readiness block as well as wait/exit/Merge work.
        let mut split = projected_exit_statements()[0].1.clone();
        split.action = Action::Split;
        let mut active = split.inputs[0].clone();
        active.class = Class::Active;
        active.target_lineage = [77; 32];
        split.outputs = vec![
            (split.outputs[0].0, active.clone()),
            (split.outputs[0].0, active),
        ];
        assert_eq!(
            pending_horizon_blocks(&[claim([202; 32], &split)], &no, &no, &no, &no, &uncovered)
                .unwrap(),
            1 + 2 * 248
        );
        assert!(check_completion_block_budget(4095 - pending as u64, 4095, 0, pending).is_ok());
        assert!(check_completion_block_budget(4096 - pending as u64, 4095, 0, pending).is_err());
        let continuation = claim(rows[3].0, &rows[3].1);
        let producer = claim(rows[2].0, &rows[2].1);
        let statements = vec![rows[2].clone(), rows[3].clone()];
        // Mere imported/proof-checked predecessor bytes are not accepted debt.
        let imported =
            |s: &cec_nam::dpos::Statement| exit_predecessor_retained(s, &statements, &no);
        assert_eq!(
            pending_horizon_blocks(&[continuation], &no, &no, &no, &no, &imported).unwrap(),
            5
        );
        let accepted = |id: &Id| *id == rows[2].0;
        let covered =
            |s: &cec_nam::dpos::Statement| exit_predecessor_retained(s, &statements, &accepted);
        assert_eq!(
            pending_horizon_blocks(
                &[producer, claim(rows[3].0, &rows[3].1)],
                &accepted,
                &no,
                &no,
                &no,
                &covered
            )
            .unwrap(),
            0
        );
        // The mandatory candidate fits equality because its accepted source's
        // four canonical future blocks already include it and maturity readiness.
        assert!(check_completion_block_budget(4091, 4095, 4, 0).is_ok());
        assert!(check_completion_block_budget(4092, 4095, 4, 0).is_err());
    }
    /// Projection seam DATA: immutable result and inclusion facts are supplied
    /// here; the joined owner test establishes the genuine funded economics.
    fn projected_reserve_statements() -> Vec<(Id, cec_nam::dpos::Statement)> {
        use cec_nam::{
            dpos::{Action, Class, Exposure, ReserveSelection},
            genesis_partition::Role,
        };
        let base = projected_exit_statements();
        let mut rows = Vec::new();
        for branch in 0..2usize {
            let request_index = branch;
            let chain_index = if branch == 0 { 2 } else { 5 };
            let mut request = base[request_index].clone();
            request.1.action = Action::RequestReserve;
            request.1.inputs[0].role = Role::SelfBond;
            request.1.inputs[0].class = Class::BondedReserve;
            request.1.inputs[0].units = request.1.outputs[0].1.units;
            request.1.inputs[0].effective_height = request.1.outputs[0].1.effective_height;
            request.1.inputs[0].exposures = vec![Exposure::new(
                [120 + branch as u8; 32],
                request.1.inputs[0].units,
            )];
            request.1.outputs[0].1 = request.1.inputs[0].clone();
            request.1.outputs[0].1.class = Class::ReserveReserved;
            request.1.outputs[0].1.reservation = request.1.nullifiers[0].bytes();
            let mut capture = request.1.clone();
            capture.action = Action::CaptureReserve;
            capture.reserve_selection = Some(ReserveSelection {
                pool: request.1.inputs[0].pool,
                predecessor: branch as u64,
            });
            capture.entitlement = capture.reserve_selection.unwrap().source(capture.binding);
            capture.inputs.clear();
            capture.outputs.clear();
            capture.nullifiers.clear();
            let mut realization = capture.clone();
            realization.action = Action::RealizeReserve;
            realization.reserve_selection = None;
            realization.entitlement = [120 + branch as u8; 32];
            realization.outputs = vec![(request.1.outputs[0].0, request.1.inputs[0].clone())];
            rows.push(([100 + branch as u8; 32], capture));
            rows.push(([110 + branch as u8; 32], realization));
            rows.push(request.clone());
            let mut predecessor = request.1.outputs[0].1.clone();
            for i in 0..3 {
                let mut next = base[chain_index + i].clone();
                next.1.inputs = vec![predecessor.clone()];
                next.1.outputs[0].1.role = Role::SelfBond;
                next.1.outputs[0].1.effective_height = predecessor.effective_height;
                next.1.outputs[0].1.exposures = if i == 2 {
                    vec![]
                } else {
                    predecessor.exposures.clone()
                };
                predecessor = next.1.outputs[0].1.clone();
                rows.push(next);
            }
        }
        let mut merge = base[8].clone();
        merge.1.inputs = vec![
            rows[5].1.outputs[0].1.clone(),
            rows[11].1.outputs[0].1.clone(),
        ];
        merge.1.outputs[0].1.role = Role::SelfBond;
        rows.push(merge);
        rows
    }
    #[test]
    fn a2_capture_uses_typed_debt_and_keeps_old_padding_and_capacity_refusals() {
        use cec_nam::{
            dpos::{ReserveSelection, Witness},
            note::FieldBytes,
            operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
        };
        let field = |n| {
            let mut raw = [0; 32];
            raw[0] = n;
            FieldBytes::new(raw).unwrap()
        };
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let capture = Witness::reserve_capture(
            [2; 32],
            [3; 32],
            ReserveSelection {
                pool: [5; 32],
                predecessor: 0,
            },
            field(7).field(),
            context.identity(),
            field(8),
        )
        .unwrap();
        let encode = |statement: &cec_nam::dpos::Statement| {
            Candidate {
                body: Body {
                    context: context.clone(),
                    root: field(8),
                    nullifiers: vec![],
                    outputs: vec![],
                    fee: 0,
                    admission: AdmissionPolicy::NoExpiration,
                    kind: Kind::DposClaim {
                        statement: statement.encode().unwrap(),
                    },
                },
                proof: vec![1],
                signature: None,
            }
            .encode()
            .unwrap()
        };
        let raw = encode(&capture.statement);
        let reserve = Event::Reserve(raw.clone());
        let publish = Event::Publish {
            payment: raw,
            rc: vec![],
        };
        for event in [&reserve, &publish] {
            assert_eq!(
                retained_capture_padding(true, true, event).unwrap(),
                Some(false)
            );
            assert_eq!(retained_capture_padding(true, false, event).unwrap(), None);
            assert_eq!(retained_capture_padding(false, true, event).unwrap(), None);
            assert!(optional_completion_padding(true, event, Capacity::DposB03Local).unwrap());
        }
        let metadata = projected_reserve_statements()[1].1.outputs[0].1.clone();
        let realized = Witness::reserve_realization(
            [2; 32],
            [3; 32],
            [120; 32],
            field(7).field(),
            metadata,
            context.identity(),
            field(8),
        )
        .unwrap();
        assert_eq!(
            retained_capture_padding(true, true, &Event::Reserve(encode(&realized.statement)))
                .unwrap(),
            None
        );
        let rows = projected_reserve_statements();
        let future =
            exit_completion_room_with_reserves(&rows[..1], &|_| false, &|_| None, &|_, _| None)
                .unwrap();
        assert_eq!(future, 5);
        let cap = Capacity::DposB03Local;
        assert!(
            check_p8_dependency_capacity_with_capacity(1, 1, 0, 0, 1, true, future, cap).is_err()
        );
        check_p8_dependency_capacity_with_capacity(1, 1, 0, 0, 1, false, future, cap).unwrap();
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 4 + 32 * 64) + 128;
        let count = cap.max_local_payments() - future;
        let local = cap.max_origin_dependency_bytes() - future * per;
        let global = cap.global_dependency_bytes() - future * per;
        check_p8_dependency_capacity_with_capacity(
            count,
            cap.max_payments() - future,
            local,
            global,
            per,
            false,
            future,
            cap,
        )
        .unwrap();
        for (a, d, l, g) in [
            (count + 1, cap.max_payments() - future, local, global),
            (count, cap.max_payments() - future + 1, local, global),
            (count, cap.max_payments() - future, local + 1, global),
            (count, cap.max_payments() - future, local, global + 1),
        ] {
            assert!(
                check_p8_dependency_capacity_with_capacity(a, d, l, g, per, false, future, cap)
                    .is_err()
            );
        }
    }

    #[test]
    fn s06_p7_capture_prepays_entire_chain_and_merge_at_count_and_byte_limits() {
        use cec_nam::dpos::Action;
        let rows = projected_reserve_statements();
        let mut applied = BTreeSet::new();
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        for count in 1..=rows.len() {
            let remaining = exit_completion_room_with_reserves(
                &rows[..count],
                &|tx| applied.contains(tx),
                &|_| None,
                &|tx, capture| {
                    if !applied.contains(tx) {
                        return None;
                    }
                    let branch = capture.reserve_selection.unwrap().predecessor as usize;
                    Some((
                        rows[branch * 6 + 1].1.entitlement,
                        Some(rows[branch * 6 + 1].1.outputs[0].1.clone()),
                    ))
                },
            )
            .unwrap();
            assert_eq!(
                remaining,
                if count <= 6 { 6 - count } else { 13 - count },
                "retained {count}"
            );
            let local_slots = P8_LOCAL_COMPLETIONS + remaining;
            let global_slots = P8_GLOBAL_COMPLETIONS + remaining;
            let authored = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
            let dependencies = cec_core::handover::MAX_PAYMENTS - global_slots;
            let local = LOCAL_DEPENDENCY_BYTES - local_slots * per;
            let global = GLOBAL_DEPENDENCY_BYTES - global_slots * per;
            assert!(
                check_p8_dependency_capacity(
                    authored,
                    dependencies,
                    local,
                    global,
                    per,
                    true,
                    remaining
                )
                .is_ok()
            );
            for (a, d, l, g) in [
                (authored + 1, dependencies, local, global),
                (authored, dependencies + 1, local, global),
                (authored, dependencies, local + 1, global),
                (authored, dependencies, local, global + 1),
            ] {
                assert!(check_p8_dependency_capacity(a, d, l, g, per, true, remaining).is_err());
            }
            applied.insert(rows[count - 1].0);
        }
        let pending = &rows[..2];
        // A learned proof cannot replace the unknown capture result, nor can a
        // malformed owner proposal discharge the canonical positive amount.
        let no_economics = target_completion_statements(pending, &|_| false, &|_| None, &|_| false);
        assert_eq!(
            exit_completion_room_with_reserves(&no_economics, &|_| false, &|_| None, &|_, _| None)
                .unwrap(),
            5
        );
        let mut bad = pending.to_vec();
        bad[1].1.outputs[0].1.units = cec_nam::dpos::Units::new(1).unwrap().into();
        assert_eq!(
            exit_completion_room_with_reserves(&bad, &|tx| *tx == rows[0].0, &|_| None, &|_, _| {
                Some((rows[1].1.entitlement, Some(rows[1].1.outputs[0].1.clone())))
            })
            .unwrap(),
            5
        );
        // Confirmed EMPTY, unlike an unknown quote, releases the whole promise.
        assert_eq!(
            exit_completion_room_with_reserves(&rows[..1], &|_| true, &|_| None, &|_, _| Some((
                [1; 32], None
            )))
            .unwrap(),
            0
        );
        let nf = |_: &Id| false;
        let valid = |_: &cec_nam::dpos::Statement| true;
        assert_eq!(
            exit_note_reserve(0, &rows[..1], &nf, &nf, &nf, &valid).unwrap(),
            7
        );
        let mut duplicate = rows[..1].to_vec();
        duplicate.push(([199; 32], duplicate[0].1.clone()));
        assert_eq!(
            exit_note_reserve(0, &duplicate, &nf, &nf, &nf, &valid).unwrap(),
            7
        );
        assert_eq!(
            exit_note_reserve(7, &rows[..1], &|_| true, &nf, &nf, &valid).unwrap(),
            7
        );
        assert_eq!(
            exit_note_reserve(0, &rows[..1], &|_| true, &nf, &nf, &valid).unwrap(),
            0
        );
        assert!(rows.iter().any(|(_, s)| s.action == Action::Merge));
    }
    #[test]
    fn s06_p6_target_return_two_branches_and_future_exit_prepaid_exact_fit() {
        use cec_nam::dpos::{Action, Class, Units};
        // Verified-statement/accepted-state seam DATA. Genuine proof shapes and
        // durable writer exclusion are exercised by the joined owner test.
        let base = projected_exit_statements();
        let mut request = base[0].clone();
        request.0 = [90; 32];
        request.1.action = Action::RequestTarget;
        request.1.target_atoms = Some(1);
        request.1.outputs[0].1.class = Class::TargetReserved;
        request.1.outputs[0].1.units = request.1.inputs[0].units;
        let mut realized = base[2].clone();
        realized.1.action = Action::RealizeTarget;
        realized.1.inputs = vec![request.1.outputs[0].1.clone()];
        let mut active = request.1.inputs[0].clone();
        active.units = Units::new(2500).unwrap().into();
        active.target_lineage = request.1.nullifiers[0].bytes();
        realized
            .1
            .outputs
            .insert(0, (request.1.outputs[0].0, active.clone()));
        let applied = BTreeSet::from([request.0, realized.0]);
        let mut rows = vec![request.clone()];
        assert_eq!(exit_completion_room(&rows, &|_| false).unwrap(), 8);
        let mut competing = vec![base[0].clone(), request.clone()];
        assert_eq!(exit_completion_room(&competing, &|_| false).unwrap(), 8);
        competing.reverse();
        assert_eq!(exit_completion_room(&competing, &|_| false).unwrap(), 8);
        // Explicit units and targets share the same source even if learned
        // in the reverse order; accepted fixed selection retires target work.
        assert_eq!(
            exit_completion_room(&competing, &|tx| *tx == base[0].0).unwrap(),
            3
        );
        let mut other_role = base[1].clone();
        other_role.1.inputs[0].role = cec_nam::genesis_partition::Role::SelfBond;
        other_role.1.outputs[0].1.role = cec_nam::genesis_partition::Role::SelfBond;
        assert_eq!(
            exit_completion_room(&[request.clone(), other_role], &|_| false).unwrap(),
            11
        );
        // Immutable no-excess releases only the nonexistent exit and Merge;
        // ownership return plus the Active full-exit future still cost five.
        assert_eq!(
            exit_completion_room_with_targets(&rows, &|_| true, &|_| Some((true, false))).unwrap(),
            5
        );
        assert_eq!(
            exit_completion_room_with_targets(&rows, &|_| true, &|_| Some((false, true))).unwrap(),
            3
        );
        rows.push(realized.clone());
        // Imported dependencies are genuine-owner-proof-shaped DATA, not
        // economic authority. Neither a missing Exit nor changed retained
        // quantity can erase promises before canonical acceptance.
        let canonical = realized
            .1
            .outputs
            .iter()
            .map(|(_, m)| m.clone())
            .collect::<Vec<_>>();
        let request_applied = |tx: &Id| *tx == request.0;
        for mutation in 0..2 {
            let mut forged = realized.clone();
            if mutation == 0 {
                forged.1.outputs.truncate(1);
                forged.1.outputs[0].1.units = request.1.inputs[0].units;
            } else {
                forged.1.outputs[0].1.units = Units::new(2501).unwrap().into();
            }
            let filtered = target_completion_statements(
                &[request.clone(), forged],
                &request_applied,
                &|_| Some(canonical.clone()),
                &|_| true,
            );
            assert_eq!(
                exit_completion_room(&filtered, &request_applied).unwrap(),
                8
            );
            assert!(
                target_active_frontier(&filtered, &request_applied)
                    .unwrap()
                    .is_empty()
            );
        }
        let unknown = target_completion_statements(&rows, &request_applied, &|_| None, &|_| true);
        assert_eq!(exit_completion_room(&unknown, &request_applied).unwrap(), 8);
        let valid = target_completion_statements(
            &rows,
            &request_applied,
            &|_| Some(canonical.clone()),
            &|_| true,
        );
        assert_eq!(exit_completion_room(&valid, &request_applied).unwrap(), 7);
        let mut no_excess = realized.clone();
        no_excess.1.outputs.truncate(1);
        no_excess.1.outputs[0].1.units = request.1.inputs[0].units;
        let no_excess_canonical = no_excess
            .1
            .outputs
            .iter()
            .map(|(_, m)| m.clone())
            .collect::<Vec<_>>();
        let returned = target_completion_statements(
            &[request.clone(), no_excess],
            &request_applied,
            &|_| Some(no_excess_canonical.clone()),
            &|_| true,
        );
        assert_eq!(
            exit_completion_room(&returned, &request_applied).unwrap(),
            4
        );
        assert_eq!(
            exit_completion_room(&rows, &|tx| applied.contains(tx)).unwrap(),
            7
        );
        // Proof-only imported exit facts do not establish an effective
        // result, maturity or carry eligibility. This refusal seam represents
        // the current accountant rejecting an early/altered-maturity closure.
        let exit_facts = vec![
            base[2].clone(),
            base[3].clone(),
            base[4].clone(),
            base[8].clone(),
        ];
        assert!(
            target_completion_statements(&exit_facts, &|_| false, &|_| None, &|_| false).is_empty()
        );
        assert_eq!(
            target_completion_statements(&exit_facts, &|_| true, &|_| None, &|_| false).len(),
            exit_facts.len()
        );
        let mut early = base[3].clone();
        early.1.inputs[0].maturity_seconds += 1;
        let mut early_rows = rows.clone();
        early_rows.push(early);
        let filtered = target_completion_statements(
            &early_rows,
            &|tx| applied.contains(tx),
            &|_| None,
            &|_| false,
        );
        assert_eq!(
            exit_completion_room(&filtered, &|tx| applied.contains(tx)).unwrap(),
            7
        );
        let mut split = base[1].clone();
        split.1.action = Action::Split;
        split.1.inputs = vec![active.clone()];
        split.1.outputs = cec_nam::dpos::split_metadata(&active, Units::new(1250).unwrap())
            .unwrap()
            .into_iter()
            .map(|m| (request.1.outputs[0].0, m))
            .collect();
        let mut split_rows = rows.clone();
        split_rows.push(split.clone());
        let split_valid = target_completion_statements(
            &split_rows,
            &|tx| applied.contains(tx),
            &|_| None,
            &|_| true,
        );
        assert_eq!(
            exit_completion_room(&split_valid, &|tx| applied.contains(tx)).unwrap(),
            12
        );
        for mutation in 0..3 {
            let mut forged = split.clone();
            match mutation {
                0 => forged
                    .1
                    .outputs
                    .iter_mut()
                    .for_each(|(_, m)| m.class = Class::Exit),
                1 => forged.1.outputs[0].1.target_lineage = [0; 32],
                _ => forged.1.outputs[0].1.units = Units::new(1).unwrap().into(),
            }
            let mut forged_rows = rows.clone();
            forged_rows.push(forged);
            let filtered = target_completion_statements(
                &forged_rows,
                &|tx| applied.contains(tx),
                &|_| None,
                &|_| true,
            );
            assert_eq!(
                exit_completion_room(&filtered, &|tx| applied.contains(tx)).unwrap(),
                7
            );
        }
        let mut unsupported = split;
        unsupported.1.action = Action::AttachSelectedHistory;
        let mut unsupported_rows = rows.clone();
        unsupported_rows.push(unsupported);
        let filtered = target_completion_statements(
            &unsupported_rows,
            &|tx| applied.contains(tx),
            &|_| None,
            &|_| true,
        );
        assert_eq!(
            exit_completion_room(&filtered, &|tx| applied.contains(tx)).unwrap(),
            7
        );
        let mut future = base[1].clone();
        future.1.inputs = vec![active.clone()];
        future.1.outputs[0].1.target_lineage = active.target_lineage;
        future.1.outputs[0].1.units = active.units;
        future.1.outputs[0].1.pool = active.pool;
        future.1.outputs[0].1.role = active.role;
        rows.push(future.clone());
        assert!(exit_predecessor_retained(&future.1, &rows, &|tx| applied.contains(tx)));
        assert_eq!(
            exit_completion_room(&rows, &|tx| applied.contains(tx)).unwrap(),
            6
        );
        let mut unrelated = future.1.clone();
        unrelated.inputs[0].target_lineage = [99; 32];
        assert!(!exit_predecessor_retained(&unrelated, &rows, &|tx| applied.contains(tx)));
        // A changed output randomness candidate has the same source and cannot
        // discharge a second leaf or increase the finite future reservation.
        let mut duplicate = future;
        duplicate.0 = [98; 32];
        duplicate.1.outputs[0].0 = request.1.outputs[0].0;
        rows.push(duplicate);
        assert_eq!(
            exit_completion_room(&rows, &|tx| applied.contains(tx)).unwrap(),
            6
        );
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        // These unchanged optional lanes include pending Reserve completion;
        // the lineage-derived six includes both target branches/carry Merge.
        let remaining = 6;
        let local_slots = P8_LOCAL_COMPLETIONS + remaining;
        let global_slots = P8_GLOBAL_COMPLETIONS + remaining;
        let authored = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
        let dependencies = cec_core::handover::MAX_PAYMENTS - global_slots;
        let local = LOCAL_DEPENDENCY_BYTES - local_slots * per;
        let global = GLOBAL_DEPENDENCY_BYTES - global_slots * per;
        assert!(
            check_p8_dependency_capacity(
                authored,
                dependencies,
                local,
                global,
                per,
                true,
                remaining
            )
            .is_ok()
        );
        for (a, d, l, g) in [
            (authored + 1, dependencies, local, global),
            (authored, dependencies + 1, local, global),
            (authored, dependencies, local + 1, global),
            (authored, dependencies, local, global + 1),
        ] {
            assert!(check_p8_dependency_capacity(a, d, l, g, per, true, remaining).is_err());
        }
    }
    #[test]
    fn s06_p4_retained_lineage_derives_capacity_and_local_merge_note_trade() {
        // Verified-dependency metadata and inclusion/local-intent seam DATA.
        // The joined wallet test supplies genuine proofs, journals and acceptance.
        let rows = projected_exit_statements();
        let mut applied = BTreeSet::from([rows[0].0, rows[1].0]);
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        for count in 2..=rows.len() {
            let remaining =
                exit_completion_room(&rows[..count], &|tx| applied.contains(tx)).unwrap();
            assert_eq!(remaining, 9 - count);
            let local_slots = P8_LOCAL_COMPLETIONS + remaining;
            let global_slots = P8_GLOBAL_COMPLETIONS + remaining;
            let local = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
            let global = cec_core::handover::MAX_PAYMENTS - global_slots;
            let bytes = LOCAL_DEPENDENCY_BYTES - local_slots * per;
            let all_bytes = GLOBAL_DEPENDENCY_BYTES - global_slots * per;
            assert!(
                check_p8_dependency_capacity(local, global, bytes, all_bytes, per, true, remaining)
                    .is_ok()
            );
            assert!(
                check_p8_dependency_capacity(
                    local + 1,
                    global,
                    bytes,
                    all_bytes,
                    per,
                    true,
                    remaining
                )
                .is_err()
            );
            if count < rows.len() {
                applied.insert(rows[count - 1].0);
            }
        }
        let merge = &rows[8].1;
        let mut missing = applied.clone();
        missing.remove(&rows[7].0);
        assert!(!exit_predecessor_retained(merge, &rows, &|tx| missing.contains(tx)));
        assert_eq!(
            exit_completion_room(&rows, &|tx| missing.contains(tx)).unwrap(),
            1
        );
        for mutation in 0..2 {
            let mut bad = rows.clone();
            if mutation == 0 {
                bad[8].1.inputs[1] = bad[8].1.inputs[0].clone();
            } else {
                bad[8].1.inputs[1].units = cec_nam::dpos::Units::new(1).unwrap().into();
            }
            assert_eq!(
                exit_completion_room(&bad, &|tx| applied.contains(tx)).unwrap(),
                1
            );
        }
        let mut duplicate = rows.clone();
        duplicate.push(rows[8].clone());
        assert_eq!(
            exit_completion_room(&duplicate, &|tx| applied.contains(tx)).unwrap(),
            0
        );
        let payout = vec![rows[8].clone()];
        let reserved = |local, valid, spent| {
            exit_note_reserve(
                2,
                &payout,
                &|_| false,
                &|nf| spent && *nf == merge.nullifiers[1].bytes(),
                &|_| local,
                &|_| valid,
            )
            .unwrap()
        };
        assert_eq!(reserved(false, true, false), 2); // learned/Publish-only releases none
        assert_eq!(reserved(true, true, false), 1); // one native obligation + successor room
        assert_eq!(reserved(true, false, false), 2);
        assert_eq!(reserved(true, true, true), 2); // either spent input forbids trading
        let mut overlapping = payout.clone();
        let mut other = rows[8].clone();
        other.0 = [81; 32];
        overlapping.push(other);
        assert_eq!(
            exit_note_reserve(2, &overlapping, &|_| false, &|_| false, &|_| true, &|_| {
                true
            })
            .unwrap(),
            1
        );
    }
    #[test]
    fn s06_p5_operator_and_mixed_role_promises_keep_exact_writer_bounds() {
        use cec_nam::genesis_partition::Role;
        // Retained verified-statement/inclusion seams are DATA. The operator
        // journey supplies genuine proofs, independent journals and acceptance.
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        for mixed in [false, true] {
            let mut rows = projected_exit_statements();
            for (_, s) in &mut rows {
                for metadata in s
                    .inputs
                    .iter_mut()
                    .chain(s.outputs.iter_mut().map(|(_, m)| m))
                {
                    metadata.role = Role::SelfBond;
                }
            }
            if mixed {
                // Assign an entire private branch consistently; no cross-role
                // Merge can discharge either role's independent continuation.
                rows.truncate(8);
                for index in [1, 5, 6, 7] {
                    let s = &mut rows[index].1;
                    for metadata in s
                        .inputs
                        .iter_mut()
                        .chain(s.outputs.iter_mut().map(|(_, m)| m))
                    {
                        metadata.role = Role::Delegation;
                    }
                }
            }
            let mut applied = BTreeSet::from([rows[0].0, rows[1].0]);
            for count in 2..=rows.len() {
                let remaining =
                    exit_completion_room(&rows[..count], &|tx| applied.contains(tx)).unwrap();
                assert_eq!(remaining, if mixed { 8 - count } else { 9 - count });
                let local_slots = P8_LOCAL_COMPLETIONS + remaining;
                let global_slots = P8_GLOBAL_COMPLETIONS + remaining;
                let local = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
                let global = cec_core::handover::MAX_PAYMENTS - global_slots;
                let bytes = LOCAL_DEPENDENCY_BYTES - local_slots * per;
                let all_bytes = GLOBAL_DEPENDENCY_BYTES - global_slots * per;
                assert!(
                    check_p8_dependency_capacity(
                        local, global, bytes, all_bytes, per, true, remaining
                    )
                    .is_ok()
                );
                for (a, d, l, g) in [
                    (local + 1, global, bytes, all_bytes),
                    (local, global + 1, bytes, all_bytes),
                    (local, global, bytes + 1, all_bytes),
                    (local, global, bytes, all_bytes + 1),
                ] {
                    assert!(
                        check_p8_dependency_capacity(a, d, l, g, per, true, remaining).is_err()
                    );
                }
                if count < rows.len() {
                    applied.insert(rows[count - 1].0);
                }
            }
        }
    }
    #[test]
    fn s06_p4_two_exits_merge_and_pending_reserve_exact_fit_preserve_quotas() {
        // Constructed counters, not accepted exits: two retained RequestExit
        // branches promise six continuations and one two-input carry Merge.
        // The unchanged P8 lanes separately retain pending Reserve/final-credit
        // capacity. The joined test measures the genuine Merge candidate bytes.
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        for remaining in (0..=7).rev() {
            let local_slots = P8_LOCAL_COMPLETIONS + remaining;
            let global_slots = P8_GLOBAL_COMPLETIONS + remaining;
            let authored = cec_core::handover::MAX_LOCAL_PAYMENTS - local_slots;
            let dependencies = cec_core::handover::MAX_PAYMENTS - global_slots;
            let local = LOCAL_DEPENDENCY_BYTES - local_slots * per;
            let global = GLOBAL_DEPENDENCY_BYTES - global_slots * per;
            assert!(
                check_p8_dependency_capacity(
                    authored,
                    dependencies,
                    local,
                    global,
                    per,
                    true,
                    remaining,
                )
                .is_ok()
            );
            for (a, d, l, g) in [
                (authored + 1, dependencies, local, global),
                (authored, dependencies + 1, local, global),
                (authored, dependencies, local + 1, global),
                (authored, dependencies, local, global + 1),
            ] {
                assert!(check_p8_dependency_capacity(a, d, l, g, per, true, remaining).is_err());
            }
            // Actual completions use prepaid room without reserving another
            // optional lane, while every remaining exact promise stays funded.
            assert!(
                check_p8_dependency_capacity(
                    cec_core::handover::MAX_LOCAL_PAYMENTS - remaining,
                    cec_core::handover::MAX_PAYMENTS - remaining,
                    LOCAL_DEPENDENCY_BYTES - remaining * per,
                    GLOBAL_DEPENDENCY_BYTES - remaining * per,
                    per,
                    false,
                    remaining,
                )
                .is_ok()
            );
        }
    }
    #[test]
    fn s06_p3_exit_and_pending_reserve_share_unchanged_completion_capacity() {
        // Constructed admission counters: one RequestExit promises all three
        // continuations in addition to P8's existing Reserve/final-credit lanes.
        // Both count and candidate+three-certificate byte limits reserve them.
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        let exit = 3;
        let local = LOCAL_DEPENDENCY_BYTES - (P8_LOCAL_COMPLETIONS + exit) * per;
        let global = GLOBAL_DEPENDENCY_BYTES - (P8_GLOBAL_COMPLETIONS + exit) * per;
        assert!(check_p8_dependency_capacity(49, 205, local, global, per, true, exit).is_ok());
        for (authored, deps, bytes, all_bytes) in [
            (50, 205, local, global),
            (49, 206, local, global),
            (49, 205, local + 1, global),
            (49, 205, local, global + 1),
        ] {
            assert!(
                check_p8_dependency_capacity(authored, deps, bytes, all_bytes, per, true, exit)
                    .is_err()
            );
        }
        // A pending Reserve realization consumes its already prepaid P8 lane;
        // it must still leave all three exit facts and bytes available.
        assert!(
            check_p8_dependency_capacity(
                61,
                253,
                LOCAL_DEPENDENCY_BYTES - exit * per,
                GLOBAL_DEPENDENCY_BYTES - exit * per,
                per,
                false,
                exit
            )
            .is_ok()
        );
        assert!(check_p8_dependency_capacity(62, 253, 0, 0, per, false, exit).is_err());
        // Retaining one exact continuation trades one promise for one actual
        // fact, never an optional allocation or a raised domain limit.
        assert!(
            check_p8_dependency_capacity(
                62,
                254,
                LOCAL_DEPENDENCY_BYTES - 2 * per,
                GLOBAL_DEPENDENCY_BYTES - 2 * per,
                per,
                false,
                2
            )
            .is_ok()
        );
        assert!(check_p8_dependency_capacity(0, 0, 0, 0, per, true, usize::MAX).is_err());
    }
    #[test]
    fn p8_dependency_completion_envelope_preserves_counts_bytes_and_prepaid_room() {
        // Constructed boundary counters only; joined integration supplies the
        // actual genuine candidate/owner classifier and durable completion.
        let per =
            cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * (41 + 40 + 1 + 4 * 64) + 128;
        let local = LOCAL_DEPENDENCY_BYTES - P8_LOCAL_COMPLETIONS * per;
        let global = GLOBAL_DEPENDENCY_BYTES - P8_GLOBAL_COMPLETIONS * per;
        assert!(check_p8_dependency_capacity(52, 208, local, global, per, true, 0).is_ok());
        for (a, d, l, g) in [
            (53, 208, local, global),
            (52, 209, local, global),
            (52, 208, local + 1, global),
            (52, 208, local, global + 1),
        ] {
            assert!(matches!(
                check_p8_dependency_capacity(a, d, l, g, per, true, 0),
                Err(StoreError::Busy)
            ));
        }
        assert!(
            check_p8_dependency_capacity(
                64,
                256,
                LOCAL_DEPENDENCY_BYTES,
                GLOBAL_DEPENDENCY_BYTES,
                per,
                false,
                0
            )
            .is_ok()
        );
        assert!(
            check_p8_dependency_capacity(
                65,
                256,
                LOCAL_DEPENDENCY_BYTES,
                GLOBAL_DEPENDENCY_BYTES,
                per,
                false,
                0
            )
            .is_err()
        );
        assert!(
            check_p8_dependency_capacity(
                64,
                256,
                LOCAL_DEPENDENCY_BYTES + 1,
                GLOBAL_DEPENDENCY_BYTES,
                per,
                false,
                0
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod retained_provision_tests {
    use super::*;
    fn public() -> cec_ledger::staking::RetainedIntervalResources {
        cec_ledger::staking::RetainedIntervalResources {
            committed_cut: 0,
            selected_end: cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS,
            page_new_bytes: 10,
            page_peak_bytes: 20,
            page_new_objects: 2,
        }
    }
    #[test]
    fn retained_interval_space_exact_fit_refuses_one_over_and_overflow_without_effects() {
        let sample = RetainedStoreSample {
            sst_bytes: 100,
            mem_bytes: 20,
            sst_files: 3,
        };
        let quote = retained_space_quote(public(), sample, 1000, 2000).unwrap();
        assert!(retained_check_available(quote, quote.bytes, quote.inodes).is_ok());
        assert!(matches!(
            retained_check_available(quote, quote.bytes - 1, quote.inodes),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            retained_check_available(quote, quote.bytes, quote.inodes - 1),
            Err(StoreError::Busy)
        ));
        assert!(matches!(
            retained_space_quote(public(), sample, u64::MAX, 0),
            Err(StoreError::Limit)
        ));
        assert!(matches!(
            retained_space_quote(public(), sample, 0, u64::MAX),
            Err(StoreError::Limit)
        ));
        let mut crossed = public();
        crossed.committed_cut = crossed.selected_end + 1;
        assert!(matches!(
            retained_space_quote(crossed, sample, 0, 0),
            Err(StoreError::Integrity)
        ));
        let original = quote;
        let mut more = public();
        more.page_new_objects += 1;
        let next = retained_space_quote(more, sample, 1000, 2000).unwrap();
        assert!(next.inodes > quote.inodes);
        assert_eq!(quote, original);
    }
    #[test]
    fn retained_live_metadata_sampling_and_native_free_space_are_bounded() {
        let path = std::env::temp_dir().join(format!(
            "cec-retained-space-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Store::create(&path).unwrap();
        let sample = retained_store_sample(&store).unwrap();
        assert_eq!(sample.sst_bytes, 0);
        assert_eq!(sample.sst_files, 0);
        let (bytes, inodes, _) = retained_available(&path).unwrap();
        assert!(bytes > 0);
        assert!(inodes > 0);
        let quote = retained_space_quote(public(), sample, 80, 0).unwrap();
        retained_check_available(quote, bytes, inodes).unwrap();
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(test)]
mod retained_commission_completion_tests {
    use super::*;
    use cec_nam::{
        dpos::{Action, Class, Exposure, Metadata, Units, Witness},
        genesis_partition::Role,
        note::FieldBytes,
    };
    fn field(value: u8) -> FieldBytes {
        let mut b = [0; 32];
        b[0] = value;
        FieldBytes::new(b).unwrap()
    }
    #[test]
    fn a2_private_reserve_withdrawal_keeps_exact_applied_result_and_fresh_cap() {
        // Provenance DATA only. The native owner path still verifies the
        // original private proof, input eligibility and canonical result.
        let result = cec_ledger::staking::ReserveResult {
            identity: [4; 32],
            source: [6; 32],
            statement: [7; 32],
            pool: [1; 32],
            predecessor: 0,
            applied_height: 23,
            applied_seconds: 364,
            applied_nanos: 123,
            block: [8; 32],
            origin: [9; 32],
            origin_height: 1,
            amount: Units::new(5000).unwrap(),
            realized_height: Some(25),
        };
        let metadata = result.metadata().unwrap();
        let parent = Witness::reserve_realization(
            [2; 32],
            [3; 32],
            result.identity,
            field(7).field(),
            metadata.clone(),
            [5; 32],
            field(8),
        )
        .unwrap()
        .statement
        .clone();
        let owner = parent.genesis_owner;
        assert_ne!(owner.bytes(), [0; 32]);
        let mut request = parent.clone();
        request.action = Action::RequestReserve;
        request.entitlement = [0; 32];
        request.genesis_owner = field(0);
        request.inputs = vec![metadata.clone()];
        request.nullifiers = vec![field(10)];
        let mut pending = metadata;
        pending.class = Class::ReserveReserved;
        pending.reservation = request.nullifiers[0].bytes();
        request.outputs = vec![(field(11), pending)];
        let tx = [60; 32];
        let rows = vec![(tx, parent.clone())];
        let canonical = |id: &Id, s: &cec_nam::dpos::Statement| {
            (*id == tx && s.genesis_owner == owner).then(|| result.clone())
        };
        assert!(!exit_predecessor_retained(&request, &rows, &|_| true));
        assert!(retained_reserve_full_withdrawal(
            &request, &rows, &canonical
        ));
        assert!(!retained_reserve_full_withdrawal(
            &request,
            &rows,
            &|_, _| None
        ));
        for mutation in 0..8 {
            let mut changed = request.clone();
            match mutation {
                0 => changed.binding[0] ^= 1,
                1 => changed.profile[0] ^= 1,
                2 => changed.nam_context[0] ^= 1,
                3 => changed.genesis_owner = owner,
                4 => changed.outputs[0].1.units = Units::new(4999).unwrap().into(),
                5 => changed.outputs[0].1.reservation[0] ^= 1,
                6 => changed.inputs[0].exposures[0].history[0] ^= 1,
                _ => changed.action = Action::RequestExit,
            }
            assert!(!retained_reserve_full_withdrawal(
                &changed, &rows, &canonical
            ));
        }
        let mut wrong_owner = parent;
        wrong_owner.genesis_owner = field(99);
        assert!(!retained_reserve_full_withdrawal(
            &request,
            &[(tx, wrong_owner)],
            &canonical
        ));
        for mutation in 0..3 {
            let mut changed = result.clone();
            match mutation {
                0 => changed.identity[0] ^= 1,
                1 => changed.realized_height = None,
                _ => changed.amount = Units::new(4999).unwrap(),
            }
            assert!(!retained_reserve_full_withdrawal(
                &request,
                &rows,
                &|_, _| Some(changed.clone())
            ));
        }
        // Classification trades an existing duty; it never widens cap two for
        // an independent third optional original or deletes typed future debt.
        check_fresh_optional_capacity(false, 3, Some(2)).unwrap();
        assert!(check_fresh_optional_capacity(true, 3, Some(2)).is_err());
        let cap = Capacity::DposB03Local;
        check_p8_dependency_capacity_with_capacity(3, 3, 0, 0, 1, false, 7, cap).unwrap();
        assert!(
            check_p8_dependency_capacity_with_capacity(10, 10, 0, 0, 1, false, 7, cap).is_err()
        );
    }
    #[test]
    fn a1_committed_historical_shares_full_exit_trades_only_exact_prepaid_duty() {
        let metadata = Metadata {
            pool: [1; 32],
            role: Role::SelfBond,
            class: Class::Active,
            units: Units::new(5000).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new([4; 32], Units::new(5000).unwrap())],
        };
        let credit = cec_ledger::staking::CommissionCredit {
            identity: [4; 32],
            kind: cec_ledger::staking::CommissionKind::Shares,
            from_height: 1,
            through_height: 21,
            applied_height: 23,
            after_reward: false,
            reserve_predecessor: 0,
            metadata: metadata.clone(),
        };
        // DATA for the pure provenance boundary. The actual writer case still
        // verifies owner proofs, native inclusion and current State::check.
        let mut parent = Witness::adoption(
            [2; 32],
            [3; 32],
            credit.identity,
            field(7).field(),
            metadata.clone(),
            [5; 32],
            field(8),
        )
        .unwrap()
        .statement
        .clone();
        parent.commission_selection = Some(credit.selection());
        let mut request = parent.clone();
        request.action = Action::RequestExit;
        request.commission_selection = None;
        request.entitlement = [0; 32];
        request.inputs = vec![metadata.clone()];
        request.nullifiers = vec![field(9)];
        let mut reserved = metadata.clone();
        reserved.class = Class::Reserved;
        reserved.reservation = field(9).bytes();
        reserved.effective_height = 27;
        request.outputs = vec![(field(10), reserved)];
        let tx = [60; 32];
        let statements = vec![(tx, parent.clone())];
        let committed = |id: &Id, _: &cec_nam::dpos::Statement| (*id == tx).then(|| credit.clone());
        assert!(retained_commission_full_exit(
            &request,
            &statements,
            &committed
        ));
        assert!(!retained_commission_full_exit(
            &request,
            &statements,
            &|_, _| None
        ));
        for action in [Action::RequestTarget, Action::RequestMove] {
            let mut changed = request.clone();
            changed.action = action;
            assert!(!retained_commission_full_exit(
                &changed,
                &statements,
                &committed
            ));
        }
        let mut partial = request.clone();
        partial.outputs[0].1.units = Units::new(2500).unwrap().into();
        assert!(!retained_commission_full_exit(
            &partial,
            &statements,
            &committed
        ));
        let mut split = request.clone();
        split.outputs.push(split.outputs[0].clone());
        assert!(!retained_commission_full_exit(
            &split,
            &statements,
            &committed
        ));
        let mut foreign = request.clone();
        foreign.binding[0] ^= 1;
        assert!(!retained_commission_full_exit(
            &foreign,
            &statements,
            &committed
        ));
        foreign = request.clone();
        foreign.profile[0] ^= 1;
        assert!(!retained_commission_full_exit(
            &foreign,
            &statements,
            &committed
        ));
        foreign = request.clone();
        foreign.nam_context[0] ^= 1;
        assert!(!retained_commission_full_exit(
            &foreign,
            &statements,
            &committed
        ));
        let mut unknown = parent.clone();
        unknown.commission_selection = None;
        assert!(!retained_commission_full_exit(
            &request,
            &[(tx, unknown)],
            &committed
        ));
        let mut after = parent.clone();
        after.action = Action::AdoptCommission;
        assert!(!retained_commission_full_exit(
            &request,
            &[(tx, after)],
            &committed
        ));
        let mut changed = credit.clone();
        changed.after_reward = true;
        assert!(!retained_commission_full_exit(
            &request,
            &statements,
            &|_, _| Some(changed.clone())
        ));
        changed = credit.clone();
        changed.kind = cec_ledger::staking::CommissionKind::Reserve;
        assert!(!retained_commission_full_exit(
            &request,
            &statements,
            &|_, _| Some(changed.clone())
        ));
        changed = credit.clone();
        changed.from_height = 2;
        assert!(!retained_commission_full_exit(
            &request,
            &statements,
            &|_, _| Some(changed.clone())
        ));
        changed = credit.clone();
        changed.metadata.effective_height = 2;
        assert!(!retained_commission_full_exit(
            &request,
            &statements,
            &|_, _| Some(changed.clone())
        ));
        // Completion never deletes original facts or expands the fresh limit.
        check_fresh_optional_capacity(false, 3, Some(2)).unwrap();
        assert!(matches!(
            check_fresh_optional_capacity(true, 3, Some(2)),
            Err(StoreError::Busy)
        ));
    }
}

#[cfg(test)]
mod retained_genesis_completion_tests {
    use super::*;
    use cec_nam::{
        dpos::{Action, Class, Exposure, Metadata, Units, Witness},
        genesis_partition::Role,
        note::FieldBytes,
    };
    fn field(n: u8) -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = n;
        FieldBytes::new(bytes).unwrap()
    }
    #[test]
    fn a3_genesis_partial_exit_prepays_exact_residual_and_carry() {
        let active = Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::Active,
            units: Units::from_atoms(69).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new([4; 32], Units::from_atoms(69).unwrap())],
        };
        // Only deterministic statement/metadata construction; no proving keys,
        // proof, Guard, native producer, signer or private runtime is opened.
        let adoption = Witness::adoption(
            [2; 32],
            [3; 32],
            [4; 32],
            field(7).field(),
            active.clone(),
            [5; 32],
            field(8),
        )
        .unwrap()
        .statement
        .clone();
        let expected = Some((adoption.genesis_owner, active.clone()));
        let matches = |s: &cec_nam::dpos::Statement, retained: bool| {
            retained_genesis_adoption_matches(
                s,
                retained,
                adoption.binding,
                adoption.nam_context,
                expected.clone(),
            )
        };
        assert!(matches(&adoption, true));
        assert!(!matches(&adoption, false));
        assert!(!retained_genesis_adoption_matches(
            &adoption,
            true,
            adoption.binding,
            adoption.nam_context,
            None
        ));
        for change in 0..7 {
            let mut wrong = adoption.clone();
            match change {
                0 => wrong.genesis_owner = field(99),
                1 => wrong.binding[0] ^= 1,
                2 => wrong.nam_context[0] ^= 1,
                3 => wrong.profile[0] ^= 1,
                4 => wrong.outputs[0].1.units = Units::from_atoms(70).unwrap().into(),
                5 => wrong.outputs[0].1.exposures[0].history[0] ^= 1,
                _ => {
                    wrong.commission_selection = Some(cec_nam::dpos::CommissionSelection {
                        predecessor: 0,
                        through_height: 10,
                    })
                }
            }
            assert!(!matches(&wrong, true));
        }
        let mut request = adoption.clone();
        request.action = Action::RequestExit;
        request.entitlement = [0; 32];
        request.genesis_owner = field(0);
        request.inputs = vec![active.clone()];
        request.nullifiers = vec![field(9)];
        let mut split =
            cec_nam::dpos::split_metadata(&active, Units::from_atoms(46).unwrap()).unwrap();
        split[1].class = Class::Reserved;
        split[1].reservation = field(9).bytes();
        request.outputs = vec![(field(10), split[0].clone()), (field(11), split[1].clone())];
        let rows = vec![([60; 32], adoption.clone()), ([61; 32], request.clone())];
        let applied = |tx: &Id| *tx == rows[0].0;
        let canonical = |_: &Id, s: &cec_nam::dpos::Statement| matches(s, true);
        let roots = retained_genesis_active_roots(&rows, &applied, &canonical);
        assert_eq!(roots.len(), 1);
        let room = |facts: &[(Id, cec_nam::dpos::Statement)], roots: &[(Id, Metadata)]| {
            exit_completion_room_with_genesis(
                facts,
                &applied,
                &|_| None,
                &|_, _| None,
                &|_, _| None,
                &|_, _| None,
                roots,
            )
            .unwrap()
        };
        assert_eq!(room(&rows[..1], &roots), 4);
        assert_eq!(room(&rows, &roots), 8); // exit3 + Active4 + eventual same-role Merge1.
        assert_eq!(
            exit_completion_room_with_entries(
                &rows,
                &applied,
                &|_| None,
                &|_, _| None,
                &|_, _| None,
                &|_, _| None
            )
            .unwrap(),
            3
        ); // Old profiles unchanged.
        let frontier = target_active_frontier_with_genesis(&rows, &applied, &roots).unwrap();
        assert!(frontier == vec![(rows[1].0, split[0].clone())]);
        // An unapplied genesis original cannot supply a consumable predecessor.
        let unknown = target_active_frontier_with_genesis(&rows, &|_| false, &roots).unwrap();
        assert!(unknown == vec![(rows[0].0, active.clone())]);
        let filtered = target_completion_statements_with_genesis(
            &rows,
            &applied,
            &|_, _| None,
            &|_, _| false,
            true,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(room(&filtered, &roots), 4); // Refused imports cannot discharge or split debt.
        let mut duplicate = rows.clone();
        duplicate.push(([62; 32], adoption.clone()));
        let deduplicated = retained_genesis_active_roots(&duplicate, &applied, &canonical);
        assert!(deduplicated == roots);
        assert_eq!(room(&duplicate, &deduplicated), 8);
        let mut residual_exit = request;
        residual_exit.inputs = vec![split[0].clone()];
        residual_exit.nullifiers = vec![field(12)];
        let mut pending = split[0].clone();
        pending.class = Class::Reserved;
        pending.reservation = field(12).bytes();
        residual_exit.outputs = vec![(field(13), pending)];
        assert!(!exit_predecessor_retained_with_genesis(
            &residual_exit,
            &rows,
            &applied,
            &roots
        ));
        assert!(exit_predecessor_retained_with_genesis(
            &residual_exit,
            &rows,
            &|_| true,
            &roots
        ));
        let cap = Capacity::DposB03Local;
        let cert = 41 + AuthorityTag::SIZE + cap.max_slots().div_ceil(8) + 64 * cap.max_slots();
        let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
        assert_eq!(per, 22911);
        // Selected peaks are Adopt: 1+4=5, strict partial: 2+8=10.
        // Keeping blanket12 after adopting typed4 would refuse at 17.
        assert!(check_p8_dependency_capacity_with_capacity(1, 1, 0, 0, per, true, 4, cap).is_err());
        check_p8_dependency_capacity_with_capacity(1, 1, per, per, per, false, 4, cap).unwrap();
        check_p8_dependency_capacity_with_capacity(2, 2, 2 * per, 2 * per, per, false, 8, cap)
            .unwrap();
        let bytes = cap.max_origin_dependency_bytes() - 8 * per;
        check_p8_dependency_capacity_with_capacity(8, 8, bytes, bytes, per, false, 8, cap).unwrap();
        assert!(
            check_p8_dependency_capacity_with_capacity(9, 9, bytes, bytes, per, false, 8, cap)
                .is_err()
        );
        assert!(
            check_p8_dependency_capacity_with_capacity(8, 8, bytes + 1, bytes, per, false, 8, cap)
                .is_err()
        );
        check_fresh_optional_capacity(true, 2, Some(2)).unwrap();
        assert!(check_fresh_optional_capacity(true, 3, Some(2)).is_err());
    }
}
