//! Inactive protected, lazy public replay adapter. Not mod-included until review.
//! The only restore input is the actual retained joint head. DATA descriptors,
//! page roots and copied native continuation JSON never construct this capability.
use crate::{
    genesis::ApplicationGenesis,
    joint_head::{self, OpenedJointHead, ProtectedReadLease},
    observer::{self, BlockEvidence, NativePrefix, ReplayError, ReplayWork, TreeWorkSummary},
};
use cec_core::{Id, wire::Context};
use cec_ledger::{
    page_store::{self, Budget, Change, Coverage, PageStore, Root},
    paged_state::{PagedLedger, PagedStateDescriptor},
    state_view::StateView,
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

#[cfg(test)]
mod frames_genuine_tests;

fn storage<T>(result: page_store::Result<T>) -> Result<T, ReplayError> {
    result.map_err(|_| ReplayError::ProtectedState)
}
fn page_context(genesis: &ApplicationGenesis) -> page_store::Context {
    let context = genesis.ledger().context();
    page_store::Context {
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis: genesis.ledger().genesis_hash(),
    }
}
/// Local file disclosure policy comes from independently initialized genesis,
/// never from a received page or descriptor. Public callers retain shared mode.
fn page_read_access(genesis: &ApplicationGenesis) -> page_store::ReadAccess {
    #[cfg(feature = "pndr-ledger-candidate")]
    if genesis.ledger().descriptor().is_pndr_public_candidate() {
        return page_store::ReadAccess::OwnerReadOnly;
    }
    let _ = genesis;
    page_store::ReadAccess::SharedReadOnly
}
/// The policy comes from the independently initialized genesis, never from a
/// serialized page descriptor or incoming transaction. Normal loading still
/// rejects the offline candidate descriptor.
fn open_from_genesis(
    directory: &Path,
    genesis: &ApplicationGenesis,
    descriptor: &PagedStateDescriptor,
) -> Result<PagedLedger, ReplayError> {
    #[cfg(feature = "pndr-ledger-candidate")]
    if genesis.ledger().descriptor().is_pndr_public_candidate() {
        return Ok(PagedLedger::open_pndr_evaluation(
            directory,
            genesis.ledger().descriptor().bytes(),
            descriptor,
        )?);
    }
    Ok(PagedLedger::open(
        directory,
        genesis.ledger().descriptor().bytes(),
        descriptor,
    )?)
}
fn evidence_store(
    directory: &Path,
    genesis: &ApplicationGenesis,
) -> Result<PageStore, ReplayError> {
    let context = page_context(genesis);
    let mut digest = Sha256::new();
    digest.update(b"CEC-LLWR-BLOCK-EVIDENCE-v1\0");
    digest.update(context.network);
    digest.update(context.config);
    digest.update(context.genesis);
    digest.update(context.profile);
    storage(PageStore::open_observed_with_access(
        &directory.join("block-evidence"),
        digest.finalize().into(),
        context,
        "block_evidence",
        Coverage::DenseU64 { first: 1 },
        false,
        page_read_access(genesis),
    ))
}
fn evidence_at(
    store: &mut PageStore,
    root: &Root,
    height: u64,
) -> Result<BlockEvidence, ReplayError> {
    let raw =
        storage(store.get(root, &height.to_be_bytes()))?.ok_or(ReplayError::ProtectedState)?;
    let evidence: BlockEvidence =
        serde_json::from_slice(&raw).map_err(|_| ReplayError::ProtectedState)?;
    if evidence.height != height {
        return Err(ReplayError::ProtectedState);
    }
    Ok(evidence)
}
fn check_context(
    genesis: &ApplicationGenesis,
    data: &joint_head::RetainedReplay,
) -> Result<(), ReplayError> {
    let context = genesis.ledger().context();
    if data.context.network != context.network
        || data.context.config != context.config
        || data.context.profile != context.profile
        || data.context.genesis != genesis.ledger().genesis_hash()
        || data.engine_genesis_sha != genesis.engine_sha256()
    {
        return Err(ReplayError::ProtectedState);
    }
    Ok(())
}

/// Selected authenticated view. Its owned opaque lease keeps the SAME wallet
/// writer lock alive without borrowing the actor's mutable private store. Every query rechecks the exact selected head before
/// interpreting rooted public data; missing/corrupt pages remain hard errors.
pub struct VerifiedIncremental {
    lease: ProtectedReadLease,
    source_public_record_hash: Id,
    source_selection_hash: Id,
    ledger: PagedLedger,
    prefix: NativePrefix,
    evidence: PageStore,
    evidence_root: Root,
    genesis_state_hash: Id,
    header_previous_app_hash: Id,
}
impl VerifiedIncremental {
    pub fn restore(
        genesis: &ApplicationGenesis,
        head: &OpenedJointHead,
        directory: &Path,
    ) -> Result<Self, ReplayError> {
        let lease = head
            .protected_read_lease()
            .map_err(|_| ReplayError::ProtectedState)?;
        let source_selection_hash = lease.selection_hash();
        let source_public_record_hash = head
            .public_record_hash()
            .map_err(|_| ReplayError::ProtectedState)?;
        let data = head
            .continuation()
            .map_err(|_| ReplayError::ProtectedState)?;
        let RestoredPublic {
            ledger,
            prefix,
            evidence,
            evidence_root,
        } = restore_public(genesis, &data, directory)?;
        if head
            .selection_hash()
            .map_err(|_| ReplayError::ProtectedState)?
            != source_selection_hash
        {
            return Err(ReplayError::ProtectedState);
        }
        lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(Self {
            lease,
            source_public_record_hash,
            source_selection_hash,
            ledger,
            prefix,
            evidence,
            evidence_root,
            genesis_state_hash: genesis.ledger().state_hash(),
            header_previous_app_hash: data.header_previous_app_hash,
        })
    }
    fn check_current(&self) -> Result<(), ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)
    }
    /// Rebase only the private selection after actual actor commits. The exact
    /// selected public record/context/wallet must be unchanged; cached immutable
    /// public pages and Orchard witness cache remain attached to that record.
    pub fn refresh(&mut self, head: &OpenedJointHead) -> Result<(), ReplayError> {
        if head
            .public_record_hash()
            .map_err(|_| ReplayError::ProtectedState)?
            != self.source_public_record_hash
        {
            return Err(ReplayError::ProtectedState);
        }
        let next = head
            .protected_read_lease()
            .map_err(|_| ReplayError::ProtectedState)?;
        if next.expected_context() != self.lease.expected_context()
            || next.wallet_identity() != self.lease.wallet_identity()
        {
            return Err(ReplayError::ProtectedState);
        }
        next.check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        self.source_selection_hash = next.selection_hash();
        self.lease = next;
        self.check_current()
    }
    fn read<T>(
        &mut self,
        query: impl FnOnce(&mut PagedLedger) -> cec_ledger::Result<T>,
    ) -> Result<T, ReplayError> {
        self.check_current()?;
        let result = query(&mut self.ledger).map_err(ReplayError::from);
        self.check_current()?;
        result
    }
    pub fn public_record_hash(&self) -> Id {
        self.source_public_record_hash
    }
    pub fn tree_work(&self) -> Result<cec_crypto::tree_pages::TreePageWork, ReplayError> {
        Ok(self.ledger.tree_work()?)
    }
    pub fn selected_tree_work_unknown_attempts(&self) -> u64 {
        self.ledger.selected_tree_work_unknown_attempts()
    }
    pub fn index_work(&self) -> Vec<page_store::Work> {
        self.ledger.index_work()
    }
    pub fn evidence_work(&self) -> page_store::Work {
        self.evidence.work()
    }
    /// Observational public anchor only; copying it does not mint replay authority.
    pub fn selected_native_anchor(&self) -> Result<(u64, Id), ReplayError> {
        self.check_current()?;
        let anchor = (self.height(), self.prefix.block_hash()?);
        self.check_current()?;
        Ok(anchor)
    }
    pub fn authenticated_native_cursor(&mut self) -> Result<(Id, Id), ReplayError> {
        self.check_current()?;
        let block = self.prefix.block_hash()?;
        let parent = if self.height() <= 1 {
            [0; 32]
        } else {
            evidence_at(
                &mut self.evidence,
                &self.evidence_root,
                self.prefix.height() - 1,
            )?
            .block_hash
        };
        self.check_current()?;
        Ok((block, parent))
    }
    /// Exact dense payment row count bound by the canonical public descriptor.
    pub fn payment_count(&self) -> u64 {
        self.ledger.descriptor().index_roots()[8].count()
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        self.read(|ledger| ledger.payment(index))
    }
    pub fn swap_record(&mut self, id: &Id) -> Result<Option<cec_ledger::SwapRecord>, ReplayError> {
        self.read(|ledger| ledger.swap_record(id))
    }
    /// Exact dense release count authenticated by the paged state descriptor.
    pub fn swap_release_count(&self) -> u64 {
        self.ledger.swap_release_count()
    }
    /// Bounded rooted reads include the original frozen branch bytes and its
    /// authenticated checkpoint/tree placement, under the current read lease.
    pub fn swap_release(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicSwapReleaseRow, ReplayError> {
        self.read(|ledger| ledger.swap_release(index))
    }
    /// Rooted CURRENT references, distinct from permanent first-owner sealed_by.
    /// Every page checks the actual selected lease before and after storage I/O.
    pub fn unresolved_seals_for_nullifier(
        &mut self,
        nf: &Id,
        after_seal: Option<&Id>,
        limit: usize,
    ) -> Result<cec_ledger::paged_state::UnresolvedSealPage, ReplayError> {
        self.read(|ledger| ledger.unresolved_seals_for_nullifier(nf, after_seal, limit))
    }
    pub fn unresolved_seals(
        &mut self,
        after_seal: Option<&Id>,
        limit: usize,
    ) -> Result<cec_ledger::paged_state::UnresolvedSealPage, ReplayError> {
        self.read(|ledger| ledger.unresolved_seals(after_seal, limit))
    }
    pub fn network_descriptor(&self) -> &cec_ledger::descriptor::NetworkDescriptor {
        self.ledger.network_descriptor()
    }
    pub fn context(&self) -> Context {
        self.ledger.context()
    }
    pub fn genesis_hash(&self) -> Id {
        self.ledger.descriptor().genesis()
    }
    /// Swap time is read from the authenticated selected native prefix.
    pub fn consensus_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        self.ledger
            .network_descriptor()
            .swaps_enabled()
            .then(|| self.prefix.consensus_time())
    }
    pub fn height(&self) -> u64 {
        self.ledger.height()
    }
    pub fn state_hash(&self) -> Id {
        self.ledger.state_hash()
    }
    pub fn root(&self) -> Id {
        self.ledger.root()
    }
    pub fn tree_size(&self) -> u64 {
        self.ledger.tree_size()
    }
    pub fn selection_hash(&self) -> Id {
        self.source_selection_hash
    }
    pub fn source_selection_hash(&self) -> Id {
        self.source_selection_hash
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id, ReplayError> {
        self.read(|ledger| ledger.commitment(position))
    }
    pub fn witness(&mut self, position: u64) -> Result<cec_crypto::MerklePath, ReplayError> {
        self.read(|ledger| ledger.witness(position))
    }
    pub fn spend(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        self.read(|ledger| ledger.spend(nf))
    }
    pub fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        self.read(|ledger| ledger.applied(id))
    }
    pub fn accepted_root(&mut self, root: &Id) -> Result<bool, ReplayError> {
        self.read(|ledger| ledger.accepted_root(root))
    }
    pub fn sealed_by(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        self.read(|ledger| ledger.sealed_by(nf))
    }
    pub fn seal(
        &mut self,
        id: &Id,
    ) -> Result<Option<cec_ledger::state_view::SealData>, ReplayError> {
        self.read(|ledger| ledger.seal(id))
    }
    pub fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        self.read(|ledger| ledger.control_position(id))
    }
    pub fn state_hash_at(&mut self, height: u64) -> Result<Id, ReplayError> {
        self.check_current()?;
        let result = if height == 0 {
            Ok(self.genesis_state_hash)
        } else if height > self.height() {
            Err(ReplayError::Evidence)
        } else {
            evidence_at(&mut self.evidence, &self.evidence_root, height).map(|e| e.state_hash)
        };
        self.check_current()?;
        result
    }
}

struct RestoredPublic {
    ledger: PagedLedger,
    prefix: NativePrefix,
    evidence: PageStore,
    evidence_root: Root,
}
fn restore_public(
    genesis: &ApplicationGenesis,
    data: &joint_head::RetainedReplay,
    directory: &Path,
) -> Result<RestoredPublic, ReplayError> {
    check_context(genesis, &data)?;
    if <Id>::from(Sha256::digest(&data.paged_descriptor)) != data.paged_descriptor_sha {
        return Err(ReplayError::ProtectedState);
    }
    let descriptor = PagedStateDescriptor::decode(&data.paged_descriptor)?;
    if descriptor.context() != genesis.ledger().context()
        || descriptor.genesis() != genesis.ledger().genesis_hash()
        || descriptor.height() != data.height
        || descriptor.state_hash() != data.app_hash
        || descriptor.encode()? != data.paged_descriptor
    {
        return Err(ReplayError::ProtectedState);
    }
    let ledger = open_from_genesis(directory, genesis, &descriptor)?;
    let prefix = NativePrefix::from_retained(data, genesis)?;
    if data.height > 0
        && genesis.ledger().descriptor().swaps_enabled()
        && ledger.block_context()
            != (cec_core::block_context::BlockContext {
                height: data.height,
                time: Some(prefix.consensus_time()),
            })
    {
        return Err(ReplayError::ProtectedState);
    }
    let mut evidence = evidence_store(directory, genesis)?;
    let evidence_root = storage(Root::decode(&data.block_evidence_descriptor))?;
    if evidence_root.count() != data.height
        || evidence_root.encode() != data.block_evidence_descriptor
    {
        return Err(ReplayError::ProtectedState);
    }
    check_retained_root_bindings(&descriptor, &evidence_root, &data)?;
    // Access validates the root's own store/context/namespace and complete
    // dense coverage. Genesis has an empty dense root, checked through page.
    storage(evidence.page(&evidence_root, &[], None, 1))?;
    if data.height > 0 {
        let last = evidence_at(&mut evidence, &evidence_root, data.height)?;
        if last.state_hash != data.app_hash
            || last.block_hash != data.block_hash
            || last.result_hash != data.result_hash
            || last.validator_hash != data.validators_hash
            || last.consensus_time
                != genesis
                    .ledger()
                    .descriptor()
                    .swaps_enabled()
                    .then(|| prefix.consensus_time())
        {
            return Err(ReplayError::ProtectedState);
        }
    } else if data.app_hash != genesis.ledger().state_hash() {
        return Err(ReplayError::ProtectedState);
    }
    Ok(RestoredPublic {
        ledger,
        prefix,
        evidence,
        evidence_root,
    })
}
/// Exact historical-parent replay only. This never creates an ordinary live
/// VerifiedIncremental or ProtectedReadLease over a provider-stale parent.
pub fn begin_history_recovery(
    genesis: &ApplicationGenesis,
    recovery: &joint_head::OpenedHistoryRecovery,
    directory: &Path,
) -> Result<ReplayStart, ReplayError> {
    let lease = recovery
        .read_lease()
        .map_err(|_| ReplayError::ProtectedState)?;
    let data = recovery
        .continuation()
        .map_err(|_| ReplayError::ProtectedState)?;
    let RestoredPublic {
        mut ledger,
        prefix,
        evidence,
        evidence_root,
    } = restore_public(genesis, &data, directory)?;
    let target = recovery
        .reconstruction_target()
        .map_err(|_| ReplayError::ProtectedState)?;
    ledger.reconstruct_target_layout(&target)?;
    lease.check().map_err(|_| ReplayError::ProtectedState)?;
    let basis = ReplayBasis {
        selection_hash: recovery.source_hash(),
        public_record_hash: Some(recovery.source_public()),
        height: ledger.height(),
        app_hash: ledger.state_hash(),
        context: ledger.context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    Ok(ReplayStart {
        basis,
        ledger,
        prefix,
        evidence,
        evidence_root,
        header_previous_app_hash: data.header_previous_app_hash,
    })
}

/// Read-only public work basis, minted only from a selected protected view.
/// Moving this value to a worker releases the selected read lease and writer
/// actor may continue private commits. No Deserialize/Clone/trust constructor.
struct ReplayBasis {
    selection_hash: Id,
    public_record_hash: Option<Id>,
    height: u64,
    app_hash: Id,
    context: Context,
    genesis_hash: Id,
}
pub struct ReplayStart {
    basis: ReplayBasis,
    ledger: PagedLedger,
    prefix: NativePrefix,
    evidence: PageStore,
    evidence_root: Root,
    header_previous_app_hash: Id,
}
impl ReplayStart {
    pub fn publication_budget(&self) -> Option<page_store::PublicationBudget> {
        self.evidence.publication_budget()
    }
    pub fn set_publication_budget(&mut self, budget: Option<page_store::PublicationBudget>) {
        self.ledger.set_publication_budget(budget.clone());
        self.evidence.set_publication_budget(budget);
    }

    pub fn replay(
        self,
        genesis: &ApplicationGenesis,
        directory: &Path,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
    ) -> Result<CompletedReplay, ReplayError> {
        self.replay_with_cancel(
            genesis,
            directory,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    /// Cancellation/deadline are worker controls, never wallet authority.
    pub fn replay_with_cancel(
        self,
        genesis: &ApplicationGenesis,
        directory: &Path,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<CompletedReplay, ReplayError> {
        complete(
            genesis,
            directory,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            self.basis,
            self.ledger,
            self.prefix,
            self.evidence,
            self.evidence_root,
            self.header_previous_app_hash,
            cancel,
            deadline,
        )
    }
}
/// Mint a worker start while the actor owns the retained joint head. Worker gets
/// complete authenticated public data, never a lock or private writer authority.
pub fn begin_suffix(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
) -> Result<ReplayStart, ReplayError> {
    let view = VerifiedIncremental::restore(genesis, head, directory)?;
    let public_record_hash = head
        .public_record_hash()
        .map_err(|_| ReplayError::ProtectedState)?;
    view.check_current()?;
    let basis = ReplayBasis {
        selection_hash: view.source_selection_hash,
        public_record_hash: Some(public_record_hash),
        height: view.ledger.height(),
        app_hash: view.ledger.state_hash(),
        context: view.ledger.context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let mut start = ReplayStart {
        basis,
        ledger: view.ledger,
        prefix: view.prefix,
        evidence: view.evidence,
        evidence_root: view.evidence_root,
        header_previous_app_hash: view.header_previous_app_hash,
    };
    start.set_publication_budget(head.publication_budget());
    Ok(start)
}

/// Historical fixture author: preserve an actual authenticated legacy parent's
/// layout while the normal native/common suffix evaluator creates the target.
/// No caller-supplied descriptor, cutoff or completion capability is accepted.
#[cfg(feature = "local-fault-tests")]
pub fn qualification_legacy_suffix(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
) -> Result<ReplayStart, ReplayError> {
    let mut start = begin_suffix(genesis, head, directory)?;
    let parent = start.ledger.descriptor();
    if parent.payment_binary_from().is_some() {
        return Err(ReplayError::ProtectedState);
    }
    start.ledger.reconstruct_target_layout(&parent)?;
    Ok(start)
}

/// Fixed negative layouts for genuine historical qualification only. These
/// deliberately wrong DATA choices still require native replay and cannot
/// bypass historical finish or install any target.
#[cfg(feature = "local-fault-tests")]
#[derive(Clone, Copy)]
pub enum QualificationHistoryLayout {
    ParentDefault,
    Legacy,
    EarlierCutoff,
    MovedCutoff,
}

#[cfg(feature = "local-fault-tests")]
pub fn qualification_history_wrong_layout(
    genesis: &ApplicationGenesis,
    recovery: &joint_head::OpenedHistoryRecovery,
    directory: &Path,
    layout: QualificationHistoryLayout,
) -> Result<ReplayStart, ReplayError> {
    // Authenticate and check the actual target and scope before faulting only
    // the unselected replay writer. The retained parent/intent stay unchanged.
    let mut start = begin_history_recovery(genesis, recovery, directory)?;
    if matches!(layout, QualificationHistoryLayout::ParentDefault) {
        let parent = start.ledger.descriptor();
        start.ledger = open_from_genesis(directory, genesis, &parent)?;
        return Ok(start);
    }
    let target = recovery
        .reconstruction_target()
        .map_err(|_| ReplayError::ProtectedState)?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&target.encode()?).map_err(|_| ReplayError::ProtectedState)?;
    match layout {
        QualificationHistoryLayout::Legacy => {
            value
                .as_object_mut()
                .ok_or(ReplayError::ProtectedState)?
                .remove("payment_binary_from");
            value["schema"] = if value.get("swap_root").is_some() {
                "cec-paged-ledger-v2".into()
            } else {
                "cec-paged-ledger-v1".into()
            };
        }
        QualificationHistoryLayout::EarlierCutoff => {
            let cutoff = target
                .payment_binary_from()
                .ok_or(ReplayError::ProtectedState)?;
            value["payment_binary_from"] = cutoff
                .checked_sub(1)
                .ok_or(ReplayError::ProtectedState)?
                .into();
        }
        QualificationHistoryLayout::MovedCutoff => {
            let cutoff = target
                .payment_binary_from()
                .ok_or(ReplayError::ProtectedState)?;
            let count = value["applied_count"]
                .as_u64()
                .ok_or(ReplayError::ProtectedState)?;
            if count <= cutoff {
                return Err(ReplayError::ProtectedState);
            }
            value["payment_binary_from"] = count.into();
        }
        QualificationHistoryLayout::ParentDefault => unreachable!(),
    }
    let wrong = PagedStateDescriptor::decode(
        &cec_core::cj::encode(&value).map_err(|_| ReplayError::ProtectedState)?,
    )?;
    start.ledger.reconstruct_target_layout(&wrong)?;
    recovery
        .read_lease()
        .map_err(|_| ReplayError::ProtectedState)?
        .check()
        .map_err(|_| ReplayError::ProtectedState)?;
    Ok(start)
}

/// An unselected completed replay. Only the observer can construct this seal;
/// joint_head must bind its durable complete roots before selecting a candidate.
/// It intentionally has no Clone, Deserialize, public trusted-root constructor,
/// or conversion to a selected VerifiedIncremental view.
pub struct CompletedReplay {
    basis: ReplayBasis,
    ledger: PagedLedger,
    prefix: NativePrefix,
    paged_descriptor: Vec<u8>,
    evidence_root: Root,
    evidence: PageStore,
    block_evidence_descriptor: Vec<u8>,
    previous_app_hash: Id,
    genesis_state_hash: Id,
    candidate_tree_work: TreeWorkSummary,
    work: ReplayWork,
}
impl CompletedReplay {
    pub fn authenticated_native_cursor(&mut self) -> Result<(Id, Id), ReplayError> {
        let block = self.prefix.block_hash()?;
        let parent = if self.height() <= 1 {
            [0; 32]
        } else {
            evidence_at(
                &mut self.evidence,
                &self.evidence_root,
                self.prefix.height() - 1,
            )?
            .block_hash
        };
        Ok((block, parent))
    }
    /// Consumes a real observer completion under the actor's current lease.
    /// Private commits may have advanced the head, but its public record must
    /// still exactly equal the authenticated source. No DATA input mints a seal.
    #[cfg(not(test))]
    pub fn candidate(
        self,
        head: &OpenedJointHead,
    ) -> joint_head::Result<joint_head::ReplayCandidate> {
        head.prepare_replay_candidate(self)
    }
    pub fn source_selection_hash(&self) -> Id {
        self.basis.selection_hash
    }
    pub fn source_public_record_hash(&self) -> Option<Id> {
        self.basis.public_record_hash
    }
    pub fn source_height(&self) -> u64 {
        self.basis.height
    }
    pub fn source_app_hash(&self) -> Id {
        self.basis.app_hash
    }
    pub fn context(&self) -> Context {
        self.ledger.context()
    }
    pub fn genesis_hash(&self) -> Id {
        self.ledger.descriptor().genesis()
    }
    pub(crate) fn native_prefix(&self) -> &NativePrefix {
        &self.prefix
    }
    pub(crate) fn paged_descriptor(&self) -> &[u8] {
        &self.paged_descriptor
    }
    pub(crate) fn block_evidence_descriptor(&self) -> &[u8] {
        &self.block_evidence_descriptor
    }
    pub(crate) fn block_evidence_root(&self) -> Id {
        self.evidence_root.commitment()
    }
    pub(crate) fn block_evidence_count(&self) -> u64 {
        self.evidence_root.count()
    }
    pub fn app_hash(&self) -> Id {
        self.ledger.state_hash()
    }
    pub(crate) fn previous_app_hash(&self) -> Id {
        self.previous_app_hash
    }
    /// Swap time is read from the authenticated selected native prefix.
    pub fn consensus_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        self.ledger
            .network_descriptor()
            .swaps_enabled()
            .then(|| self.prefix.consensus_time())
    }
    pub fn height(&self) -> u64 {
        self.ledger.height()
    }
    pub fn root(&self) -> Id {
        self.ledger.root()
    }
    pub fn tree_size(&self) -> u64 {
        self.ledger.tree_size()
    }
    pub fn network_descriptor(&self) -> &cec_ledger::descriptor::NetworkDescriptor {
        self.ledger.network_descriptor()
    }
    pub fn payment_count(&self) -> u64 {
        self.ledger.descriptor().index_roots()[8].count()
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        Ok(self.ledger.payment(index)?)
    }
    pub fn swap_record(&mut self, id: &Id) -> Result<Option<cec_ledger::SwapRecord>, ReplayError> {
        Ok(self.ledger.swap_record(id)?)
    }
    pub fn swap_release_count(&self) -> u64 {
        self.ledger.swap_release_count()
    }
    pub fn swap_release(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicSwapReleaseRow, ReplayError> {
        Ok(self.ledger.swap_release(index)?)
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id, ReplayError> {
        Ok(self.ledger.commitment(position)?)
    }
    pub fn witness(&mut self, position: u64) -> Result<cec_crypto::MerklePath, ReplayError> {
        Ok(self.ledger.witness(position)?)
    }
    pub fn spend(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        Ok(self.ledger.spend(nf)?)
    }
    pub fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        Ok(self.ledger.applied(id)?)
    }
    pub fn accepted_root(&mut self, root: &Id) -> Result<bool, ReplayError> {
        Ok(self.ledger.accepted_root(root)?)
    }
    pub fn sealed_by(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        Ok(self.ledger.sealed_by(nf)?)
    }
    pub fn seal(
        &mut self,
        id: &Id,
    ) -> Result<Option<cec_ledger::state_view::SealData>, ReplayError> {
        Ok(self.ledger.seal(id)?)
    }
    pub fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        Ok(self.ledger.control_position(id)?)
    }
    pub fn state_hash_at(&mut self, height: u64) -> Result<Id, ReplayError> {
        if height == 0 {
            return Ok(self.genesis_state_hash);
        }
        if height > self.height() {
            return Err(ReplayError::Evidence);
        }
        Ok(evidence_at(&mut self.evidence, &self.evidence_root, height)?.state_hash)
    }
    pub fn tree_work(&self) -> Result<cec_crypto::tree_pages::TreePageWork, ReplayError> {
        Ok(self.ledger.tree_work()?)
    }
    pub fn selected_tree_work_unknown_attempts(&self) -> u64 {
        self.ledger.selected_tree_work_unknown_attempts()
    }
    pub fn ledger_work(&self) -> cec_ledger::paged_state::PagedLedgerWork {
        self.ledger.work()
    }
    pub fn index_work(&self) -> Vec<page_store::Work> {
        self.ledger.index_work()
    }
    pub fn evidence_work(&self) -> page_store::Work {
        self.evidence.work()
    }
    pub fn candidate_tree_work(&self) -> TreeWorkSummary {
        self.candidate_tree_work
    }
    pub fn work(&self) -> &ReplayWork {
        &self.work
    }
}

fn complete(
    genesis: &ApplicationGenesis,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
    basis: ReplayBasis,
    mut ledger: PagedLedger,
    mut prefix: NativePrefix,
    mut evidence: PageStore,
    mut evidence_root: Root,
    retained_header_app_hash: Id,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<CompletedReplay, ReplayError> {
    crate::native::check_control(&cancel, deadline)?;
    let start = ledger.height();
    if end_height > i64::MAX as u64
        || end_height < start
        || end_height - start > observer::MAX_REPLAY_BATCH
        || ledger.context() != genesis.ledger().context()
        || prefix.height() != start
        || basis.context != ledger.context()
        || basis.genesis_hash != genesis.ledger().genesis_hash()
        || basis.height > start
        || (basis.height == start && basis.app_hash != ledger.state_hash())
    {
        return Err(ReplayError::Evidence);
    }
    let crypto = genesis.crypto();
    let before = crypto.verification_stats();
    let mut work = ReplayWork {
        history_counters_complete: true,
        ..Default::default()
    };
    let mut candidate_tree_work = TreeWorkSummary::default();
    let mut previous_app_hash = retained_header_app_hash;
    if end_height > start {
        let batch = observer::replay_batch_controlled(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            Some(&prefix),
            end_height,
            cancel.clone(),
            deadline,
            |context, app_hash, entries| {
                crate::native::check_control(&cancel, deadline)?;
                if app_hash != ledger.state_hash() {
                    return Err(ReplayError::Evidence);
                }
                let prepared = ledger.prepare_with_context(&crypto, context, entries);
                candidate_tree_work.record(ledger.last_candidate_tree_work())?;
                let prepared = prepared.map_err(|source| ReplayError::PagedAttempt {
                    source,
                    candidate_tree_work,
                    selected_tree_work: ledger.tree_work().ok(),
                    selected_tree_work_unknown_attempts: ledger
                        .selected_tree_work_unknown_attempts(),
                })?;
                crate::native::check_control(&cancel, deadline)?;
                ledger
                    .activate(&prepared)
                    .map_err(|source| ReplayError::PagedAttempt {
                        source,
                        candidate_tree_work,
                        selected_tree_work: ledger.tree_work().ok(),
                        selected_tree_work_unknown_attempts: ledger
                            .selected_tree_work_unknown_attempts(),
                    })?;
                Ok(ledger.state_hash())
            },
        )?;
        // Native Complete/EOF/exit succeeded before evidence root publication.
        // All roots remain unselected if any following write or head check fails.
        for chunk in batch.evidence.chunks(64) {
            crate::native::check_control(&cancel, deadline)?;
            let changes = chunk
                .iter()
                .map(|block| {
                    let raw = serde_json::to_vec(block).map_err(|_| ReplayError::Evidence)?;
                    Ok(Change::Put(block.height.to_be_bytes().to_vec(), raw))
                })
                .collect::<Result<Vec<_>, ReplayError>>()?;
            evidence_root = storage(evidence.apply(&evidence_root, &changes, Budget::default()))?;
        }
        previous_app_hash = batch.last_header_app_hash;
        prefix = batch.prefix;
        work = batch.work;
    }
    if evidence_root.count() != ledger.height() {
        return Err(ReplayError::ProtectedState);
    }
    let after = crypto.verification_stats();
    work.proof_checks = after
        .proof_checks
        .checked_sub(before.proof_checks)
        .ok_or(ReplayError::Evidence)?;
    work.authorization_checks = after
        .authorization_checks
        .checked_sub(before.authorization_checks)
        .ok_or(ReplayError::Evidence)?;
    let paged_descriptor = ledger.public_root_descriptor()?;
    let block_evidence_descriptor = evidence_root.encode();
    // Reopen from exact generated descriptor and root before giving a seal to
    // joint_head. This checks durable root objects without scanning all history.
    let descriptor = PagedStateDescriptor::decode(&paged_descriptor)?;
    open_from_genesis(directory, genesis, &descriptor)?;
    storage(evidence.page(&evidence_root, &[], None, 1))?;
    crate::native::check_control(&cancel, deadline)?;
    Ok(CompletedReplay {
        basis,
        ledger,
        prefix,
        paged_descriptor,
        evidence_root,
        evidence,
        block_evidence_descriptor,
        previous_app_hash,
        genesis_state_hash: genesis.ledger().state_hash(),
        candidate_tree_work,
        work,
    })
}

/// Continue exclusively from the intact, selected protected record. One call is
/// a finite batch, including no-op restore; callers may select between turns.
pub fn replay_suffix(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
) -> Result<CompletedReplay, ReplayError> {
    begin_suffix(genesis, head, directory)?.replay(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
    )
}

/// Explicit fresh bootstrap, allowed only while the exact current initial
/// selection is retained. All public authority begins at genuine verified CEC/native
/// genesis, then follows the same paged evaluator and native verification loop.
pub fn bootstrap(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
) -> Result<CompletedReplay, ReplayError> {
    bootstrap_with_cancel(
        genesis,
        head,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
    )
}
pub fn bootstrap_with_cancel(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<CompletedReplay, ReplayError> {
    bootstrap_with_cancel_observed(
        genesis,
        head,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
        cancel,
        deadline,
        None,
    )
}

/// Local compatibility fixture author only. Replays genuine native/common
/// history from a fresh protected genesis under the historical legacy writer.
/// No caller supplies a layout, cutoff, ledger, prefix or completion capability.
#[cfg(feature = "local-fault-tests")]
pub fn qualification_bootstrap_legacy(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
) -> Result<CompletedReplay, ReplayError> {
    let deadline = Instant::now() + crate::native::DEFAULT_NATIVE_WAIT;
    let cancel = Arc::new(AtomicBool::new(false));
    let initial = bootstrap_with_cancel(
        genesis,
        head,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        0,
        cancel.clone(),
        deadline,
    )?;
    let mut value: serde_json::Value = serde_json::from_slice(&initial.paged_descriptor)
        .map_err(|_| ReplayError::ProtectedState)?;
    value
        .as_object_mut()
        .ok_or(ReplayError::ProtectedState)?
        .remove("payment_binary_from");
    value["schema"] = if genesis.ledger().descriptor().swaps_enabled() {
        "cec-paged-ledger-v2".into()
    } else {
        "cec-paged-ledger-v1".into()
    };
    let legacy = PagedStateDescriptor::decode(
        &cec_core::cj::encode(&value).map_err(|_| ReplayError::ProtectedState)?,
    )?;
    full_from_genesis_with_target(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
        initial.basis,
        cancel,
        deadline,
        None,
        head.publication_budget(),
        Some(&legacy),
    )
}
/// Timing DATA only; this neither creates nor substitutes replay authority.
pub struct GenesisImportObservation {
    pub started: Instant,
    pub finished: Instant,
    pub completed: bool,
    /// Opt-in bounded cost DATA from the same recomputing import.
    pub cost: serde_json::Value,
}
pub fn bootstrap_with_cancel_observed(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    import_observation: Option<&mut Option<GenesisImportObservation>>,
) -> Result<CompletedReplay, ReplayError> {
    crate::native::check_control(&cancel, deadline)?;
    let context = genesis.ledger().context();
    if head.expected_context()
        != &(joint_head::Context {
            network: context.network,
            config: context.config,
            genesis: genesis.ledger().genesis_hash(),
            profile: context.profile,
        })
    {
        return Err(ReplayError::ProtectedState);
    }
    match head.continuation() {
        Err(joint_head::Error::InitializationRequired) => {}
        _ => return Err(ReplayError::ProtectedState),
    }
    if end_height > i64::MAX as u64 {
        return Err(ReplayError::Evidence);
    }
    let source_selection_hash = head
        .selection_hash()
        .map_err(|_| ReplayError::ProtectedState)?;
    let basis = ReplayBasis {
        selection_hash: source_selection_hash,
        public_record_hash: None,
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    full_from_genesis(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
        basis,
        cancel,
        deadline,
        import_observation,
        head.publication_budget(),
    )
}

// Bootstrap and explicit repair share the actual native verification loop and
// paged CEC evaluator. Only this module can supply a from-genesis work basis.
fn full_from_genesis(
    genesis: &ApplicationGenesis,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
    basis: ReplayBasis,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    import_observation: Option<&mut Option<GenesisImportObservation>>,
    publication: Option<page_store::PublicationBudget>,
) -> Result<CompletedReplay, ReplayError> {
    full_from_genesis_with_target(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        end_height,
        basis,
        cancel,
        deadline,
        import_observation,
        publication,
        None,
    )
}

fn full_from_genesis_with_target(
    genesis: &ApplicationGenesis,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    end_height: u64,
    basis: ReplayBasis,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    import_observation: Option<&mut Option<GenesisImportObservation>>,
    publication: Option<page_store::PublicationBudget>,
    target: Option<&PagedStateDescriptor>,
) -> Result<CompletedReplay, ReplayError> {
    crate::native::check_control(&cancel, deadline)?;
    if end_height > i64::MAX as u64 {
        return Err(ReplayError::Evidence);
    }
    let (prefix, genesis_work) = NativePrefix::genesis_controlled(
        genesis,
        helper,
        engine_genesis_file,
        cancel.clone(),
        deadline,
    )?;
    let import_started = import_observation.as_ref().map(|_| Instant::now());
    let mut cost = import_observation
        .as_ref()
        .map(|_| cec_ledger::genesis_import_observation::GenesisImportObservation::new());
    let imported = match target {
        Some(target) => PagedLedger::import_genesis_reconstructing_target(
            directory,
            genesis.ledger(),
            cost.as_mut(),
            publication.clone(),
            page_read_access(genesis),
            target,
        ),
        None => PagedLedger::import_genesis_reusing_objects_observed_budgeted_with_access(
            directory,
            genesis.ledger(),
            cost.as_mut(),
            publication.clone(),
            page_read_access(genesis),
        ),
    };
    if let (Some(observation), Some(started)) = (import_observation, import_started) {
        *observation = Some(GenesisImportObservation {
            started,
            finished: Instant::now(),
            completed: imported.is_ok(),
            cost: cost.expect("observed import").snapshot(),
        });
    }
    let ledger =
        imported.map_err(|source| with_prior_work(ReplayError::from(source), &genesis_work))?;
    let mut evidence = evidence_store(directory, genesis)
        .map_err(|source| with_prior_work(source, &genesis_work))?;
    evidence.set_publication_budget(publication);
    let evidence_root = evidence.empty_root();
    let first = end_height.min(observer::MAX_REPLAY_BATCH);
    let mut completed = complete(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        first,
        basis,
        ledger,
        prefix,
        evidence,
        evidence_root,
        genesis.ledger().state_hash(),
        cancel.clone(),
        deadline,
    )
    .map_err(|source| with_prior_work(source, &genesis_work))?;
    completed.work.add(&genesis_work)?;
    // Only authenticated results from our preceding completed turn supply the
    // next unselected prefix; no external snapshot or lower prefix is accepted.
    while completed.ledger.height() < end_height {
        let target = completed
            .ledger
            .height()
            .checked_add(observer::MAX_REPLAY_BATCH)
            .unwrap_or(end_height)
            .min(end_height);
        let cumulative = completed.work.clone();
        let cumulative_tree = completed.candidate_tree_work;
        completed = complete(
            genesis,
            directory,
            helper,
            engine_genesis_file,
            blocks_directory,
            target,
            completed.basis,
            completed.ledger,
            completed.prefix,
            completed.evidence,
            completed.evidence_root,
            completed.previous_app_hash,
            cancel.clone(),
            deadline,
        )
        .map_err(|source| with_prior_work(source, &cumulative))?;
        completed.work.add(&cumulative)?;
        completed.candidate_tree_work.add(&cumulative_tree)?;
    }
    Ok(completed)
}

fn with_prior_work(source: ReplayError, prior: &ReplayWork) -> ReplayError {
    let mut work = prior.clone();
    if let Some(observed) = source.observed_work() {
        if work.add(observed).is_err() {
            work = prior.clone();
            work.history_counters_complete = false;
        }
    } else {
        // Preserve completed earlier turns without inventing zero I/O for an
        // attempt whose observer counters are not available.
        work.history_counters_complete = false;
    }
    ReplayError::Observed {
        source: Box::new(source),
        work,
    }
}

/// An explicitly repaired public cache reopened under the unchanged protected
/// head. No private generation, reservation, cursor or replay record is written.
pub struct RepairedPublicCache {
    view: VerifiedIncremental,
    work: ReplayWork,
    candidate_tree_work: TreeWorkSummary,
    replay_ledger_work: cec_ledger::paged_state::PagedLedgerWork,
    replay_index_work: Vec<page_store::Work>,
    replay_evidence_work: page_store::Work,
    replay_selected_tree_work: cec_crypto::tree_pages::TreePageWork,
    replay_selected_tree_work_unknown_attempts: u64,
}
impl RepairedPublicCache {
    pub fn into_view(self) -> VerifiedIncremental {
        self.view
    }
    pub fn work(&self) -> &ReplayWork {
        &self.work
    }
    pub fn candidate_tree_work(&self) -> &TreeWorkSummary {
        &self.candidate_tree_work
    }
    pub fn replay_ledger_work(&self) -> cec_ledger::paged_state::PagedLedgerWork {
        self.replay_ledger_work
    }
    pub fn replay_index_work(&self) -> &[page_store::Work] {
        &self.replay_index_work
    }
    pub fn replay_evidence_work(&self) -> page_store::Work {
        self.replay_evidence_work
    }
    pub fn replay_selected_tree_work(&self) -> cec_crypto::tree_pages::TreePageWork {
        self.replay_selected_tree_work
    }
    pub fn replay_selected_tree_work_unknown_attempts(&self) -> u64 {
        self.replay_selected_tree_work_unknown_attempts
    }
}

// Page generation counts storage turns, not monetary state. Evidence turns can
// differ between full replay and the original short suffixes. Reuse ONLY the
// actual retained generation after proving that every other root field,
// including immutable object references and dense coverage, is identical.
fn same_root_content(rebuilt: &Root, retained: &Root) -> Result<bool, ReplayError> {
    let mut rebuilt: serde_json::Value =
        serde_json::from_slice(&rebuilt.encode()).map_err(|_| ReplayError::ProtectedState)?;
    let mut retained: serde_json::Value =
        serde_json::from_slice(&retained.encode()).map_err(|_| ReplayError::ProtectedState)?;
    for value in [&mut rebuilt, &mut retained] {
        let generation = value
            .as_object_mut()
            .and_then(|object| object.remove("generation"))
            .ok_or(ReplayError::ProtectedState)?;
        if generation.as_u64().is_none() {
            return Err(ReplayError::ProtectedState);
        }
    }
    Ok(rebuilt == retained)
}

fn check_retained_root_bindings(
    descriptor: &PagedStateDescriptor,
    evidence: &Root,
    retained: &joint_head::RetainedReplay,
) -> Result<(), ReplayError> {
    if descriptor.recovery_digest() != retained.recovery_global_digest {
        return Err(ReplayError::ProtectedState);
    }
    let mut roots = vec![(
        "commitment_tree".to_string(),
        descriptor.root(),
        descriptor.tree_size(),
    )];
    for (name, root) in PagedStateDescriptor::index_names()
        .iter()
        .zip(descriptor.index_roots())
    {
        roots.push(((*name).to_string(), root.commitment(), root.count()));
    }
    roots.push((
        "block_evidence".to_string(),
        evidence.commitment(),
        evidence.count(),
    ));
    if roots != retained.state_roots {
        return Err(ReplayError::ProtectedState);
    }
    Ok(())
}

fn check_repaired_record(
    completed: &CompletedReplay,
    retained: &joint_head::RetainedReplay,
    expected_prefix: &NativePrefix,
) -> Result<(), ReplayError> {
    check_repaired_record_diagnostic(completed, retained, expected_prefix)
        .map_err(|failure| failure.source)
}

/// Stable diagnostic DATA for the explicit guarded recovery path. These errors
/// neither mint history authority nor alter the maintained replay checks.
#[derive(Clone, Copy, Debug)]
pub enum JointRecoveryStage {
    Basis,
    FullReplay,
    RetainedComparison(u8),
    Reopen,
    FinalLease,
}
#[derive(Debug)]
pub struct JointRecoveryFailure {
    stage: JointRecoveryStage,
    source: ReplayError,
}
impl JointRecoveryFailure {
    pub fn stage_code(&self) -> u16 {
        match self.stage {
            JointRecoveryStage::Basis => 1,
            JointRecoveryStage::FullReplay => 2,
            JointRecoveryStage::Reopen => 3,
            JointRecoveryStage::FinalLease => 4,
            JointRecoveryStage::RetainedComparison(field) => 100 + u16::from(field),
        }
    }
    pub fn source_class_code(&self) -> u16 {
        fn class(source: &ReplayError) -> u16 {
            match source {
                ReplayError::Observed { source, .. } => class(source),
                ReplayError::Native(source) => {
                    100 + match source {
                        crate::native::NativeError::Io(_) => 1,
                        crate::native::NativeError::Encoding(_)
                        | crate::native::NativeError::Protocol => 2,
                        crate::native::NativeError::BinaryPin => 3,
                        crate::native::NativeError::Limit => 4,
                        crate::native::NativeError::Rejected => 5,
                        crate::native::NativeError::Incomplete => 6,
                        crate::native::NativeError::Cancelled => 7,
                        crate::native::NativeError::Timeout => 8,
                        crate::native::NativeError::Unsupported => 9,
                    }
                }
                ReplayError::Ledger(_) => 1,
                ReplayError::ProtectedState => 2,
                ReplayError::Evidence => 3,
                ReplayError::PagedAttempt { .. } => 4,
            }
        }
        class(&self.source)
    }
}
impl std::fmt::Display for JointRecoveryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GUARDED_JOINT_RECOVERY_FAILED")
    }
}
impl std::error::Error for JointRecoveryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
fn recovery_failure(stage: JointRecoveryStage, source: ReplayError) -> JointRecoveryFailure {
    JointRecoveryFailure { stage, source }
}
fn check_repaired_record_diagnostic(
    completed: &CompletedReplay,
    retained: &joint_head::RetainedReplay,
    expected_prefix: &NativePrefix,
) -> Result<(), JointRecoveryFailure> {
    let failed =
        |field, source| recovery_failure(JointRecoveryStage::RetainedComparison(field), source);
    for (field, mismatch) in [
        (1, completed.prefix != *expected_prefix),
        (2, completed.ledger.height() != retained.height),
        (3, completed.ledger.state_hash() != retained.app_hash),
        (
            4,
            completed.previous_app_hash != retained.header_previous_app_hash,
        ),
        (
            5,
            <Id>::from(Sha256::digest(&retained.paged_descriptor)) != retained.paged_descriptor_sha,
        ),
    ] {
        if mismatch {
            return Err(failed(field, ReplayError::ProtectedState));
        }
    }
    let original = PagedStateDescriptor::decode(&retained.paged_descriptor)
        .map_err(|source| failed(6, source.into()))?;
    let rebuilt = PagedStateDescriptor::decode(&completed.paged_descriptor)
        .map_err(|source| failed(7, source.into()))?;
    if original
        .encode()
        .map_err(|source| failed(8, source.into()))?
        != retained.paged_descriptor
    {
        return Err(failed(8, ReplayError::ProtectedState));
    }
    if original.recovery_digest() != retained.recovery_global_digest {
        return Err(failed(9, ReplayError::ProtectedState));
    }
    for (index, (actual, expected)) in rebuilt
        .index_roots()
        .iter()
        .zip(original.index_roots())
        .enumerate()
    {
        let field =
            20 + u8::try_from(index).map_err(|_| failed(20, ReplayError::ProtectedState))?;
        if !same_root_content(actual, expected).map_err(|source| failed(field, source))? {
            return Err(failed(field, ReplayError::ProtectedState));
        }
    }
    let mut original_shape: serde_json::Value = serde_json::from_slice(
        &original
            .encode()
            .map_err(|source| failed(40, source.into()))?,
    )
    .map_err(|_| failed(40, ReplayError::ProtectedState))?;
    let mut rebuilt_shape: serde_json::Value = serde_json::from_slice(
        &rebuilt
            .encode()
            .map_err(|source| failed(40, source.into()))?,
    )
    .map_err(|_| failed(40, ReplayError::ProtectedState))?;
    // Each index was compared above. Every remaining descriptor byte/field,
    // including tree object hashes, history and supply summary, stays exact.
    for value in [&mut original_shape, &mut rebuilt_shape] {
        if value
            .as_object_mut()
            .and_then(|object| object.remove("indexes"))
            .is_none()
        {
            return Err(failed(40, ReplayError::ProtectedState));
        }
    }
    if original_shape != rebuilt_shape {
        return Err(failed(41, ReplayError::ProtectedState));
    }
    let evidence = storage(Root::decode(&retained.block_evidence_descriptor))
        .map_err(|source| failed(42, source))?;
    if evidence.encode() != retained.block_evidence_descriptor {
        return Err(failed(43, ReplayError::ProtectedState));
    }
    if !same_root_content(&completed.evidence_root, &evidence)
        .map_err(|source| failed(44, source))?
    {
        return Err(failed(44, ReplayError::ProtectedState));
    }
    check_retained_root_bindings(&original, &evidence, retained)
        .map_err(|source| failed(45, source))
}

/// Same-height recovery completion. The token is produced only by the actual
/// native observer/evaluator through full EOF and successful child exit. It
/// carries the owned lease and cannot be decoded, cloned or constructed from
/// a descriptor. This does not advance or replace the selected native head.
pub struct GuardedRecoveryReplay {
    completed: CompletedReplay,
    lease: ProtectedReadLease,
}
impl GuardedRecoveryReplay {
    pub fn height(&self) -> u64 {
        self.completed.height()
    }
    pub fn state_hash_at(&mut self, height: u64) -> Result<Id, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let hash = self.completed.state_hash_at(height)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(hash)
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let commitment = self.completed.commitment(position)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(commitment)
    }
    pub fn accepted_root(&mut self, root: &Id) -> Result<bool, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let present = self.completed.accepted_root(root)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(present)
    }
    pub fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let applied = self.completed.applied(tx)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(applied)
    }
    pub fn work(&self) -> &ReplayWork {
        self.completed.work()
    }
    pub fn selection_hash(&self) -> Id {
        self.lease.selection_hash()
    }
    pub fn check_current(&self, head: &OpenedJointHead) -> Result<(), ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        if head
            .selection_hash()
            .map_err(|_| ReplayError::ProtectedState)?
            != self.lease.selection_hash()
            || head.expected_context() != self.lease.expected_context()
            || head
                .wallet_identity()
                .map_err(|_| ReplayError::ProtectedState)?
                != self.lease.wallet_identity()
        {
            return Err(ReplayError::ProtectedState);
        }
        Ok(())
    }
    /// Install the verified public cache under exactly the recovered binding.
    /// A recovery coordinator must separately establish current writer authority.
    pub fn into_view(
        self,
        genesis: &ApplicationGenesis,
        head: &OpenedJointHead,
        directory: &Path,
    ) -> Result<VerifiedIncremental, ReplayError> {
        self.check_current(head)?;
        let view = VerifiedIncremental::restore(genesis, head, directory)?;
        self.check_current(head)?;
        Ok(view)
    }
}

fn retained_reconstruction_target(
    retained: &joint_head::RetainedReplay,
) -> Result<PagedStateDescriptor, ReplayError> {
    if <Id>::from(Sha256::digest(&retained.paged_descriptor)) != retained.paged_descriptor_sha {
        return Err(ReplayError::ProtectedState);
    }
    let target = PagedStateDescriptor::decode(&retained.paged_descriptor)?;
    if target.height() != retained.height
        || target.state_hash() != retained.app_hash
        || target.encode()? != retained.paged_descriptor
    {
        return Err(ReplayError::ProtectedState);
    }
    Ok(target)
}

/// Negative compatibility qualification only: execute the same genuine history
/// using one deliberately wrong representation, then require the unchanged
/// retained-record comparison to reject it. No result can become a completion.
#[cfg(feature = "local-fault-tests")]
pub fn qualification_wrong_layout_refused(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
) -> Result<(), ReplayError> {
    let lease = head
        .protected_read_lease()
        .map_err(|_| ReplayError::ProtectedState)?;
    let retained = head
        .continuation()
        .map_err(|_| ReplayError::ProtectedState)?;
    check_context(genesis, &retained)?;
    let target = retained_reconstruction_target(&retained)?;
    let expected_prefix = NativePrefix::from_protected(head, genesis)?;
    let mut wrong: serde_json::Value =
        serde_json::from_slice(&target.encode()?).map_err(|_| ReplayError::ProtectedState)?;
    if target.payment_binary_from() == Some(0) {
        wrong
            .as_object_mut()
            .ok_or(ReplayError::ProtectedState)?
            .remove("payment_binary_from");
        wrong["schema"] = if target.swap_root().is_some() {
            "cec-paged-ledger-v2".into()
        } else {
            "cec-paged-ledger-v1".into()
        };
    } else {
        wrong["schema"] = "cec-paged-ledger-v3".into();
        wrong["payment_binary_from"] = 0.into();
    }
    let wrong = PagedStateDescriptor::decode(
        &cec_core::cj::encode(&wrong).map_err(|_| ReplayError::ProtectedState)?,
    )?;
    let basis = ReplayBasis {
        selection_hash: lease.selection_hash(),
        public_record_hash: Some(
            head.public_record_hash()
                .map_err(|_| ReplayError::ProtectedState)?,
        ),
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let completed = full_from_genesis_with_target(
        genesis,
        directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        retained.height,
        basis,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        None,
        None,
        Some(&wrong),
    )?;
    if completed.app_hash() != retained.app_hash
        || completed.prefix != expected_prefix
        || check_repaired_record(&completed, &retained, &expected_prefix).is_ok()
    {
        return Err(ReplayError::Evidence);
    }
    lease
        .check_current()
        .map_err(|_| ReplayError::ProtectedState)
}

/// Verify recovered owner-authenticated joint DATA against independent genuine
/// public history. No caller-provided projection or expected replay flag exists.
pub fn recover_joint_with_cancel(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    new_public_directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<GuardedRecoveryReplay, JointRecoveryFailure> {
    let (lease, retained, expected_prefix, basis) = (|| -> Result<_, ReplayError> {
        crate::native::check_control(&cancel, deadline)?;
        let lease = head
            .protected_read_lease()
            .map_err(|_| ReplayError::ProtectedState)?;
        let retained = head
            .continuation()
            .map_err(|_| ReplayError::ProtectedState)?;
        check_context(genesis, &retained)?;
        let expected_prefix = NativePrefix::from_protected(head, genesis)?;
        if !new_public_directory.is_absolute() {
            return Err(ReplayError::ProtectedState);
        }
        match std::fs::symlink_metadata(new_public_directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(ReplayError::ProtectedState),
        }
        let basis = ReplayBasis {
            selection_hash: lease.selection_hash(),
            public_record_hash: Some(
                head.public_record_hash()
                    .map_err(|_| ReplayError::ProtectedState)?,
            ),
            height: 0,
            app_hash: genesis.ledger().state_hash(),
            context: genesis.ledger().context(),
            genesis_hash: genesis.ledger().genesis_hash(),
        };
        Ok((lease, retained, expected_prefix, basis))
    })()
    .map_err(|source| recovery_failure(JointRecoveryStage::Basis, source))?;
    let target = retained_reconstruction_target(&retained)
        .map_err(|source| recovery_failure(JointRecoveryStage::Basis, source))?;
    let completed = full_from_genesis_with_target(
        genesis,
        new_public_directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        retained.height,
        basis,
        cancel.clone(),
        deadline,
        None,
        head.publication_budget(),
        Some(&target),
    )
    .map_err(|source| recovery_failure(JointRecoveryStage::FullReplay, source))?;
    let observed = |stage, source| {
        recovery_failure(
            stage,
            ReplayError::Observed {
                source: Box::new(source),
                work: completed.work.clone(),
            },
        )
    };
    crate::native::check_control(&cancel, deadline)
        .map_err(|source| observed(JointRecoveryStage::FinalLease, source.into()))?;
    lease
        .check_current()
        .map_err(|_| observed(JointRecoveryStage::FinalLease, ReplayError::ProtectedState))?;
    check_repaired_record_diagnostic(&completed, &retained, &expected_prefix)
        .map_err(|failure| observed(failure.stage, failure.source))?;
    // Complete authenticated indexes, tree and exact raw block evidence
    // are reopened using the original retained generations, never forged.
    let _ = VerifiedIncremental::restore(genesis, head, new_public_directory)
        .map_err(|source| observed(JointRecoveryStage::Reopen, source))?;
    lease
        .check_current()
        .map_err(|_| observed(JointRecoveryStage::FinalLease, ReplayError::ProtectedState))?;
    Ok(GuardedRecoveryReplay { completed, lease })
}

/// Explicit reconstruction from genuine genesis and actual native evidence into
/// a fresh public directory. The requested height MUST equal the selected
/// protected height; neither an arbitrary snapshot nor a lower prefix is used.
/// Different original raw JSON evidence hashes refuse even if semantics match.
/// Partial cache objects remain unselected evidence on failure/cancellation.
pub fn repair_with_cancel(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    new_public_directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    selected_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<RepairedPublicCache, ReplayError> {
    repair_with_cancel_inner(
        genesis,
        head,
        new_public_directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        selected_height,
        cancel,
        deadline,
        head.publication_budget(),
    )
}
/// Same genuine repair, with required storage admission before genesis import.
pub fn repair_with_cancel_budgeted(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    new_public_directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    selected_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    publication: page_store::PublicationBudget,
) -> Result<RepairedPublicCache, ReplayError> {
    repair_with_cancel_inner(
        genesis,
        head,
        new_public_directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        selected_height,
        cancel,
        deadline,
        Some(publication),
    )
}
fn repair_with_cancel_inner(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    new_public_directory: &Path,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    selected_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    publication: Option<page_store::PublicationBudget>,
) -> Result<RepairedPublicCache, ReplayError> {
    crate::native::check_control(&cancel, deadline)?;
    let lease = head
        .protected_read_lease()
        .map_err(|_| ReplayError::ProtectedState)?;
    let retained = head
        .continuation()
        .map_err(|_| ReplayError::ProtectedState)?;
    check_context(genesis, &retained)?;
    if selected_height != retained.height || selected_height > i64::MAX as u64 {
        return Err(ReplayError::ProtectedState);
    }
    let prefix = NativePrefix::from_protected(head, genesis)?;
    let source_public_record = head
        .public_record_hash()
        .map_err(|_| ReplayError::ProtectedState)?;
    lease
        .check_current()
        .map_err(|_| ReplayError::ProtectedState)?;
    // Explicit repair never writes into an intact warm repository. Lower-level
    // page/tree stores additionally reject noncanonical paths and symlinks.
    if !new_public_directory.is_absolute() {
        return Err(ReplayError::ProtectedState);
    }
    match std::fs::symlink_metadata(new_public_directory) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || std::fs::read_dir(new_public_directory)
                    .map_err(|_| ReplayError::ProtectedState)?
                    .next()
                    .is_some()
            {
                return Err(ReplayError::ProtectedState);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(ReplayError::ProtectedState),
    }
    let basis = ReplayBasis {
        selection_hash: lease.selection_hash(),
        public_record_hash: Some(source_public_record),
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let target = retained_reconstruction_target(&retained)?;
    let completed = full_from_genesis_with_target(
        genesis,
        new_public_directory,
        helper,
        engine_genesis_file,
        blocks_directory,
        selected_height,
        basis,
        cancel.clone(),
        deadline,
        None,
        publication,
        Some(&target),
    )?;
    let finish = (|| {
        crate::native::check_control(&cancel, deadline)?;
        lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        check_repaired_record(&completed, &retained, &prefix)?;
        // Original retained root generations are metadata, never caller input.
        // The full replay has now reconstructed their exact immutable objects.
        let view = VerifiedIncremental::restore(genesis, head, new_public_directory)?;
        crate::native::check_control(&cancel, deadline)?;
        lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        if view.selection_hash() != lease.selection_hash() {
            return Err(ReplayError::ProtectedState);
        }
        Ok(view)
    })();
    let view = finish.map_err(|source| ReplayError::Observed {
        source: Box::new(source),
        work: completed.work.clone(),
    })?;
    let replay_selected_tree_work =
        completed
            .ledger
            .tree_work()
            .map_err(|source| ReplayError::Observed {
                source: Box::new(ReplayError::from(source)),
                work: completed.work.clone(),
            })?;
    Ok(RepairedPublicCache {
        view,
        replay_ledger_work: completed.ledger.work(),
        replay_index_work: completed.ledger.index_work(),
        replay_evidence_work: completed.evidence.work(),
        replay_selected_tree_work,
        replay_selected_tree_work_unknown_attempts: completed
            .ledger
            .selected_tree_work_unknown_attempts(),
        work: completed.work,
        candidate_tree_work: completed.candidate_tree_work,
    })
}

#[cfg(test)]
mod repair_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn store() -> PageStore {
        let directory = std::env::temp_dir().join(format!(
            "cec-public-repair-shape-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        PageStore::open(
            &directory,
            [1; 32],
            page_store::Context {
                network: [2; 32],
                config: [3; 32],
                genesis: [4; 32],
                profile: [5; 32],
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap()
    }
    fn changed(root: &Root, action: impl FnOnce(&mut serde_json::Value)) -> Root {
        let mut value = serde_json::from_slice(&root.encode()).unwrap();
        action(&mut value);
        Root::decode(&serde_json::to_vec(&value).unwrap()).unwrap()
    }
    #[test]
    fn retained_generation_can_differ_without_changing_any_object() {
        let store = store();
        let root = store.empty_root();
        let retained = changed(&root, |v| v["generation"] = 17.into());
        assert_ne!(root.commitment(), retained.commitment());
        assert!(same_root_content(&root, &retained).unwrap());
    }
    #[test]
    fn generation_exception_never_permits_binding_changes() {
        let store = store();
        let root = store.empty_root();
        for retained in [
            changed(&root, |v| v["store"] = hex::encode([9; 32]).into()),
            changed(&root, |v| {
                v["context"]["network"] = hex::encode([9; 32]).into()
            }),
            changed(&root, |v| {
                v["context"]["genesis"] = hex::encode([9; 32]).into()
            }),
            changed(&root, |v| v["coverage"]["first"] = 2.into()),
            changed(&root, |v| v["namespace"] = "other_evidence".into()),
        ] {
            assert!(!same_root_content(&root, &retained).unwrap());
        }
    }
    #[test]
    fn changed_raw_evidence_is_not_repaired_as_the_original() {
        let mut store = store();
        let empty = store.empty_root();
        let original = store
            .apply(
                &empty,
                &[Change::Put(
                    1u64.to_be_bytes().to_vec(),
                    b"original JSON hash".to_vec(),
                )],
                Budget::default(),
            )
            .unwrap();
        let substituted = store
            .apply(
                &empty,
                &[Change::Put(
                    1u64.to_be_bytes().to_vec(),
                    b"different JSON hash".to_vec(),
                )],
                Budget::default(),
            )
            .unwrap();
        assert_eq!(original.count(), substituted.count());
        assert_eq!(original.generation(), substituted.generation());
        assert!(!same_root_content(&original, &substituted).unwrap());
    }
    #[test]
    fn failed_later_repair_turn_preserves_completed_work_and_unknowns() {
        let prior = ReplayWork {
            native_files: 4,
            native_bytes: 120,
            history_counters_complete: true,
            ..Default::default()
        };
        let failure = with_prior_work(ReplayError::ProtectedState, &prior);
        let observed = failure.observed_work().unwrap();
        assert_eq!(observed.native_files, 4);
        assert_eq!(observed.native_bytes, 120);
        assert!(!observed.history_counters_complete);
        let current = ReplayWork {
            native_files: 2,
            native_bytes: 70,
            history_counters_complete: true,
            ..Default::default()
        };
        let failure = with_prior_work(
            ReplayError::Observed {
                source: Box::new(ReplayError::Evidence),
                work: current,
            },
            &prior,
        );
        let observed = failure.observed_work().unwrap();
        assert_eq!(observed.native_files, 6);
        assert_eq!(observed.native_bytes, 190);
        assert!(observed.history_counters_complete);
    }
}

#[cfg(test)]
#[path = "swap_replay_tests.rs"]
mod swap_replay_tests;
