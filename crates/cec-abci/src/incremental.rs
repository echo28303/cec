//! Protected, lazy public replay adapter over authenticated current NAM state.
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
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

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
fn page_read_access(_genesis: &ApplicationGenesis) -> page_store::ReadAccess {
    page_store::ReadAccess::OwnerReadOnly
}
/// The policy comes from the independently initialized genesis, never from a
/// serialized page descriptor or incoming transaction. Normal loading still
/// rejects the offline candidate descriptor.
fn open_from_genesis(
    directory: &Path,
    genesis: &ApplicationGenesis,
    descriptor: &PagedStateDescriptor,
) -> Result<PagedLedger, ReplayError> {
    // Reuse the independently authenticated startup ledger. Re-parsing only
    // its serialized descriptor would discard the checked native genesis
    // binding that Swap pages require on every reopen.
    Ok(PagedLedger::open_from_genesis(
        directory,
        genesis.ledger(),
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
// Pure reads of one bound immutable root share fresh checks at both edges.
// This returns DATA only; no authority or cross-request freshness is retained.
pub(crate) fn protected_state_hashes_at<const N: usize>(
    lease: &ProtectedReadLease,
    evidence: &mut PageStore,
    root: &Root,
    current_height: u64,
    genesis_state_hash: Id,
    heights: [u64; N],
) -> Result<[Id; N], ReplayError> {
    lease
        .check_current()
        .map_err(|_| ReplayError::ProtectedState)?;
    let result = (|| {
        let mut hashes = [[0; 32]; N];
        for (i, height) in heights.into_iter().enumerate() {
            hashes[i] = if let Some(previous) = heights[..i].iter().position(|h| *h == height) {
                hashes[previous]
            } else if height == 0 {
                genesis_state_hash
            } else if height > current_height {
                return Err(ReplayError::Evidence);
            } else {
                evidence_at(evidence, root, height)?.state_hash
            };
        }
        Ok(hashes)
    })();
    // Also recheck after a failed read; a stale/uncertain lease takes precedence.
    lease
        .check_current()
        .map_err(|_| ReplayError::ProtectedState)?;
    result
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
#[derive(Clone, Debug)]
pub struct FeeObservation {
    pub context: Id,
    pub policy: Id,
    pub block: Id,
    pub block_file_sha256: Id,
    pub commit_file_sha256: Id,
    pub height: u64,
    pub time: cec_core::block_context::ConsensusTime,
    pub usage: cec_nam::fees::ResourceUsage,
    pub work: u128,
    pub byte_capacity: u64,
    pub work_capacity: u128,
    pub rates: Vec<[u128; 2]>,
}
/// Immutable DATA describing a complete checked public scope for owner inventory.
/// The owning replay and fresh selection checks authenticate this scope. It is
/// not serialized and grants no signing, mutation or readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDposInventory {
    context: Context,
    genesis: Id,
    genesis_state: Id,
    descriptor: Id,
    staking_binding: Id,
    selection: Id,
    source_public_record: Option<Id>,
    public_descriptor: Id,
    height: u64,
    state_hash: Id,
    root: Id,
    tree_size: u64,
    payment_count: u64,
}
impl CheckedDposInventory {
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn for_stopped_s01(
        replay: &crate::observer::VerifiedReplay,
        selection: &joint_head::StoppedStakingSelection,
    ) -> Result<Self, ReplayError> {
        let ledger = replay.ledger();
        let staking = ledger.staking().ok_or(ReplayError::ProtectedState)?;
        Ok(Self {
            context: ledger.context(),
            genesis: ledger.genesis_hash(),
            genesis_state: replay.genesis_state_hash(),
            descriptor: cec_ledger::descriptor_digest(ledger.descriptor().bytes()),
            staking_binding: staking.binding(),
            selection: selection.selection_hash(),
            source_public_record: Some(selection.public_record),
            public_descriptor: selection.public_descriptor,
            height: ledger.height(),
            state_hash: ledger.state_hash(),
            root: ledger.root(),
            tree_size: ledger.tree_size(),
            payment_count: ledger.payment_count(),
        })
    }

    pub fn matches_genesis(&self, genesis: &cec_ledger::Ledger) -> bool {
        self.context == genesis.context()
            && self.genesis == genesis.genesis_hash()
            && self.genesis_state == genesis.state_hash()
            && self.descriptor == cec_ledger::descriptor_digest(genesis.descriptor().bytes())
            && genesis.descriptor().dpos_b10_retained_frontier_local()
            && genesis
                .staking()
                .is_some_and(|s| s.binding() == self.staking_binding)
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn state_hash(&self) -> Id {
        self.state_hash
    }
    pub fn note_tree(&self) -> (Id, u64) {
        (self.root, self.tree_size)
    }
    pub fn payment_count(&self) -> u64 {
        self.payment_count
    }
}
fn checked_dpos_inventory(
    ledger: &PagedLedger,
    genesis_state: Id,
    selection: Id,
    source_public_record: Option<Id>,
) -> Result<Option<CheckedDposInventory>, ReplayError> {
    if !ledger
        .network_descriptor()
        .dpos_b10_retained_frontier_local()
    {
        return Ok(None);
    }
    let staking = ledger.staking().ok_or(ReplayError::ProtectedState)?;
    let descriptor = ledger.descriptor();
    Ok(Some(CheckedDposInventory {
        context: ledger.context(),
        genesis: descriptor.genesis(),
        genesis_state,
        descriptor: cec_ledger::descriptor_digest(ledger.network_descriptor().bytes()),
        staking_binding: staking.binding(),
        selection,
        source_public_record,
        public_descriptor: Sha256::digest(descriptor.encode()?).into(),
        height: ledger.height(),
        state_hash: ledger.state_hash(),
        root: ledger.root(),
        tree_size: ledger.tree_size(),
        payment_count: descriptor.index_roots()[5].count(),
    }))
}

pub struct VerifiedIncremental {
    crypto: Arc<cec_crypto::NativeCrypto>,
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
        head.check_effect_mode()
            .map_err(|_| ReplayError::ProtectedState)?;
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
            crypto: genesis.crypto(),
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
    /// Reuse this handle's already authenticated public scope. Each call still
    /// validates both live lease edges; callers compare a fresh ending fact.
    pub fn checked_dpos_inventory(&self) -> Result<Option<CheckedDposInventory>, ReplayError> {
        self.check_current()?;
        let fact = checked_dpos_inventory(
            &self.ledger,
            self.genesis_state_hash,
            self.source_selection_hash,
            Some(self.source_public_record_hash),
        )?;
        self.check_current()?;
        Ok(fact)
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
        self.ledger.descriptor().index_roots()[5].count()
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        self.read(|ledger| ledger.payment(index))
    }
    pub fn network_descriptor(&self) -> &cec_ledger::descriptor::NetworkDescriptor {
        self.ledger.network_descriptor()
    }
    /// Check selected immutable extension DATA under the current protected
    /// lease. The exact original anchor remains unencoded until H3827; later
    /// state must carry the same authenticated extension identity.
    pub fn check_operational_extension(
        &self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<(), ReplayError> {
        self.check_current()?;
        let result = (|| {
            let context = self.ledger.context();
            let descriptor = self.ledger.network_descriptor();
            let original = extension.original_context();
            let descriptor_sha: Id = Sha256::digest(descriptor.bytes()).into();
            if !extension.matches_context(
                context.network,
                context.config,
                context.profile,
                self.genesis_hash(),
            ) || descriptor_sha != original.descriptor_sha256
                || cec_ledger::descriptor_digest(descriptor.bytes()) != original.descriptor_identity
                || descriptor.native_genesis_sha() != Some(extension.engine_genesis_sha256())
                || *descriptor.nam_genesis().context() != original.nam.operation_context()
                || self.height() > extension.max_native_height()
            {
                return Err(ReplayError::Evidence);
            }
            let anchor = extension.anchor();
            if self.height() == anchor.height {
                if self.state_hash() != anchor.state_hash
                    || self.prefix.block_hash()? != anchor.block_hash
                    || self.header_previous_app_hash != anchor.header_app_hash
                {
                    return Err(ReplayError::Evidence);
                }
            } else if self.height() <= anchor.height
                || self
                    .ledger
                    .descriptor()
                    .operational_extension()
                    .map(|active| active.identity())
                    != Some(extension.identity())
            {
                return Err(ReplayError::Evidence);
            }
            Ok(())
        })();
        self.check_current()?;
        result
    }

    /// Current authenticated supply/issuer state from this selected history.
    /// Reading the immutable genesis registry would miss later authorization.
    pub fn nam_registry(&self) -> Result<cec_nam::registry::Registry, ReplayError> {
        self.check_current()?;
        let registry = self.ledger.registry()?;
        self.check_current()?;
        Ok(registry)
    }
    /// Current checked staking state under the same protected selection lease.
    pub fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>, ReplayError> {
        self.check_current()?;
        let state = self.ledger.staking().cloned();
        self.check_current()?;
        Ok(state)
    }
    /// Recheck exact retained candidate bytes against this protected selection.
    /// The identity is a read-only verdict, never an application capability.
    pub fn validate_retained_payment(&mut self, bytes: &[u8]) -> Result<Id, ReplayError> {
        let crypto = self.crypto.clone();
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context)
                .validate_candidate(&crypto, bytes)
        })
    }
    /// Public Reserve eligibility under this exact protected history selection.
    pub fn validate_fee_target(
        &mut self,
        target: &[u8],
        reserve: &[u8],
    ) -> Result<Id, ReplayError> {
        let crypto = self.crypto.clone();
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context)
                .validate_fee_target(&crypto, target, reserve)
        })
    }
    pub fn validate_fee_group(&mut self, group: &[u8]) -> Result<Id, ReplayError> {
        let crypto = self.crypto.clone();
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context)
                .validate_fee_group(&crypto, group)
                .map(|entry| entry.entry_id())
        })
    }
    /// Exact optional group resources at the same authenticated cut as its
    /// current eligibility checks. This read cannot reserve a conditional slot.
    pub fn current_fee_group_resources(
        &mut self,
        group: &[u8],
        prospective_fee: u64,
    ) -> Result<(Id, cec_nam::fees::ResourceUsage), ReplayError> {
        let crypto = self.crypto.clone();
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            let mut evaluator =
                cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context);
            let checked = evaluator.validate_fee_group(&crypto, group)?;
            let selected = checked
                .fee_group()
                .ok_or(cec_ledger::LedgerError::UnsupportedKind)?;
            let target = cec_nam::operation::Candidate::decode(&selected.target)
                .map_err(cec_ledger::LedgerError::Nam)?;
            evaluator.check_prospective_conditional_capacity(
                &target,
                &selected.reserve,
                prospective_fee,
            )?;
            let mut framed = Vec::new();
            cec_core::wire::put_bytes(&mut framed, group)?;
            let usage = evaluator.entry_resources(&framed, &checked)?;
            Ok((checked.entry_id(), usage))
        })
    }
    /// Cryptographic association remains available after settlement/retirement;
    /// callers separately authenticate target terminal history before release.
    pub fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<Id, ReplayError> {
        let crypto = self.crypto.clone();
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context)
                .verify_fee_group_evidence(&crypto, group)
                .map(|entry| entry.entry_id())
        })
    }
    /// Only authenticated committed target records can retire an addition.
    pub fn fee_target_state(
        &mut self,
        target: &[u8],
    ) -> Result<cec_ledger::fee_market::TargetState, ReplayError> {
        self.read(|ledger| {
            let descriptor = ledger.network_descriptor().clone();
            let context = ledger.context();
            cec_ledger::state_view::Evaluator::new(ledger, &descriptor, context)
                .fee_target_state(target)
        })
    }
    /// Bounded authenticated included-rate history. Rows were derived by the
    /// common evaluator during this signed replay, never supplied by a peer's
    /// quote. Exact block identities permit corroboration and deduplication.
    pub fn fee_observations(&mut self, window: u8) -> Result<Vec<FeeObservation>, ReplayError> {
        if window == 0 || window > 8 {
            return Err(ReplayError::Evidence);
        }
        self.check_current()?;
        let height = self.height();
        let start = height.saturating_sub(u64::from(window) - 1).max(1);
        let descriptor = self.ledger.network_descriptor();
        let policy = descriptor.resource_policy();
        let context = descriptor.nam_context().identity();
        let policy_id = descriptor.nam_context().policy;
        let mut result = Vec::new();
        let mut entries = 0usize;
        for h in start..=height {
            let row = evidence_at(&mut self.evidence, &self.evidence_root, h)?;
            entries = entries
                .checked_add(row.fee_rates.len())
                .ok_or(ReplayError::Evidence)?;
            if entries > 128 || row.fee_rates.iter().any(|rate| rate[1] == 0) {
                return Err(ReplayError::Evidence);
            }
            let usage = cec_nam::fees::ResourceUsage::from_terms(row.resource_usage);
            let work = policy.work(usage).map_err(|_| ReplayError::Evidence)?;
            result.push(FeeObservation {
                context,
                policy: policy_id,
                block: row.block_hash,
                block_file_sha256: row.block_file_sha256,
                commit_file_sha256: row.commit_file_sha256,
                height: h,
                time: row.consensus_time.ok_or(ReplayError::Evidence)?,
                usage,
                work,
                byte_capacity: policy.max_public_bytes,
                work_capacity: policy.max_work,
                rates: row.fee_rates,
            });
        }
        self.check_current()?;
        Ok(result)
    }
    pub fn context(&self) -> Context {
        self.ledger.context()
    }
    pub fn genesis_hash(&self) -> Id {
        self.ledger.descriptor().genesis()
    }
    /// Staking time is read from the authenticated selected native prefix.
    pub fn consensus_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        self.ledger
            .staking()
            .is_some()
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
    /// Current NAM membership under this protected selected public history.
    pub fn nam_witness(
        &mut self,
        position: u64,
    ) -> Result<cec_nam::proof::Membership, ReplayError> {
        self.read(|ledger| ledger.nam_witness(position))
    }
    pub fn collected_fees(&mut self) -> Result<u128, ReplayError> {
        self.read(|ledger| Ok(ledger.collected_fees()))
    }
    pub fn spend(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        self.read(|ledger| ledger.spend(nf))
    }
    pub fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        self.read(|ledger| ledger.applied(id))
    }
    /// Inclusion DATA for one bounded wallet reconciliation page. All rows
    /// belong to this immutable public root; both lease edges remain fresh and
    /// a failed lookup still performs the closing authority check. No result
    /// authorizes a private mutation without the caller's ordinary inspection.
    pub fn applied_batch(&mut self, ids: &[Id]) -> Result<Vec<Option<(u64, u32)>>, ReplayError> {
        if ids.len() > 32 {
            return Err(ReplayError::Evidence);
        }
        self.read(|ledger| {
            let mut rows = Vec::with_capacity(ids.len());
            for (index, id) in ids.iter().enumerate() {
                let row = match ids[..index].iter().position(|previous| previous == id) {
                    Some(previous) => rows[previous],
                    None => ledger.applied(id)?,
                };
                rows.push(row);
            }
            Ok(rows)
        })
    }
    pub fn accepted_root(&mut self, root: &Id) -> Result<bool, ReplayError> {
        self.read(|ledger| ledger.accepted_root(root))
    }
    pub fn state_hash_at(&mut self, height: u64) -> Result<Id, ReplayError> {
        self.state_hashes_at([height]).map(|hashes| hashes[0])
    }
    /// Read hashes from this selected history under one fresh before/after
    /// check. Duplicate heights share only the immutable read within this call.
    pub fn state_hashes_at<const N: usize>(
        &mut self,
        heights: [u64; N],
    ) -> Result<[Id; N], ReplayError> {
        let height = self.height();
        protected_state_hashes_at(
            &self.lease,
            &mut self.evidence,
            &self.evidence_root,
            height,
            self.genesis_state_hash,
            heights,
        )
    }
    /// Native anchor in this authenticated prefix. The protected selection is
    /// checked on both sides of the read, as for historical application hashes.
    pub fn native_block_hash_at(&mut self, height: u64) -> Result<Id, ReplayError> {
        self.native_block_anchor_at(height).map(|(_, block, _)| block)
    }

    /// Application hash, native block hash and optional signed consensus time
    /// from one authenticated historical block. Height zero has no block.
    pub fn native_block_anchor_at(
        &mut self,
        height: u64,
    ) -> Result<(Id, Id, Option<cec_core::block_context::ConsensusTime>), ReplayError> {
        self.check_current()?;
        let result = if height == 0 || height > self.height() {
            Err(ReplayError::Evidence)
        } else {
            evidence_at(&mut self.evidence, &self.evidence_root, height)
                .map(|e| (e.state_hash, e.block_hash, e.consensus_time))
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
        && ledger.block_context()
            != (cec_core::block_context::BlockContext {
                engine_hash: Some(data.block_hash),
                height: data.height,
                time: genesis
                    .ledger()
                    .staking()
                    .is_some()
                    .then(|| prefix.consensus_time()),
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
                    .staking()
                    .is_some()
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
    let target = recovery
        .reconstruction_target()
        .map_err(|_| ReplayError::ProtectedState)?;
    let parent = PagedStateDescriptor::decode(&data.paged_descriptor)?;
    parent.check_reconstruction_target(&target)?;
    let RestoredPublic {
        ledger,
        prefix,
        evidence,
        evidence_root,
    } = restore_public(genesis, &data, directory)?;
    lease.check().map_err(|_| ReplayError::ProtectedState)?;
    let basis = ReplayBasis {
        observation_origin: None,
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
struct ObservationOrigin {
    wallet: Id,
    // Binds the exact begin call and retained lease, even for independently
    // opened copies with equal serialized wallet/head identities.
    seal: Arc<()>,
}
struct ReplayBasis {
    // Only ordinary selected suffix replay can mint a current observation.
    observation_origin: Option<ObservationOrigin>,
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
        observation_origin: Some(ObservationOrigin {
            wallet: view.lease.wallet_identity(),
            seal: Arc::new(()),
        }),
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

/// Pins the exact protected owner base while an unselected public worker runs.
/// This is never a selected view or mutation capability.
pub struct ObservationLease {
    lease: ProtectedReadLease,
    seal: Arc<()>,
    public_record: Id,
    source_height: u64,
    source_app_hash: Id,
}

/// Start ordinary suffix verification while retaining an independent current
/// owner lease. Public COW/cache writes are allowed; private selection is not.
pub fn begin_observation_suffix(
    genesis: &ApplicationGenesis,
    head: &OpenedJointHead,
    directory: &Path,
) -> Result<(ReplayStart, ObservationLease), ReplayError> {
    let lease = head
        .protected_read_lease()
        .map_err(|_| ReplayError::ProtectedState)?;
    let start = begin_suffix(genesis, head, directory)?;
    let binding = ObservationLease {
        lease,
        seal: start
            .basis
            .observation_origin
            .as_ref()
            .ok_or(ReplayError::ProtectedState)?
            .seal
            .clone(),
        public_record: start
            .basis
            .public_record_hash
            .ok_or(ReplayError::ProtectedState)?,
        source_height: start.basis.height,
        source_app_hash: start.basis.app_hash,
    };
    binding.check_basis(&start.basis)?;
    Ok((start, binding))
}
impl ObservationLease {
    pub fn check_current(&self) -> Result<(), ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)
    }
    pub fn source_height(&self) -> u64 {
        self.source_height
    }
    pub fn source_app_hash(&self) -> Id {
        self.source_app_hash
    }
    pub fn source_selection_hash(&self) -> Id {
        self.lease.selection_hash()
    }
    pub fn source_public_record_hash(&self) -> Id {
        self.public_record
    }
    pub fn source_wallet_identity(&self) -> Id {
        self.lease.wallet_identity()
    }
    fn check_basis(&self, basis: &ReplayBasis) -> Result<(), ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let context = self.lease.expected_context();
        if !basis.observation_origin.as_ref().is_some_and(|origin| {
            origin.wallet == self.lease.wallet_identity() && Arc::ptr_eq(&origin.seal, &self.seal)
        }) || basis.selection_hash != self.lease.selection_hash()
            || basis.public_record_hash != Some(self.public_record)
            || basis.height != self.source_height
            || basis.app_hash != self.source_app_hash
            || basis.context.network != context.network
            || basis.context.config != context.config
            || basis.context.profile != context.profile
            || basis.genesis_hash != context.genesis
        {
            return Err(ReplayError::ProtectedState);
        }
        Ok(())
    }
}

/// Current read-only public suffix, bound to an unchanged protected owner base.
/// No Clone, Deserialize, selected-view conversion or candidate access exists.
/// Rooted row queries interpret one immutable completion and check the pinned
/// owner lease at both edges, including failed reads. Metadata accessors are
/// provenance DATA; consumers recheck currentness before using/returning it.
///
/// The selected and observation types are deliberately distinct:
/// ```
/// use cec_abci::incremental::{ObservedIncremental, VerifiedIncremental};
/// fn selected(view: VerifiedIncremental) -> VerifiedIncremental { view }
/// fn observed(view: ObservedIncremental) -> ObservedIncremental { view }
/// ```
/// ```compile_fail
/// use cec_abci::incremental::{ObservedIncremental, VerifiedIncremental};
/// fn promote(view: ObservedIncremental) -> VerifiedIncremental { view.into() }
/// ```
pub struct ObservedIncremental {
    completed: CompletedReplay,
    binding: ObservationLease,
    work: ReplayWork,
    successor_work: ReplayWork,
    successor_block_hash: Id,
    successor_ledger_work: cec_ledger::paged_state::PagedLedgerWork,
    successor_index_work: Vec<page_store::Work>,
    successor_evidence_work: page_store::Work,
}
impl ObservedIncremental {
    pub fn check_current(&self) -> Result<(), ReplayError> {
        self.binding.check_basis(&self.completed.basis)
    }
    fn read<T>(
        &mut self,
        query: impl FnOnce(&mut CompletedReplay) -> Result<T, ReplayError>,
    ) -> Result<T, ReplayError> {
        self.check_current()?;
        let result = query(&mut self.completed);
        self.check_current()?;
        result
    }
    pub fn source_selection_hash(&self) -> Id {
        self.completed.source_selection_hash()
    }
    pub fn source_public_record_hash(&self) -> Id {
        self.binding.public_record
    }
    pub fn source_height(&self) -> u64 {
        self.binding.source_height
    }
    pub fn source_app_hash(&self) -> Id {
        self.binding.source_app_hash
    }
    pub fn source_wallet_identity(&self) -> Id {
        self.binding.lease.wallet_identity()
    }
    pub fn height(&self) -> u64 {
        self.completed.height()
    }
    pub fn app_hash(&self) -> Id {
        self.completed.app_hash()
    }
    pub fn consensus_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        self.completed.consensus_time()
    }
    pub fn network_descriptor(&self) -> &cec_ledger::descriptor::NetworkDescriptor {
        self.completed.network_descriptor()
    }
    pub fn payment_count(&self) -> u64 {
        self.completed.payment_count()
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        self.read(|view| view.payment(index))
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id, ReplayError> {
        self.read(|view| view.commitment(position))
    }
    pub fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>, ReplayError> {
        self.read(|view| view.applied(id))
    }
    pub fn spend(&mut self, nf: &Id) -> Result<Option<Id>, ReplayError> {
        self.read(|view| view.spend(nf))
    }
    pub fn authenticated_native_cursor(&mut self) -> Result<(Id, Id), ReplayError> {
        self.read(CompletedReplay::authenticated_native_cursor)
    }
    /// Total target-suffix plus signed-successor verification work. Bytes are
    /// actual helper history reads; executable pin bytes remain separate.
    pub fn work(&self) -> &ReplayWork {
        &self.work
    }
    pub fn target_work(&self) -> &ReplayWork {
        self.completed.work()
    }
    pub fn successor_work(&self) -> &ReplayWork {
        &self.successor_work
    }
    pub fn successor_height(&self) -> u64 {
        // Construction checked this addition before verifying the successor.
        self.height() + 1
    }
    pub fn successor_block_hash(&self) -> Id {
        self.successor_block_hash
    }
    pub fn successor_ledger_work(&self) -> cec_ledger::paged_state::PagedLedgerWork {
        self.successor_ledger_work
    }
    pub fn successor_index_work(&self) -> &[page_store::Work] {
        &self.successor_index_work
    }
    pub fn successor_evidence_work(&self) -> page_store::Work {
        self.successor_evidence_work
    }
    pub fn ledger_work(&self) -> cec_ledger::paged_state::PagedLedgerWork {
        self.completed.ledger_work()
    }
    pub fn index_work(&self) -> Vec<page_store::Work> {
        self.completed.index_work()
    }
    pub fn evidence_work(&self) -> page_store::Work {
        self.completed.evidence_work()
    }
}

/// An unselected completed replay. Only the observer can construct this seal;
/// joint_head must bind its durable complete roots before selecting a candidate.
/// It intentionally has no Clone, Deserialize, public trusted-root constructor,
/// or conversion to a selected VerifiedIncremental view.
pub struct CompletedReplay {
    crypto: Arc<cec_crypto::NativeCrypto>,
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
    history_sources: Vec<(crate::recovery_history::Object, PathBuf)>,
}
impl CompletedReplay {
    /// Authenticate the target post-state with a genuinely signed H+1 header
    /// using the SAME native observer and evaluator as ordinary replay. H+1 is
    /// evaluated only in a separate public COW view; the returned observation
    /// retains H's exact result/time and has no selected-state conversion.
    /// Recovery/bootstrap completions and mismatched per-start leases refuse.
    pub fn observe_after_successor(
        self,
        binding: ObservationLease,
        genesis: &ApplicationGenesis,
        directory: &Path,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<ObservedIncremental, ReplayError> {
        binding.check_basis(&self.basis)?;
        let verified = (|| {
            crate::native::check_control(&cancel, deadline)?;
            let next = self.height().checked_add(1).ok_or(ReplayError::Evidence)?;
            let descriptor = PagedStateDescriptor::decode(&self.paged_descriptor)?;
            let mut ledger = open_from_genesis(directory, genesis, &descriptor)?;
            ledger.set_publication_budget(self.evidence.publication_budget());
            let mut evidence = evidence_store(directory, genesis)?;
            evidence.set_publication_budget(self.evidence.publication_budget());
            let basis = ReplayBasis {
                // The discarded successor cannot mint observation authority.
                observation_origin: None,
                selection_hash: self.basis.selection_hash,
                public_record_hash: self.basis.public_record_hash,
                height: self.height(),
                app_hash: self.app_hash(),
                context: self.context(),
                genesis_hash: self.genesis_hash(),
            };
            let mut successor = complete(
                genesis,
                directory,
                helper,
                engine_genesis_file,
                blocks_directory,
                next,
                basis,
                ledger,
                self.prefix.clone(),
                evidence,
                self.evidence_root.clone(),
                self.previous_app_hash,
                cancel.clone(),
                deadline,
            )?;
            // complete checked this header before applying H+1. Keep the
            // explicit consuming-boundary equality as part of the closed seal.
            if successor.height() != next || successor.previous_app_hash != self.app_hash() {
                return Err(ReplayError::Evidence);
            }
            let (successor_block_hash, parent) = successor.authenticated_native_cursor()?;
            if parent != self.prefix.block_hash()? {
                return Err(ReplayError::Evidence);
            }
            let mut work = self.work.clone();
            work.add(&successor.work)?;
            crate::native::check_control(&cancel, deadline)?;
            Ok((work, successor_block_hash, successor))
        })();
        // Invalid/uncertain current bases take precedence on failed work too.
        binding.check_basis(&self.basis)?;
        let (work, successor_block_hash, successor) = verified?;
        let observed = ObservedIncremental {
            work,
            successor_block_hash,
            successor_work: successor.work.clone(),
            successor_ledger_work: successor.ledger_work(),
            successor_index_work: successor.index_work(),
            successor_evidence_work: successor.evidence_work(),
            completed: self,
            binding,
        };
        observed.check_current()?;
        Ok(observed)
    }
    pub fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<Id, ReplayError> {
        let descriptor = self.ledger.network_descriptor().clone();
        let context = self.ledger.context();
        cec_ledger::state_view::Evaluator::new(&mut self.ledger, &descriptor, context)
            .verify_fee_group_evidence(&self.crypto, group)
            .map(|entry| entry.entry_id())
            .map_err(ReplayError::from)
    }
    pub fn native_tip(&self) -> Result<Id, ReplayError> {
        self.prefix.block_hash()
    }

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
    pub(crate) fn b06_keyed_prefix(&self) -> Option<NativePrefix> {
        crate::observer::retains_keyed_native_prefix(self.ledger.network_descriptor())
            .then(|| self.prefix.clone())
    }
    pub(crate) fn paged_descriptor(&self) -> &[u8] {
        &self.paged_descriptor
    }
    pub(crate) fn block_evidence_descriptor(&self) -> &[u8] {
        &self.block_evidence_descriptor
    }
    pub(crate) fn history_sources(&self) -> &[(crate::recovery_history::Object, PathBuf)] {
        &self.history_sources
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
    /// Staking time is read from the authenticated selected native prefix.
    pub fn consensus_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        self.ledger
            .staking()
            .is_some()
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
        self.ledger.descriptor().index_roots()[5].count()
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        Ok(self.ledger.payment(index)?)
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id, ReplayError> {
        Ok(self.ledger.commitment(position)?)
    }
    pub fn witness(&mut self, position: u64) -> Result<cec_crypto::MerklePath, ReplayError> {
        Ok(self.ledger.witness(position)?)
    }
    pub fn nam_witness(
        &mut self,
        position: u64,
    ) -> Result<cec_nam::proof::Membership, ReplayError> {
        Ok(self.ledger.nam_witness(position)?)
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
    let active_descriptor = ledger.descriptor();
    if active_descriptor
        .operational_extension()
        .is_some_and(|active| {
            genesis
                .operational_extension()
                .map(|selected| selected.for_state_height(start).identity())
                != Some(active.identity())
        })
    {
        return Err(ReplayError::Evidence);
    }
    if let Some(extension) = genesis
        .operational_extension()
        .and_then(|e| e.for_activation_height(start))
    {
        let anchor = extension.anchor();
        if prefix.block_hash()? != anchor.block_hash
            || retained_header_app_hash != anchor.header_app_hash
            || ledger.state_hash() != anchor.state_hash
        {
            return Err(ReplayError::Evidence);
        }
        ledger.arm_operational_extension(extension)?;
    }
    let crypto = genesis.crypto();
    let before = crypto.verification_stats();
    let mut work = ReplayWork {
        history_counters_complete: true,
        ..Default::default()
    };
    let mut candidate_tree_work = TreeWorkSummary::default();
    let mut previous_app_hash = retained_header_app_hash;
    // Freeze the complete input before native verification. The observer hashes
    // these exact immutable bytes; a moving RPC cache is never archived later.
    // S07's evidence verifier requires the complete public closure, including
    // historical offenses before this suffix. Capture it once and use that
    // same frozen source for both verifiers; never fall back to the donor root.
    let component = genesis.ledger().descriptor().dpos_s07_core();
    let mut captured = if end_height > start {
        crate::recovery_history::Captured::freeze_with_extension(
            directory,
            blocks_directory,
            if component { 1 } else { start + 1 },
            end_height,
            &cancel,
            deadline,
            evidence.publication_budget(),
            genesis.operational_extension(),
        )
        .map_err(|_| ReplayError::ProtectedState)?
    } else {
        crate::recovery_history::Captured {
            directory: blocks_directory.to_path_buf(),
            objects: Vec::new(),
        }
    };
    if end_height > start {
        let rebound = if component {
            let (rebound, verifier) = genesis
                .for_component_history(engine_genesis_file, &captured.directory)
                .map_err(|_| ReplayError::Evidence)?;
            ledger.bind_evidence_verifier(verifier)?;
            Some(rebound)
        } else {
            None
        };
        let batch = observer::replay_batch_controlled(
            rebound.as_ref().unwrap_or(genesis),
            helper,
            engine_genesis_file,
            &captured.directory,
            Some(&prefix),
            end_height,
            cancel.clone(),
            deadline,
            |context, app_hash, entries, native| {
                crate::native::check_control(&cancel, deadline)?;
                if app_hash != ledger.state_hash() {
                    return Err(ReplayError::Evidence);
                }
                if let Some(extension) = genesis
                    .operational_extension()
                    .and_then(|e| e.for_activation_height(context.height))
                {
                    let anchor = extension.anchor();
                    if context.height == anchor.height
                        && (context.engine_hash != Some(anchor.block_hash)
                            || app_hash != anchor.header_app_hash)
                    {
                        return Err(ReplayError::Evidence);
                    }
                }
                observer::check_staking_authority(ledger.staking(), context.height, native)?;
                let prepared = if ledger.staking().is_some() {
                    ledger.prepare_with_native_context(&crypto, context, entries, native)
                } else {
                    ledger.prepare_with_context(&crypto, context, entries)
                };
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
                if let Some(extension) = genesis
                    .operational_extension()
                    .and_then(|e| e.for_activation_height(ledger.height()))
                {
                    ledger.arm_operational_extension(extension)?;
                }
                Ok((
                    ledger.state_hash(),
                    prepared.resource_usage(),
                    prepared.fee_rates().to_vec(),
                ))
            },
        )?;
        if component {
            let mut checked = (1..=start)
                .map(|height| evidence_at(&mut evidence, &evidence_root, height))
                .collect::<Result<Vec<_>, _>>()?;
            checked.extend_from_slice(&batch.evidence);
            captured
                .check_observed(&checked)
                .map_err(|_| ReplayError::ProtectedState)?;
            // Prior sources remain selected under their original manifest.
            // Publish each suffix source exactly once, with its original bytes.
            captured.objects.retain(|(object, _)| match object.kind {
                crate::recovery_history::Kind::Validators => object.height > start + 1,
                _ => object.height > start,
            });
        } else {
            captured
                .check_observed(&batch.evidence)
                .map_err(|_| ReplayError::ProtectedState)?;
        }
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
        crypto: genesis.crypto(),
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
        history_sources: captured.objects,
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
        observation_origin: None,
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
    let imported = PagedLedger::import_genesis_reusing_objects_observed_budgeted_with_access(
        directory,
        genesis.ledger(),
        cost.as_mut(),
        publication.clone(),
        page_read_access(genesis),
    );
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
        let mut cumulative_sources = std::mem::take(&mut completed.history_sources);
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
        cumulative_sources.append(&mut completed.history_sources);
        completed.history_sources = cumulative_sources;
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
    if PagedStateDescriptor::index_names().len() != descriptor.index_roots().len() {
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
                ReplayError::Halted => 5,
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
    if rebuilt.index_roots().len() != original.index_roots().len() {
        return Err(failed(20, ReplayError::ProtectedState));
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
    /// Complete EOF/replay facts under the original unchanged recovery lease.
    /// The returned DATA never substitutes for a current writer or signer gate.
    pub fn checked_dpos_inventory(&self) -> Result<Option<CheckedDposInventory>, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let fact = checked_dpos_inventory(
            &self.completed.ledger,
            self.completed.genesis_state_hash,
            self.lease.selection_hash(),
            self.completed.source_public_record_hash(),
        )?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(fact)
    }
    pub fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<Id, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let id = self.completed.verify_fee_group_evidence(group)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(id)
    }
    pub fn height(&self) -> u64 {
        self.completed.height()
    }
    /// Ordinary-note tree identity from the completed exact-history replay.
    pub fn note_tree(&self) -> Result<(Id, u64), ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let tree = (self.completed.root(), self.completed.tree_size());
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(tree)
    }
    /// Current supply and issuer state authenticated by the complete replay.
    /// This is DATA under the original recovery lease, never issuer authority.
    pub fn nam_registry(&self) -> Result<cec_nam::registry::Registry, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let registry = self.completed.ledger.registry()?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(registry)
    }
    /// Recovered staking DATA is read only under the same exact-history lease.
    /// It grants neither a writer nor monetary application authority.
    pub fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let state = self.completed.ledger.staking().cloned();
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(state)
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
    /// Read a native-note spend under the unchanged exact-history lease.
    pub fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let spend = self.completed.spend(nullifier)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(spend)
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
    /// Dense native inclusion rows remain protected by this same original
    /// recovery lease. Reading them does not activate or replace a writer.
    pub fn payment_count(&self) -> Result<u64, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let count = self.completed.payment_count();
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(count)
    }
    pub fn payment(
        &mut self,
        index: u64,
    ) -> Result<cec_ledger::paged_state::PublicPaymentRow, ReplayError> {
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let row = self.completed.payment(index)?;
        self.lease
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(row)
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

fn validate_reconstruction_target(
    genesis: &ApplicationGenesis,
    retained: &joint_head::RetainedReplay,
) -> Result<PagedStateDescriptor, ReplayError> {
    if <Id>::from(Sha256::digest(&retained.paged_descriptor)) != retained.paged_descriptor_sha {
        return Err(ReplayError::ProtectedState);
    }
    let target = PagedStateDescriptor::decode(&retained.paged_descriptor)?;
    if target.context() != genesis.ledger().context()
        || target.genesis() != genesis.ledger().genesis_hash()
        || target.height() != retained.height
        || target.state_hash() != retained.app_hash
        || target.encode()? != retained.paged_descriptor
    {
        return Err(ReplayError::ProtectedState);
    }
    let evidence = Root::decode(&retained.block_evidence_descriptor)
        .map_err(|_| ReplayError::ProtectedState)?;
    check_retained_root_bindings(&target, &evidence, retained)?;
    Ok(target)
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
            observation_origin: None,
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
    validate_reconstruction_target(genesis, &retained)
        .map_err(|source| recovery_failure(JointRecoveryStage::Basis, source))?;
    // The RPC cache may contain a later byte presentation of an equal signed
    // commit. Rebuild the protected prefix solely from its imported originals.
    let retained_blocks = new_public_directory.with_file_name(format!(
        "{}.original-sources",
        new_public_directory
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| recovery_failure(
                JointRecoveryStage::Basis,
                ReplayError::ProtectedState
            ))?
    ));
    head.materialize_public_history(
        &retained_blocks,
        &cancel,
        deadline,
        head.publication_budget(),
    )
    .map_err(|_| recovery_failure(JointRecoveryStage::Basis, ReplayError::ProtectedState))?;
    let _ = blocks_directory; // Fresh suffix retrieval is a separate DATA source.
    let completed = full_from_genesis(
        genesis,
        new_public_directory,
        helper,
        engine_genesis_file,
        &retained_blocks,
        retained.height,
        basis,
        cancel.clone(),
        deadline,
        None,
        head.publication_budget(),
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
        observation_origin: None,
        selection_hash: lease.selection_hash(),
        public_record_hash: Some(source_public_record),
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    validate_reconstruction_target(genesis, &retained)?;
    let retained_blocks = new_public_directory.with_file_name(format!(
        "{}.original-sources",
        new_public_directory
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ReplayError::ProtectedState)?
    ));
    head.materialize_public_history(&retained_blocks, &cancel, deadline, publication.clone())
        .map_err(|_| ReplayError::ProtectedState)?;
    let _ = blocks_directory;
    let completed = full_from_genesis(
        genesis,
        new_public_directory,
        helper,
        engine_genesis_file,
        &retained_blocks,
        selected_height,
        basis,
        cancel.clone(),
        deadline,
        None,
        publication,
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
