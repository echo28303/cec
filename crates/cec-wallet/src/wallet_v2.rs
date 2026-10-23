//! Bounded native wallet actor. The only public-history read
//! authority accepted here is the observer's protected VerifiedIncremental.
//! The backend activation/migration adapter is separately owned by integration.
use crate::{
    PaymentRequest, Result, Submission, WalletError, address,
    indexed_store::Cursor,
    wallet_store::{
        ChildInvalidationData, CursorData, IntentData, IntentState, NoteData, OwnedSpendData,
        TerminalConflictData, TerminalPreparedData, WalletStore, WitnessData,
    },
};
use cec_abci::incremental::VerifiedIncremental;
use cec_core::Id;
use cec_crypto::{
    Anchor, FullViewingKey, MerklePath, NativeCrypto, Note, PaymentContext, PaymentKind,
    PaymentOutput, RootMembership, Scope, SpendInput, SpendingKey, VerifiedPayment,
};
use orchard::{
    note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
    tree::MerkleHashOrchard,
    value::NoteValue,
};
use zeroize::Zeroizing;

const SELECTION_ROWS: usize = 128;
#[cfg(feature = "pndr-note-import-candidate")]
#[path = "pndr_note_import.rs"]
pub(crate) mod pndr_import;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_send.rs"]
pub(crate) mod pndr_send;
#[path = "swap_runtime.rs"]
mod swap_runtime;
pub(crate) use swap_runtime::{SwapProofIntent, SwapProofResult};
#[cfg(test)]
#[derive(Clone, Copy, Default, serde::Serialize)]
pub(crate) struct ScanFvkProbe {
    pub calls: u64,
    pub note_turns: u64,
    pub metadata_seed_ns: u64,
    pub zip32_ns: u64,
    pub fvk_ns: u64,
    pub used_metadata_seed_ns: u64,
    pub used_zip32_ns: u64,
    pub used_fvk_ns: u64,
}
#[cfg(test)]
std::thread_local! {
    static SCAN_FVK_PROBE: std::cell::Cell<ScanFvkProbe> = std::cell::Cell::new(ScanFvkProbe::default());
    static SPENDING_KEY_PROBE: std::cell::Cell<(u64,u64)> = const { std::cell::Cell::new((0,0)) };
}
#[cfg(test)]
pub(crate) fn take_scan_fvk_probe() -> ScanFvkProbe {
    SCAN_FVK_PROBE.with(|v| v.replace(ScanFvkProbe::default()))
}

pub(crate) struct ReceivedSpendability {
    pub included: bool,
    pub owned_output_count: u16,
    pub witness_verified_output_count: u16,
    pub verified_height: u64,
    pub private_scan_height: u64,
}
pub(crate) struct StatusData {
    pub network: Id,
    pub profile: Id,
    pub fee: Option<u64>,
    pub observed_floor: Option<CursorData>,
    pub private_floor: Option<CursorData>,
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    pub active_ordinary: u16,
    pub active_recovery: u16,
    pub operation_count: u64,
    pub receipt_count: u64,
    pub intent_count: u64,
    pub synchronizing: bool,
}
/// Native-owned selected inputs. This object has no proof method: it must be
/// durably reserved by the serialized actor before becoming a ProofIntent.
/// Continuation advances every attempted CURRENT unresolved seal, including
/// unrelated rows. It is logical scheduling DATA; every page rechecks authority.
pub(crate) struct ControlWorkPage {
    pub work_ids: Vec<Id>,
    pub next: Option<Id>,
}
pub(crate) struct RecoveryOriginalPage {
    pub originals: Vec<Id>,
    pub next: Option<Id>,
}
struct RecoveryPlan {
    original: Id,
    snapshot: CursorData,
    anchor: Id,
    real: Vec<Id>,
    receiver: Vec<u8>,
    amount: u64,
    change: u64,
    witnesses: Vec<WitnessData>,
    selection_hash: Id,
    inputs: Vec<SpendInput>,
    context: PaymentContext,
    expected_private_generation: u64,
    receipt_limit: u64,
}
pub(crate) struct SelectedIntent {
    request: IntentData,
    inputs: Vec<SpendInput>,
    context: PaymentContext,
    expected_private_generation: u64,
    receipt_limit: u64,
}
#[cfg(test)]
impl SelectedIntent {
    /// Immutable fixture DATA; exposes no reservation/publication capability.
    pub(crate) fn selected_real_inputs(&self) -> &[Id] {
        &self.request.inputs
    }
}
/// Durable reservation first; worker owns only a bounded native job and cannot
/// write the wallet, change the replay slot or dispatch any network submission.
pub(crate) struct ProofIntent {
    request: IntentData,
    inputs: Vec<SpendInput>,
    outputs: Vec<PaymentOutput>,
    context: PaymentContext,
    anchor: Anchor,
}
/// Only the genuine builder below constructs this result. No serde/Debug or
/// caller-provided bytes constructor can mint a wallet authorization result.
pub(crate) struct ProofResult {
    intent: Id,
    snapshot: CursorData,
    context: PaymentContext,
    anchor: Id,
    inputs: Vec<Id>,
    bytes: Zeroizing<Vec<u8>>,
}
impl ProofIntent {
    pub(crate) fn command_id(&self) -> Id {
        self.request.id
    }
    pub(crate) fn prove(self, crypto: &NativeCrypto) -> Result<ProofResult> {
        let bytes = if self.request.original.is_some() {
            crypto.build_recovery_payment(&self.context, &self.inputs, &self.outputs, self.anchor)
        } else {
            crypto.build_payment(&self.context, &self.inputs, &self.outputs, self.anchor)
        }
        .map_err(|_| WalletError::Crypto)?;
        Ok(ProofResult {
            intent: self.request.id,
            snapshot: self.request.snapshot,
            context: self.context,
            anchor: self.request.anchor,
            inputs: self.request.inputs,
            bytes: Zeroizing::new(bytes),
        })
    }
}
pub(crate) enum CommandStatus {
    Unknown,
    Reserved,
    Outbox { tx: Id },
}
pub(crate) enum ReservedSend {
    Existing(CommandStatus),
    Proof(ProofIntent),
}

struct SelectionContinuation {
    command: Id,
    receiver: [u8; 43],
    amount: u64,
    generation: u64,
    selection: Id,
    logical_cursor: Vec<u8>,
    candidates: Vec<(NoteData, Note, MerklePath)>,
    eligible_total: u128,
}
struct ScanPayment {
    scope: [Id; 2],
    nf: usize,
    after: Option<Id>,
    receipt_checked: bool,
}
pub(crate) struct RuntimeReplayScan {
    completed: Option<cec_abci::incremental::CompletedReplay>,
    next: u64,
    swap_next: u64,
    swap_seal_transition: bool,
    swap_fund_transition: bool,
    pending: Option<ScanPayment>,
    fvk: FullViewingKey,
    scan_owner: Id,
}
#[cfg(test)]
impl RuntimeReplayScan {
    pub(crate) fn test_scan_cursor(&self) -> (u64, bool) {
        (self.next, self.pending.is_some())
    }
}
pub(crate) struct WalletV2 {
    pub(crate) store: WalletStore,
    selection: std::collections::BTreeMap<Id, SelectionContinuation>,
}
impl RuntimeReplayScan {
    pub(crate) fn native_transitions(&mut self, seal: bool, fund: bool) {
        self.swap_seal_transition = seal;
        self.swap_fund_transition = fund;
    }
}
impl WalletV2 {
    /// Backend must already be opened/migrated through the original joint lease.
    /// This constructor grants no public history or note eligibility authority.
    pub(crate) fn migrate(
        source: crate::migration_v2::LegacySource,
        engine: crate::indexed_store::IndexedStore,
        crypto: &NativeCrypto,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        completed: cec_abci::incremental::CompletedReplay,
        pages: &std::path::Path,
    ) -> Result<(Self, VerifiedIncremental)> {
        Self::migrate_observed(source, engine, crypto, genesis, completed, pages, None)
    }
    pub(crate) fn migrate_observed(
        source: crate::migration_v2::LegacySource,
        engine: crate::indexed_store::IndexedStore,
        crypto: &NativeCrypto,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        mut completed: cec_abci::incremental::CompletedReplay,
        pages: &std::path::Path,
        trace: Option<&crate::runtime_daemon::admission::Trace>,
    ) -> Result<(Self, VerifiedIncremental)> {
        use crate::runtime_daemon::admission::{Stage, measure_wallet};
        let disk = source.disk_data();
        let (scopes, context) = measure_wallet(trace, Stage::MigrationValidation, || {
            if completed.source_selection_hash() != source.expected_anchor_sha() {
                return Err(WalletError::JournalRollback);
            }
            let context = completed_context(&completed);
            if disk.network != context.network_id
                || disk.profile != context.profile_id
                || genesis.ledger().genesis_hash() != completed.genesis_hash()
                || genesis.ledger().context() != completed.context()
            {
                return Err(WalletError::Network);
            }
            if let Some(floor) = &disk.observed {
                if floor.height > completed.height()
                    || completed.state_hash_at(floor.height).map_err(history)? != floor.state_hash
                {
                    return Err(WalletError::History);
                }
            }
            let mut scopes = Vec::with_capacity(disk.operations.len() + disk.receipts.len() + 1);
            for escrow in &disk.escrows {
                let hints = cec_crypto::swap::unverified_swap_anchor_hints(
                    &escrow.bytes,
                    &context,
                    &completed.genesis_hash(),
                )
                .map_err(|_| WalletError::Artifact)?;
                struct Roots(Vec<Id>);
                impl RootMembership for Roots {
                    fn contains_root(&self, id: &Id) -> bool {
                        self.0.contains(id)
                    }
                }
                let mut roots = Vec::with_capacity(2);
                for root in hints {
                    if completed.accepted_root(&root).map_err(history)? {
                        roots.push(root);
                    }
                }
                let lock = crypto
                    .verify_swap_lock(
                        &escrow.bytes,
                        &context,
                        &completed.genesis_hash(),
                        &Roots(roots),
                    )
                    .map_err(|_| WalletError::Crypto)?;
                if lock.lock_id() != &escrow.lock_id
                    || escrow.inputs[0] == escrow.inputs[1]
                    || escrow
                        .inputs
                        .iter()
                        .any(|nf| !lock.nullifiers().contains(nf))
                {
                    return Err(WalletError::Artifact);
                }
            }
            for operation in &disk.operations {
                let payment =
                    verify_completed_payment(crypto, &mut completed, &context, &operation.bytes)?;
                if *payment.tx_id() != operation.tx
                    || (payment.kind() == PaymentKind::Recovery) != operation.recovery_of.is_some()
                    || operation
                        .inputs
                        .iter()
                        .any(|nf| !payment.nullifiers().contains(nf))
                {
                    return Err(WalletError::Artifact);
                }
                if let Some(invalidation) = &operation.invalidated {
                    if !payment.nullifiers().contains(&invalidation.nullifier)
                        || invalidation.spending_tx == operation.tx
                        || invalidation.height > completed.height()
                        || completed.spend(&invalidation.nullifier).map_err(history)?
                            != Some(invalidation.spending_tx)
                        || completed
                            .applied(&invalidation.spending_tx)
                            .map_err(history)?
                            .is_none_or(|(h, _)| h != invalidation.height)
                        || completed
                            .state_hash_at(invalidation.height)
                            .map_err(history)?
                            != invalidation.state_hash
                    {
                        return Err(WalletError::History);
                    }
                }
                if operation.state == crate::OperationState::Checkpointed
                    && completed.applied(&operation.tx).map_err(history)?.is_none()
                {
                    return Err(WalletError::History);
                }
                scopes.push((operation.tx, *payment.nullifiers()));
            }
            if (!disk.receipts.is_empty() || disk.contradiction_evidence.is_some())
                && completed.network_descriptor().mode() != cec_ledger::Mode::Cec
            {
                return Err(WalletError::Receipt);
            }
            for cached in disk
                .receipts
                .iter()
                .chain(disk.contradiction_evidence.iter())
            {
                let receipt = cec_core::certificate::Receipt::decode(
                    &cached.bytes,
                    &completed.context(),
                    completed.network_descriptor().roster(),
                    cec_crypto::PAYMENT_BYTES,
                )
                .map_err(|_| WalletError::Receipt)?;
                let recovery = receipt.is_recovery();
                let payment =
                    verify_completed_payment(crypto, &mut completed, &context, receipt.payment)?;
                if *payment.tx_id() != cached.tx
                    || (payment.kind() == PaymentKind::Recovery) != recovery
                    || (recovery && !completed.network_descriptor().recovery_enabled())
                {
                    return Err(WalletError::Receipt);
                }
                if scopes
                    .iter()
                    .any(|(tx, scope)| *tx == cached.tx && *scope != *payment.nullifiers())
                {
                    return Err(WalletError::Artifact);
                }
                if !scopes.iter().any(|(tx, _)| *tx == cached.tx) {
                    scopes.push((cached.tx, *payment.nullifiers()));
                }
            }
            Ok((scopes, context))
        })?;
        let (mut wallet, fvk, resumed_scan_count) =
            measure_wallet(trace, Stage::PrivateStage, || {
                let admission = crate::wallet_store::Admission {
                    ordinary_active: 4096,
                    recovery_reserve: 1024,
                };
                let binding = crate::wallet_store::BindingData {
                    config: completed.context().config,
                    genesis: completed.genesis_hash(),
                    fee: context.fee,
                };
                let store = WalletStore::stage_legacy(
                    engine,
                    &source,
                    binding,
                    completed.network_descriptor().recovery_v2_enabled(),
                    admission,
                    &scopes,
                    crate::wallet_store::receipt_parser_max(
                        completed.network_descriptor().roster(),
                    )? as u64,
                )?;
                let mut wallet = Self::from_store(store);
                let fvk = crate::retained_viewing_key(&wallet.spending_key()?);
                for cached in disk
                    .receipts
                    .iter()
                    .chain(disk.contradiction_evidence.iter())
                {
                    let receipt = cec_core::certificate::Receipt::decode(
                        &cached.bytes,
                        &completed.context(),
                        completed.network_descriptor().roster(),
                        cec_crypto::PAYMENT_BYTES,
                    )
                    .map_err(|_| WalletError::Receipt)?;
                    let payment = verify_completed_payment(
                        crypto,
                        &mut completed,
                        &context,
                        receipt.payment,
                    )?;
                    if completed.applied(&cached.tx).map_err(history)?.is_none() {
                        for note in payment_notes(&payment, &fvk, None)? {
                            wallet.store.retain_note_data(note)?;
                        }
                    }
                    let mut contradiction = false;
                    for nf in payment.nullifiers() {
                        if completed
                            .spend(nf)
                            .map_err(history)?
                            .is_some_and(|owner| owner != cached.tx)
                        {
                            contradiction = true;
                        }
                    }
                    if contradiction {
                        wallet.store.record_contradiction_data(cached.tx)?;
                    }
                }
                let resumed_scan_count = wallet.store.metadata()?.public_scan_count;
                if resumed_scan_count > completed.payment_count() {
                    return Err(WalletError::History);
                }
                let fvk = wallet.scan_viewing_key()?;
                wallet.store.begin_legacy_scan()?;
                Ok((wallet, fvk, resumed_scan_count))
            })?;
        measure_wallet(trace, Stage::GenesisNoteDiscovery, || {
            wallet.stage_verified_genesis_notes(
                genesis,
                &mut completed,
                &fvk,
                resumed_scan_count,
            )?;
            Ok(())
        })?;
        let scan_owner = wallet
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(history)?;
        let mut scan = RuntimeReplayScan {
            fvk,
            scan_owner,
            completed: Some(completed),
            next: resumed_scan_count,
            swap_next: wallet.store.metadata()?.swap_scan_count,
            swap_seal_transition: false,
            swap_fund_transition: false,
            pending: None,
        };
        measure_wallet(trace, Stage::HistoryNoteDiscovery, || {
            while !wallet.scan_runtime_chunk(crypto, &mut scan, 32)? {}
            Ok(())
        })?;
        let completed = scan.completed.as_mut().ok_or(WalletError::Artifact)?;
        for operation in &disk.operations {
            let record = wallet
                .store
                .scan_operation(&operation.tx)?
                .ok_or(WalletError::Artifact)?;
            for nf in &operation.inputs {
                let data = wallet.store.scan_note(nf)?.ok_or(WalletError::Note)?;
                let note = reconstruct(&data, &scan.fvk)?;
                if note.nullifier(&scan.fvk).to_bytes() != *nf
                    || completed
                        .commitment(data.position.ok_or(WalletError::Note)?)
                        .map_err(history)?
                        != data.commitment
                {
                    return Err(WalletError::Note);
                }
            }
            for nf in &record.candidate_scope {
                if let Some(data) = wallet.store.scan_note(nf)? {
                    if reconstruct(&data, &scan.fvk)?.value().inner() > 0
                        && !operation.inputs.contains(nf)
                    {
                        return Err(WalletError::Note);
                    }
                }
            }
        }
        for escrow in &disk.escrows {
            for nf in &escrow.inputs {
                let data = wallet.store.scan_note(nf)?.ok_or(WalletError::Note)?;
                let note = reconstruct(&data, &scan.fvk)?;
                if note.value().inner() == 0
                    || note.nullifier(&scan.fvk).to_bytes() != *nf
                    || completed
                        .commitment(data.position.ok_or(WalletError::Note)?)
                        .map_err(history)?
                        != data.commitment
                {
                    return Err(WalletError::Note);
                }
            }
        }
        let view = measure_wallet(trace, Stage::Persistence, || {
            wallet.store.audit_migration_stage()?;
            wallet.commit_runtime_replay(scan, genesis, pages)
        })?;
        Ok((wallet, view))
    }
    /// Reuse authenticated genesis note discovery for migration and the bounded
    /// local-network lab initializer. Every position is checked against replay.
    pub(crate) fn stage_verified_genesis_notes(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        completed: &mut cec_abci::incremental::CompletedReplay,
        fvk: &FullViewingKey,
        resumed_scan_count: u64,
    ) -> Result<()> {
        for (index, entry) in genesis.ledger().genesis_entries().iter().enumerate() {
            let mut notes = Vec::with_capacity(4);
            for scope in [Scope::External, Scope::Internal] {
                for received in entry.trial_decrypt(&fvk.to_ivk(scope)) {
                    notes.push(received_data(
                        *entry.entry_id(),
                        entry.commitments(),
                        received,
                        &fvk,
                        scope,
                        Some(
                            (index as u64)
                                .checked_mul(2)
                                .ok_or(WalletError::Arithmetic)?,
                        ),
                    )?);
                }
            }
            let mut spent = Vec::with_capacity(notes.len());
            for note in &notes {
                if completed
                    .commitment(note.position.ok_or(WalletError::Note)?)
                    .map_err(history)?
                    != note.commitment
                {
                    return Err(WalletError::Note);
                }
                if completed.spend(&note.nullifier).map_err(history)?.is_some() {
                    spent.push(note.nullifier);
                }
            }
            self.store
                .stage_scan_chunk(&notes, &spent, resumed_scan_count)?;
        }
        Ok(())
    }

    pub(crate) fn from_store(store: WalletStore) -> Self {
        Self {
            store,
            selection: std::collections::BTreeMap::new(),
        }
    }
    pub(crate) fn refresh_view(&mut self, view: &mut VerifiedIncremental) -> Result<()> {
        view.refresh(self.store.joint_head()?).map_err(history)
    }
    pub(crate) fn runtime_job_record(&mut self, id: Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.store.runtime_job_record(id)
    }
    pub(crate) fn runtime_operation_state(
        &mut self,
        view: &mut VerifiedIncremental,
        tx: Id,
    ) -> Result<Option<crate::wallet_store::CurrentState>> {
        self.check_observer(view)?;
        let state = self.store.state_data(&tx)?.map(|data| data.state);
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(state)
    }
    #[cfg(test)]
    pub(crate) fn fail_once(&mut self, point: crate::indexed_store::Failpoint) {
        self.store.fail_once(point);
    }
    #[cfg(test)]
    pub(crate) fn fail_next_operation_selection(
        &mut self,
        intent: Id,
        point: crate::indexed_store::Failpoint,
        source_head_receipt: Option<std::fs::File>,
    ) {
        self.store
            .fail_next_operation_selection(intent, point, source_head_receipt);
    }
    pub(crate) fn runtime_work(&self) -> crate::indexed_store::Work {
        self.store.work()
    }
    pub(crate) fn runtime_job_write(&mut self, id: Id, bytes: &[u8], active: bool) -> Result<()> {
        if self.store.receiver_assignment(&id)?.is_some() || self.store.intent_state(&id)?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        self.store.runtime_job_write(id, bytes, active)
    }
    pub(crate) fn runtime_job_active(
        &mut self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<(Id, Zeroizing<Vec<u8>>)>> {
        self.store.runtime_job_active(after, limit)
    }
    pub(crate) fn runtime_record(&mut self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.store.runtime_record(key)
    }
    pub(crate) fn runtime_commit(
        &mut self,
        changes: &[(Vec<u8>, Option<Zeroizing<Vec<u8>>>)],
    ) -> Result<()> {
        let before_generation = self.store.generation();
        let before = self.store.joint_head()?.selection_hash().map_err(history)?;
        let public = self
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(history)?;
        self.store.check_joint_selection(before)?;
        let metadata = self.store.financial_metadata_bytes()?;
        self.store.runtime_commit(changes)?;
        let after = self.store.joint_head()?.selection_hash().map_err(history)?;
        self.store.check_joint_selection(after)?;
        if self.store.financial_metadata_bytes()?.as_slice() != metadata.as_slice()
            || self
                .store
                .joint_head()?
                .public_record_hash()
                .map_err(history)?
                != public
        {
            self.selection.clear();
            return Err(WalletError::JournalRollback);
        }
        let generation = self.store.generation();
        self.selection.retain(|_, c| {
            if c.generation != before_generation || c.selection != before {
                return false;
            }
            c.generation = generation;
            c.selection = after;
            true
        });
        Ok(())
    }
    pub(crate) fn native_control_commit(
        &mut self,
        identity: &crate::wallet_store::NativeControlIdentity,
        phase: crate::wallet_store::NativeControlPhase,
        changes: &[(Vec<u8>, Option<Zeroizing<Vec<u8>>>)],
    ) -> Result<()> {
        let public = self
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(history)?;
        self.store.native_control_commit(identity, phase, changes)?;
        let after = self.store.joint_head()?.selection_hash().map_err(history)?;
        self.store.check_joint_selection(after)?;
        self.selection.clear();
        if self
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(history)?
            != public
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    pub(crate) fn runtime_intent_unallocated(&mut self, id: Id) -> Result<bool> {
        self.store.runtime_intent_unallocated(id)
    }
    /// Native authority stays with the protected observer and owned real notes.
    /// Store DATA classifies only the exact source reservation-before-charge
    /// window; it never makes absent budget or UNKNOWN status monetary evidence.
    pub(crate) fn runtime_budgetless_child_retired(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        child: Id,
        original: Id,
    ) -> Result<bool> {
        if !self.runtime_original_retired(crypto, view, original)?
            || !self
                .store
                .runtime_budgetless_terminal_child(child, original)?
        {
            return Ok(false);
        }
        if matches!(
            self.store.intent_state(&child)?,
            Some(IntentState::Prepared)
        ) {
            let intent = self.store.intent_data(&child)?;
            self.prepared_owned_spends(view, &intent)?
                .ok_or(WalletError::History)?;
            if !self.runtime_command_retired(crypto, view, child)? {
                return Ok(false);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(true)
    }
    pub(crate) fn runtime_page(
        &mut self,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>> {
        self.store.runtime_page(after, limit)
    }
    pub(crate) fn runtime_status(&mut self) -> Result<(StatusData, Id, u64)> {
        let generation = self.store.generation();
        let wallet = self
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(|_| WalletError::History)?;
        let synchronizing = self.store.synchronizing();
        let meta = self.store.metadata()?;
        let status = StatusData {
            network: meta.network,
            profile: meta.profile,
            fee: meta.binding.as_ref().map(|b| b.fee),
            observed_floor: meta.observed_floor.clone(),
            private_floor: meta.private_floor.clone(),
            seed_only_guard: meta.seed_only_guard,
            contradiction_guard: meta.contradiction_guard,
            active_ordinary: meta.active_ordinary,
            active_recovery: meta.active_recovery,
            operation_count: meta.operation_count,
            receipt_count: meta.receipt_count,
            intent_count: meta.intent_count,
            synchronizing,
        };
        Ok((status, wallet, generation))
    }
    pub(crate) fn resume_export(
        &mut self,
        selected: Id,
        generation: u64,
    ) -> Result<crate::indexed_store::FrozenExport> {
        self.store.resume_export(selected, generation)
    }
    pub(crate) fn prepare_export(&mut self) -> Result<crate::indexed_store::FrozenExport> {
        self.store.prepare_export()
    }
    pub(crate) fn export(&mut self, path: &std::path::Path) -> Result<()> {
        self.store.audit()?;
        self.store.export_encrypted_history(path)
    }
    pub(crate) fn begin_runtime_suffix(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        pages: &std::path::Path,
    ) -> Result<cec_abci::incremental::ReplayStart> {
        cec_abci::incremental::begin_suffix(genesis, self.store.joint_head()?, pages)
            .map_err(history)
    }
    pub(crate) fn learn_receipt(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        expected_tx: Id,
        bytes: &[u8],
    ) -> Result<Id> {
        let context = self.check_view(view)?;
        if view.network_descriptor().mode() != cec_ledger::Mode::Cec {
            return Err(WalletError::Receipt);
        }
        let receipt = cec_core::certificate::Receipt::decode(
            bytes,
            &view.context(),
            view.network_descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
        )
        .map_err(|_| WalletError::Receipt)?;
        let recovery = receipt.is_recovery();
        let payment = verify_payment(crypto, view, &context, receipt.payment)?;
        if *payment.tx_id() != expected_tx
            || (payment.kind() == PaymentKind::Recovery) != recovery
            || (recovery && !view.network_descriptor().recovery_enabled())
        {
            return Err(WalletError::Receipt);
        }
        let mut contradiction = false;
        for nf in payment.nullifiers() {
            if view
                .spend(nf)
                .map_err(history)?
                .is_some_and(|owner| owner != expected_tx)
            {
                contradiction = true;
            }
        }
        if contradiction
            && !(view.network_descriptor().recovery_enabled()
                || view.network_descriptor().recovery_v2_enabled())
        {
            return Err(WalletError::Receipt);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut notes = payment_notes(&payment, &fvk, None)?;
        for note in &mut notes {
            if let Some(old) = self.store.note_data(&note.nullifier)? {
                if old.origin != note.origin
                    || old.action != note.action
                    || old.commitment != note.commitment
                {
                    return Err(WalletError::Note);
                }
                note.position = old.position;
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.retain_checked_receipt(
            expected_tx,
            bytes,
            *payment.nullifiers(),
            contradiction,
            &notes,
        )?;
        if contradiction {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(expected_tx)
        }
    }
    pub(crate) fn select_recovery(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        command: Id,
        original: Id,
    ) -> Result<SelectedIntent> {
        if !matches!(self.command_status(&command)?, CommandStatus::Unknown) {
            return Err(WalletError::RecoveryGuarded);
        }
        let plan = self.inspect_recovery_original(crypto, view, original)?;
        Ok(SelectedIntent {
            request: IntentData {
                id: command,
                original: Some(plan.original),
                snapshot: plan.snapshot,
                anchor: plan.anchor,
                inputs: plan.real,
                receiver: plan.receiver,
                amount: plan.amount,
                change: plan.change,
                change_index: None,
                sequence: 0,
                witnesses: plan.witnesses,
                selection_hash: plan.selection_hash,
            },
            inputs: plan.inputs,
            context: plan.context,
            expected_private_generation: plan.expected_private_generation,
            receipt_limit: plan.receipt_limit,
        })
    }
    /// Expand numeric backing before authorizing additional specific recovery
    /// candidates. Policy maxima alone are permission, not reserved disk space.
    /// The genuine selected original ownership/recovery guard is rechecked;
    /// no timer, invalidation, policy toggle or restart replenishes draws.
    pub(crate) fn ensure_recovery_budget(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        original: Id,
        total_candidates: u32,
    ) -> Result<()> {
        if total_candidates == 0 || total_candidates > 256 {
            return Err(WalletError::Limit);
        }
        let plan = self.inspect_recovery_original(crypto, view, original)?;
        if self.store.generation() != plan.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(plan.selection_hash)?;
        self.store
            .ensure_recovery_budget(original, total_candidates)
    }
    pub(crate) fn recovery_originals(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        after: Option<Id>,
        limit: usize,
    ) -> Result<RecoveryOriginalPage> {
        self.check_view(view)?;
        let (attempted, next) = self.store.recovery_original_ids(after, limit)?;
        let mut originals = Vec::with_capacity(attempted.len());
        for original in attempted {
            match self.inspect_recovery_original(crypto, view, original) {
                Ok(_) => originals.push(original),
                Err(
                    WalletError::RecoveryGuarded
                    | WalletError::TerminalOperation
                    | WalletError::Insufficient,
                ) => {}
                Err(error) => return Err(error),
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(RecoveryOriginalPage { originals, next })
    }
    fn inspect_recovery_original(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        original: Id,
    ) -> Result<RecoveryPlan> {
        let context = self.check_view(view)?;
        if !view.network_descriptor().recovery_v2_enabled()
            || view.applied(&original).map_err(history)?.is_some()
            || self.store.live_child(&original)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let parent = self
            .store
            .operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        if parent.original.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let state = self
            .store
            .state_data(&original)?
            .ok_or(WalletError::Artifact)?;
        if !matches!(
            state.state,
            crate::wallet_store::CurrentState::Pending
                | crate::wallet_store::CurrentState::Conflicted
                | crate::wallet_store::CurrentState::Final
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&parent.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != original
            || payment.kind() != PaymentKind::Ordinary
            || *payment.nullifiers() != parent.candidate_scope
            || parent
                .owned_real_inputs
                .iter()
                .any(|nf| !payment.nullifiers().contains(nf))
        {
            return Err(WalletError::Artifact);
        }
        let sk = self.spending_key()?;
        let fvk = crate::retained_viewing_key(&sk);
        let mut inputs = Vec::with_capacity(2);
        let mut real = Vec::with_capacity(2);
        let mut witnesses = Vec::with_capacity(2);
        let mut total = 0u128;
        for nf in &parent.owned_real_inputs {
            if view.spend(nf).map_err(history)?.is_some() {
                continue;
            }
            let lock = self
                .store
                .lock_data(nf)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != original || lock.current_child.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some(receipt_tx) = self.store.receipt_for_input(nf)? {
                let cached = self
                    .store
                    .receipt(&receipt_tx)?
                    .ok_or(WalletError::Artifact)?;
                let raw = self
                    .store
                    .read_receipt_blob(&cached.bytes, view.network_descriptor().roster())?;
                let receipt = cec_core::certificate::Receipt::decode(
                    &raw,
                    &view.context(),
                    view.network_descriptor().roster(),
                    cec_crypto::PAYMENT_BYTES,
                )
                .map_err(|_| WalletError::Receipt)?;
                let checked = verify_payment(crypto, view, &context, receipt.payment)?;
                if *checked.tx_id() != receipt_tx || !checked.nullifiers().contains(nf) {
                    return Err(WalletError::Artifact);
                }
                return Err(WalletError::RecoveryGuarded);
            }
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::Note)?;
            if view.commitment(position).map_err(history)? != data.commitment {
                return Err(WalletError::Note);
            }
            let path = view.witness(position).map_err(history)?;
            if path
                .root(ExtractedNoteCommitment::from(note.commitment()))
                .to_bytes()
                != view.root()
            {
                return Err(WalletError::Note);
            }
            total = total
                .checked_add(u128::from(note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
            witnesses.push(WitnessData {
                position: path.position(),
                siblings: path.auth_path().iter().map(|n| n.to_bytes()).collect(),
            });
            real.push(*nf);
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note,
                path,
            });
        }
        if inputs.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let values = crate::recovery_output_values(total, context.fee)?;
        let first = self.store.metadata()?.next_change;
        let receiver = fvk.address_at(zip32::DiversifierIndex::from(first), Scope::Internal);
        Ok(RecoveryPlan {
            original,
            snapshot: CursorData {
                height: view.height(),
                state_hash: view.state_hash(),
            },
            anchor: view.root(),
            real,
            receiver: receiver.to_raw_address_bytes().to_vec(),
            amount: values[0],
            change: values.get(1).copied().unwrap_or(0),
            witnesses,
            selection_hash: view.selection_hash(),
            inputs,
            context,
            expected_private_generation: self.store.generation(),
            receipt_limit: crate::wallet_store::receipt_parser_max(
                view.network_descriptor().roster(),
            )? as u64,
        })
    }
    /// Existing committed control work progresses independently of policy or
    /// timers. Current unresolved rows are paged; immutable original and every
    /// child scope remain directly indexed after monetary work is retired.
    pub(crate) fn recovery_control_work(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        after: Option<Id>,
        limit: usize,
    ) -> Result<ControlWorkPage> {
        let context = self.check_observer(view)?;
        if !(1..=16).contains(&limit) {
            return Err(WalletError::Limit);
        }
        if !view.network_descriptor().recovery_v2_enabled() {
            return Ok(ControlWorkPage {
                work_ids: Vec::new(),
                next: None,
            });
        }
        let page = view
            .unresolved_seals(after.as_ref(), limit)
            .map_err(history)?;
        if page.rows.len() > limit
            || page.rows.windows(2).any(|pair| pair[0] >= pair[1])
            || page
                .rows
                .first()
                .is_some_and(|id| after.is_some_and(|a| *id <= a))
            || page
                .next
                .is_some_and(|id| page.rows.last().copied() != Some(id))
        {
            return Err(WalletError::History);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut work_ids = Vec::with_capacity(page.rows.len());
        for id in page.rows {
            let seal = view
                .seal(&id)
                .map_err(history)?
                .ok_or(WalletError::History)?;
            if seal.seal_id != id
                || seal.resolve_applied
                || seal.disposition.is_some()
                || !seal.selected.is_empty()
                || seal.first_height == 0
                || seal.first_height > view.height()
                || view
                    .control_position(&id)
                    .map_err(history)?
                    .is_none_or(|(height, _)| height != seal.first_height)
            {
                return Err(WalletError::History);
            }
            let mut associated = false;
            for nf in &seal.scope {
                let Some(operation) = self.store.retained_scope_operation(nf)? else {
                    continue;
                };
                let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
                self.store.stream_blob(&operation.bytes, &mut *bytes)?;
                let payment = verify_payment(crypto, view, &context, &bytes)?;
                if *payment.tx_id() != operation.tx
                    || *payment.nullifiers() != operation.candidate_scope
                    || (payment.kind() == PaymentKind::Recovery) != operation.original.is_some()
                    || operation.owned_real_inputs.is_empty()
                    || operation.owned_real_inputs.len() > 2
                {
                    return Err(WalletError::Artifact);
                }
                for owned in &operation.owned_real_inputs {
                    if !payment.nullifiers().contains(owned) {
                        return Err(WalletError::Artifact);
                    }
                    let data = self.store.note_data(owned)?.ok_or(WalletError::Note)?;
                    let note = reconstruct(&data, &fvk)?;
                    let position = data.position.ok_or(WalletError::NotSynchronized)?;
                    if note.value().inner() == 0
                        || view.commitment(position).map_err(history)? != data.commitment
                    {
                        return Err(WalletError::Note);
                    }
                }
                associated = true;
                break;
            }
            if !associated {
                continue;
            }
            let payment = verify_payment(crypto, view, &context, &seal.payment)?;
            let mut scope = *payment.nullifiers();
            scope.sort_unstable();
            let encoded_seal = cec_core::recovery_v2::Seal {
                context: view.context(),
                payment: seal.payment,
            };
            if payment.kind() != PaymentKind::Recovery
                || *payment.tx_id() != seal.recovery_id
                || scope != seal.scope
                || encoded_seal.id().map_err(|_| WalletError::Artifact)? != id
            {
                return Err(WalletError::History);
            }
            work_ids.push(id);
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(ControlWorkPage {
            work_ids,
            next: page.next,
        })
    }
    /// Derived scheduling cleanup only. This never releases a parent lock,
    /// deletes history, changes a fee budget or supplies monetary finality.
    pub(crate) fn runtime_command_retired(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        command: Id,
    ) -> Result<bool> {
        let context = self.check_observer(view)?;
        let state = self.store.intent_state(&command)?;
        let tx = match state {
            Some(IntentState::Proved { tx }) => tx,
            Some(IntentState::Prepared) => {
                let intent = self.store.intent_data(&command)?;
                let Some(original) = intent.original else {
                    return self.terminal_prepared_command_retired(view, &intent);
                };
                if self.store.terminal_prepared_parent(&command)? != Some(original) {
                    return Ok(false);
                }
                let parent = self
                    .store
                    .operation(&original)?
                    .ok_or(WalletError::Artifact)?;
                if intent
                    .inputs
                    .iter()
                    .any(|nf| !parent.owned_real_inputs.contains(nf))
                    || (intent.inputs.len() == 2 && intent.inputs[0] == intent.inputs[1])
                {
                    return Err(WalletError::Artifact);
                }
                return self.runtime_original_retired(crypto, view, original);
            }
            None => return Ok(false),
        };
        let intent = self.store.intent_data(&command)?;
        let Some(original) = intent.original else {
            if self.terminal_parent_command_retired(crypto, view, &context, tx, &intent.inputs)? {
                return Ok(true);
            }
            return self.recovered_parent_command_retired(
                crypto,
                view,
                &context,
                tx,
                &intent.inputs,
            );
        };
        let operation = self.store.operation(&tx)?.ok_or(WalletError::Artifact)?;
        let Some(evidence) = self.store.child_invalidation(&tx)? else {
            return Ok(false);
        };
        if operation.original != Some(original) || operation.owned_real_inputs != intent.inputs {
            return Err(WalletError::Artifact);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != tx
            || payment.kind() != PaymentKind::Recovery
            || *payment.nullifiers() != operation.candidate_scope
            || !payment.nullifiers().contains(&evidence.nullifier)
            || evidence.spending_tx == tx
            || evidence.height == 0
        {
            return Err(WalletError::Artifact);
        }
        if view.applied(&tx).map_err(history)?.is_some() {
            return Ok(false);
        }
        if view.spend(&evidence.nullifier).map_err(history)? != Some(evidence.spending_tx)
            || view
                .applied(&evidence.spending_tx)
                .map_err(history)?
                .is_none_or(|(height, _)| height != evidence.height)
            || view.state_hash_at(evidence.height).map_err(history)? != evidence.state_hash
        {
            return Err(WalletError::History);
        }
        if self.store.live_child(&original)? == Some(tx) {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &operation.owned_real_inputs {
            match self.store.lock_data(nf)? {
                Some(lock) if lock.original == original && lock.current_child != Some(tx) => {}
                None if view.spend(nf).map_err(history)?.is_some() => {}
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(true)
    }
    fn recovered_parent_command_retired(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        context: &PaymentContext,
        tx: Id,
        owned_inputs: &[Id],
    ) -> Result<bool> {
        let Some(child) = self.store.recovered_child(&tx)? else {
            return Ok(false);
        };
        let parent = self.store.operation(&tx)?.ok_or(WalletError::Artifact)?;
        if parent.original.is_some()
            || parent.owned_real_inputs.as_slice() != owned_inputs
            || view.applied(&tx).map_err(history)?.is_some()
            || view.applied(&child.tx).map_err(history)?.is_none()
        {
            return Err(WalletError::History);
        }
        let mut parent_bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&parent.bytes, &mut *parent_bytes)?;
        let original = verify_payment(crypto, view, context, &parent_bytes)?;
        let mut child_bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&child.bytes, &mut *child_bytes)?;
        let recovery = verify_payment(crypto, view, context, &child_bytes)?;
        if *original.tx_id() != tx
            || original.kind() != PaymentKind::Ordinary
            || *original.nullifiers() != parent.candidate_scope
            || *recovery.tx_id() != child.tx
            || recovery.kind() != PaymentKind::Recovery
            || *recovery.nullifiers() != child.candidate_scope
            || parent.owned_real_inputs.is_empty()
            || parent.owned_real_inputs.len() > 2
            || child.owned_real_inputs.is_empty()
            || child.owned_real_inputs.len() > 2
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        for nf in &parent.owned_real_inputs {
            let Some(winner) = view.spend(nf).map_err(history)? else {
                // Resolve/disposition alone never retires a surviving original.
                return Ok(false);
            };
            if !original.nullifiers().contains(nf)
                || view.applied(&winner).map_err(history)?.is_none()
                || (child.owned_real_inputs.contains(nf) && winner != child.tx)
                || self.store.lock_data(nf)?.is_some()
            {
                return Err(WalletError::History);
            }
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::NotSynchronized)?;
            if note.value().inner() == 0
                || view.commitment(position).map_err(history)? != data.commitment
            {
                return Err(WalletError::Note);
            }
        }
        for nf in &child.candidate_scope {
            if view.spend(nf).map_err(history)? != Some(child.tx) {
                return Err(WalletError::History);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(true)
    }
    /// Scheduling DATA is retired only after the original's real monetary
    /// inputs are natively consumed and private current references are retired.
    /// No endpoint UNKNOWN, Resolve, certificate or timer is authority here.
    pub(crate) fn runtime_original_retired(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        original: Id,
    ) -> Result<bool> {
        let context = self.check_observer(view)?;
        let operation = self
            .store
            .operation(&original)?
            .ok_or(WalletError::Artifact)?;
        if operation.original.is_some() {
            return Err(WalletError::Artifact);
        }
        if view.applied(&original).map_err(history)?.is_some() {
            if self
                .store
                .state_data(&original)?
                .ok_or(WalletError::Artifact)?
                .state
                != crate::wallet_store::CurrentState::Checkpointed
                || self.store.live_child(&original)?.is_some()
            {
                return Ok(false);
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
            self.store.stream_blob(&operation.bytes, &mut *bytes)?;
            let payment = verify_payment(crypto, view, &context, &bytes)?;
            if *payment.tx_id() != original
                || payment.kind() != PaymentKind::Ordinary
                || *payment.nullifiers() != operation.candidate_scope
            {
                return Err(WalletError::Artifact);
            }
            for nf in &operation.candidate_scope {
                if view.spend(nf).map_err(history)? != Some(original) {
                    return Err(WalletError::History);
                }
            }
            let fvk = crate::retained_viewing_key(&self.spending_key()?);
            for nf in &operation.owned_real_inputs {
                let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
                let note = reconstruct(&data, &fvk)?;
                let position = data.position.ok_or(WalletError::NotSynchronized)?;
                if data.nullifier != *nf
                    || note.value().inner() == 0
                    || view.commitment(position).map_err(history)? != data.commitment
                    || self.store.lock_data(nf)?.is_some()
                {
                    return Err(WalletError::History);
                }
            }
            self.store.check_joint_selection(view.selection_hash())?;
            return Ok(true);
        }
        if self.terminal_parent_command_retired(
            crypto,
            view,
            &context,
            original,
            &operation.owned_real_inputs,
        )? {
            return Ok(true);
        }
        self.recovered_parent_command_retired(
            crypto,
            view,
            &context,
            original,
            &operation.owned_real_inputs,
        )
    }
    fn terminal_parent_command_retired(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        context: &PaymentContext,
        tx: Id,
        owned_inputs: &[Id],
    ) -> Result<bool> {
        let Some(data) = self.store.terminal_conflict(&tx)? else {
            return Ok(false);
        };
        let operation = self.store.operation(&tx)?.ok_or(WalletError::Artifact)?;
        if operation.original.is_some()
            || operation.owned_real_inputs.as_slice() != owned_inputs
            || data.consumed.len() != owned_inputs.len()
            || view.applied(&tx).map_err(history)?.is_some()
            || self.store.live_child(&tx)?.is_some()
            || self
                .store
                .state_data(&tx)?
                .ok_or(WalletError::Artifact)?
                .state
                != crate::wallet_store::CurrentState::Conflicted
        {
            return Err(WalletError::History);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, context, &bytes)?;
        if *payment.tx_id() != tx
            || payment.kind() != PaymentKind::Ordinary
            || *payment.nullifiers() != operation.candidate_scope
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        for (nf, spent) in owned_inputs.iter().zip(&data.consumed) {
            if spent.nullifier != *nf
                || spent.spending_tx == tx
                || spent.height == 0
                || !payment.nullifiers().contains(nf)
                || view.spend(nf).map_err(history)? != Some(spent.spending_tx)
                || view
                    .applied(&spent.spending_tx)
                    .map_err(history)?
                    .is_none_or(|(height, _)| height != spent.height)
                || view.state_hash_at(spent.height).map_err(history)? != spent.state_hash
                || self.store.lock_data(nf)?.is_some()
            {
                return Err(WalletError::History);
            }
            let note_data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&note_data, &fvk)?;
            let position = note_data.position.ok_or(WalletError::NotSynchronized)?;
            let witness = view.witness(position).map_err(history)?;
            if note_data.nullifier != *nf
                || note.value().inner() == 0
                || view.commitment(position).map_err(history)? != note_data.commitment
                || witness
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != view.root()
            {
                return Err(WalletError::Note);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(true)
    }
    /// Bounded actor-only reconciliation of retained ACTIVE work. It never
    /// reads a historical transaction list or treats status/Resolve as finality.
    /// The observer protects native state; this only selects same-head private
    /// cleanup after ALL owned positive notes are natively spent.
    pub(crate) fn reconcile_runtime_command(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        command: Id,
    ) -> Result<bool> {
        let context = self.check_observer(view)?;
        let Some(state) = self.store.intent_state(&command)? else {
            return Ok(false);
        };
        let intent = self.store.intent_data(&command)?;
        let original = match state {
            IntentState::Prepared if intent.original.is_none() => {
                if self.store.terminal_prepared(&command)?.is_some() {
                    return Ok(false);
                }
                let Some(consumed) = self.prepared_owned_spends(view, &intent)? else {
                    return Ok(false);
                };
                self.store.check_joint_selection(view.selection_hash())?;
                self.store.retire_terminal_prepared(&TerminalPreparedData {
                    intent: command,
                    consumed,
                })?;
                self.refresh_view(view)?;
                return Ok(true);
            }
            IntentState::Prepared => intent.original.ok_or(WalletError::Artifact)?,
            IntentState::Proved { tx } => intent.original.unwrap_or(tx),
        };
        if self.store.terminal_conflict(&original)?.is_some() {
            return Ok(false);
        }
        if view.applied(&original).map_err(history)?.is_some() {
            if intent.original == Some(original)
                && matches!(
                    self.store.intent_state(&command)?,
                    Some(IntentState::Prepared)
                )
                && self.store.terminal_prepared_parent(&command)?.is_none()
                && self.runtime_original_retired(crypto, view, original)?
            {
                let consumed = self
                    .prepared_owned_spends(view, &intent)?
                    .ok_or(WalletError::History)?;
                if consumed.iter().any(|spent| spent.spending_tx != original) {
                    return Err(WalletError::History);
                }
                self.store.check_joint_selection(view.selection_hash())?;
                self.store
                    .retire_included_prepared_child(command, original)?;
                self.refresh_view(view)?;
                return Ok(true);
            }
            return Ok(false);
        }
        // A genuinely included private recovery child already retired this
        // parent. Do not reinterpret Recovered as a new conflict; use the
        // existing native proof/owned-note checks, never a state flag alone.
        if self.runtime_original_retired(crypto, view, original)? {
            return Ok(false);
        }
        let operation = self
            .store
            .operation(&original)?
            .ok_or(WalletError::Artifact)?;
        if operation.original.is_some()
            || operation.owned_real_inputs.is_empty()
            || operation.owned_real_inputs.len() > 2
            || (operation.owned_real_inputs.len() == 2
                && operation.owned_real_inputs[0] == operation.owned_real_inputs[1])
        {
            return Err(WalletError::Artifact);
        }
        // Avoid proof verification or private-note work for the usual
        // unspent/partly spent case; this gate supplies no retirement authority.
        for nf in &operation.owned_real_inputs {
            if view.spend(nf).map_err(history)?.is_none() {
                return Ok(false);
            }
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != original
            || payment.kind() != PaymentKind::Ordinary
            || *payment.nullifiers() != operation.candidate_scope
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut consumed = Vec::with_capacity(2);
        for nf in &operation.owned_real_inputs {
            let Some(spent) = self.checked_owned_spend(view, &fvk, *nf)? else {
                return Ok(false);
            };
            if spent.spending_tx == original || !payment.nullifiers().contains(nf) {
                return Err(WalletError::History);
            }
            consumed.push(spent);
        }
        let invalidation = if let Some(child) = self.store.live_child(&original)? {
            let child_op = self.store.operation(&child)?.ok_or(WalletError::Artifact)?;
            let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
            self.store.stream_blob(&child_op.bytes, &mut *bytes)?;
            let payment = verify_payment(crypto, view, &context, &bytes)?;
            if child_op.original != Some(original)
                || *payment.tx_id() != child
                || payment.kind() != PaymentKind::Recovery
                || *payment.nullifiers() != child_op.candidate_scope
                || child_op.owned_real_inputs.is_empty()
                || child_op.owned_real_inputs.len() > 2
                || (child_op.owned_real_inputs.len() == 2
                    && child_op.owned_real_inputs[0] == child_op.owned_real_inputs[1])
                || child_op
                    .owned_real_inputs
                    .iter()
                    .any(|nf| !operation.owned_real_inputs.contains(nf))
            {
                return Err(WalletError::Artifact);
            }
            if view.applied(&child).map_err(history)?.is_some() {
                // Actual included child follows the existing monetary path.
                let checked = self.inspect_inclusion(crypto, view, child)?;
                self.apply_inclusion(checked)?;
                self.refresh_view(view)?;
                return Ok(true);
            }
            let spent = consumed
                .iter()
                .find(|spent| spent.nullifier == child_op.owned_real_inputs[0])
                .ok_or(WalletError::Artifact)?;
            if spent.spending_tx == child {
                return Err(WalletError::History);
            }
            Some(ChildInvalidationData {
                child,
                nullifier: spent.nullifier,
                spending_tx: spent.spending_tx,
                height: spent.height,
                state_hash: spent.state_hash,
            })
        } else {
            None
        };
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.retire_terminal_conflict(
            &TerminalConflictData { original, consumed },
            invalidation.as_ref(),
        )?;
        self.refresh_view(view)?;
        Ok(true)
    }
    /// Native spend authority for ONE positive note owned by this retained key.
    fn checked_owned_spend(
        &mut self,
        view: &mut VerifiedIncremental,
        fvk: &FullViewingKey,
        nf: Id,
    ) -> Result<Option<OwnedSpendData>> {
        let Some(winner) = view.spend(&nf).map_err(history)? else {
            return Ok(None);
        };
        let (height, _) = view
            .applied(&winner)
            .map_err(history)?
            .ok_or(WalletError::History)?;
        let data = self.store.note_data(&nf)?.ok_or(WalletError::Note)?;
        let note = reconstruct(&data, fvk)?;
        let position = data.position.ok_or(WalletError::NotSynchronized)?;
        let witness = view.witness(position).map_err(history)?;
        if height == 0
            || data.nullifier != nf
            || note.value().inner() == 0
            || view.commitment(position).map_err(history)? != data.commitment
            || witness
                .root(ExtractedNoteCommitment::from(note.commitment()))
                .to_bytes()
                != view.root()
        {
            return Err(WalletError::History);
        }
        Ok(Some(OwnedSpendData {
            nullifier: nf,
            spending_tx: winner,
            height,
            state_hash: view.state_hash_at(height).map_err(history)?,
        }))
    }
    /// An unpublished intent has no payment proof. Authenticate its retained
    /// request anchor, snapshot and exact original witnesses, then authenticate
    /// the current native winners of the same actual owned notes.
    fn prepared_owned_spends(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &IntentData,
    ) -> Result<Option<Vec<OwnedSpendData>>> {
        if intent.inputs.is_empty()
            || intent.inputs.len() > 2
            || (intent.inputs.len() == 2 && intent.inputs[0] == intent.inputs[1])
            || intent.witnesses.len() != intent.inputs.len()
            || intent.snapshot.height > view.height()
            || view
                .state_hash_at(intent.snapshot.height)
                .map_err(history)?
                != intent.snapshot.state_hash
            || !view.accepted_root(&intent.anchor).map_err(history)?
        {
            return Err(WalletError::History);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut consumed = Vec::with_capacity(2);
        let mut values = Vec::with_capacity(2);
        for (nf, original_witness) in intent.inputs.iter().zip(&intent.witnesses) {
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            if data.position != Some(u64::from(original_witness.position))
                || data.nullifier != *nf
                || note.value().inner() == 0
                || decode_witness(original_witness)?
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != intent.anchor
            {
                return Err(WalletError::Note);
            }
            values.push(note.value().inner());
            let Some(spent) = self.checked_owned_spend(view, &fvk, *nf)? else {
                return Ok(None);
            };
            consumed.push(spent);
        }
        if !prepared_value_conserved(
            &values,
            intent.amount,
            intent.change,
            view.network_descriptor().fee(),
        ) {
            return Err(WalletError::Note);
        }
        Ok(Some(consumed))
    }
    fn terminal_prepared_command_retired(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &IntentData,
    ) -> Result<bool> {
        let Some(retained) = self.store.terminal_prepared(&intent.id)? else {
            return Ok(false);
        };
        let consumed = self
            .prepared_owned_spends(view, intent)?
            .ok_or(WalletError::History)?;
        if retained.intent != intent.id || retained.consumed != consumed {
            return Err(WalletError::History);
        }
        for nf in &intent.inputs {
            if self.store.lock_data(nf)?.is_some() {
                return Err(WalletError::History);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(true)
    }
    pub(crate) fn selected_outbox(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        command: Id,
    ) -> Result<Submission> {
        let context = self.check_view(view)?;
        let Some(IntentState::Proved { tx }) = self.store.intent_state(&command)? else {
            return Err(WalletError::UnknownOperation);
        };
        let intent = self.store.intent_data(&command)?;
        let operation = self.store.operation(&tx)?.ok_or(WalletError::Artifact)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != tx
            || *payment.nullifiers() != operation.candidate_scope
            || operation.owned_real_inputs != intent.inputs
            || operation.original != intent.original
            || (payment.kind() == PaymentKind::Recovery) != intent.original.is_some()
        {
            return Err(WalletError::Artifact);
        }
        if view.applied(&tx).map_err(history)?.is_some() {
            return Err(WalletError::TerminalOperation);
        }
        self.store.outbox_retry_data(&tx)?;
        if intent.original.is_none() {
            for nf in &operation.candidate_scope {
                if view.spend(nf).map_err(history)?.is_some()
                    || view.sealed_by(nf).map_err(history)?.is_some()
                {
                    return Err(WalletError::TerminalOperation);
                }
            }
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || (intent.original.is_none() && view.sealed_by(nf).map_err(history)?.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let lock = self
                .store
                .lock_data(nf)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != intent.original.unwrap_or(tx)
                || lock.current_child != intent.original.map(|_| tx)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(Submission {
            tx,
            bytes: bytes.to_vec(),
        })
    }
    pub(crate) fn cancel_runtime_scan(&mut self, _scan: RuntimeReplayScan) -> Result<()> {
        self.store.abort_coherent_update()?;
        self.selection.clear();
        Ok(())
    }
    pub(crate) fn begin_runtime_scan(
        &mut self,
        completed: cec_abci::incremental::CompletedReplay,
    ) -> Result<RuntimeReplayScan> {
        let meta = self.store.metadata()?;
        let context = completed.context();
        let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
        if meta.network != context.network
            || meta.profile != context.profile
            || binding.config != context.config
            || binding.genesis != completed.genesis_hash()
            || binding.fee != completed.network_descriptor().fee()
            || meta.public_scan_count > completed.payment_count()
        {
            return Err(WalletError::History);
        }
        let next = meta.public_scan_count;
        if self
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(history)?
            != completed
                .source_public_record_hash()
                .ok_or(WalletError::History)?
        {
            return Err(WalletError::JournalRollback);
        }
        let scan_owner = self
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(history)?;
        let fvk = self.scan_viewing_key()?;
        self.store.begin_coherent_update()?;
        self.selection.clear();
        Ok(RuntimeReplayScan {
            fvk,
            scan_owner,
            completed: Some(completed),
            next,
            swap_next: self.store.metadata()?.swap_scan_count,
            swap_seal_transition: false,
            swap_fund_transition: false,
            pending: None,
        })
    }
    pub(crate) fn scan_runtime_chunk(
        &mut self,
        crypto: &NativeCrypto,
        scan: &mut RuntimeReplayScan,
        limit: usize,
    ) -> Result<bool> {
        if !(1..=32).contains(&limit) || !self.store.synchronizing() {
            return Err(WalletError::Limit);
        }
        let completed = scan.completed.as_mut().ok_or(WalletError::Artifact)?;
        // Preserve current/protected-store validation on every bounded turn.
        self.store.metadata()?;
        if self
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(history)?
            != scan.scan_owner
        {
            return Err(WalletError::History);
        }
        let fvk = &scan.fvk;
        let context = completed_context(completed);
        let mut budget = limit;
        while budget > 0 && scan.next < completed.payment_count() {
            if scan.pending.is_none() {
                let row = completed.payment(scan.next).map_err(history)?;
                let payment = verify_completed_payment(crypto, completed, &context, &row.payment)?;
                if *payment.tx_id() != row.tx
                    || completed.applied(&row.tx).map_err(history)? != Some((row.height, row.index))
                {
                    return Err(WalletError::History);
                }
                let notes = payment_notes(&payment, fvk, Some(row.first_position))?;
                let mut spent = Vec::with_capacity(6);
                for nf in payment.nullifiers() {
                    if completed.spend(nf).map_err(history)?.is_some() {
                        spent.push(*nf);
                    }
                }
                for note in &notes {
                    if completed
                        .commitment(note.position.ok_or(WalletError::Note)?)
                        .map_err(history)?
                        != note.commitment
                    {
                        return Err(WalletError::Note);
                    }
                    if completed.spend(&note.nullifier).map_err(history)?.is_some() {
                        spent.push(note.nullifier);
                    }
                }
                self.store.stage_scan_chunk(&notes, &spent, scan.next)?;
                self.store.stage_payment_position(
                    row.tx,
                    &crate::wallet_store::PaymentPositionData {
                        global_index: scan.next,
                        height: row.height,
                        index: row.index,
                        first_position: row.first_position,
                    },
                )?;
                scan.pending = Some(ScanPayment {
                    scope: *payment.nullifiers(),
                    nf: 0,
                    after: None,
                    receipt_checked: false,
                });
                budget -= 1;
                if budget == 0 {
                    break;
                }
            }
            let pending = scan.pending.as_mut().ok_or(WalletError::Artifact)?;
            let nf = pending.scope[pending.nf];
            if !pending.receipt_checked {
                if let Some(receipt) = self.store.scan_receipt_input(&nf)? {
                    let bytes = self.store.read_receipt_blob(
                        &receipt.bytes,
                        completed.network_descriptor().roster(),
                    )?;
                    let decoded = cec_core::certificate::Receipt::decode(
                        &bytes,
                        &completed.context(),
                        completed.network_descriptor().roster(),
                        cec_crypto::PAYMENT_BYTES,
                    )
                    .map_err(|_| WalletError::Receipt)?;
                    let recovery = decoded.is_recovery();
                    let payment =
                        verify_completed_payment(crypto, completed, &context, decoded.payment)?;
                    if *payment.tx_id() != receipt.tx
                        || *payment.nullifiers() != receipt.candidate_scope
                        || (payment.kind() == PaymentKind::Recovery) != recovery
                    {
                        return Err(WalletError::Receipt);
                    }
                    if completed
                        .spend(&nf)
                        .map_err(history)?
                        .is_some_and(|owner| owner != receipt.tx)
                    {
                        self.store.stage_contradiction(receipt.tx)?;
                    }
                }
                pending.receipt_checked = true;
                budget -= 1;
                if budget == 0 {
                    break;
                }
            }
            let (ids, more) = self
                .store
                .scan_candidates(&nf, pending.after.as_ref(), budget)?;
            for tx in &ids {
                if !self.store.scan_candidate_current(&nf, tx)? {
                    pending.after = Some(*tx);
                    budget -= 1;
                    continue;
                }
                let operation = self
                    .store
                    .scan_operation(tx)?
                    .ok_or(WalletError::Artifact)?;
                let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
                self.store.stream_blob(&operation.bytes, &mut *bytes)?;
                let payment = verify_completed_payment(crypto, completed, &context, &bytes)?;
                if *payment.tx_id() != *tx
                    || *payment.nullifiers() != operation.candidate_scope
                    || (payment.kind() == PaymentKind::Recovery) != operation.original.is_some()
                {
                    return Err(WalletError::Artifact);
                }
                if completed.applied(tx).map_err(history)?.is_some() {
                    let checked = self.inspect_completed_inclusion(crypto, completed, *tx)?;
                    self.store.stage_inclusion(
                        checked.tx,
                        checked.original,
                        &checked.consumed,
                        checked.late_child.as_ref(),
                    )?;
                } else if let Some(owner) = completed
                    .spend(&nf)
                    .map_err(history)?
                    .filter(|owner| owner != tx)
                {
                    let invalidation = if operation.original.is_some() {
                        let (height, _) = completed
                            .applied(&owner)
                            .map_err(history)?
                            .ok_or(WalletError::History)?;
                        Some(ChildInvalidationData {
                            child: *tx,
                            nullifier: nf,
                            spending_tx: owner,
                            height,
                            state_hash: completed.state_hash_at(height).map_err(history)?,
                        })
                    } else {
                        None
                    };
                    if operation.original.is_some()
                        || !self
                            .stage_completed_terminal_conflict(crypto, completed, *tx, &payment)?
                    {
                        self.store.stage_conflict(*tx, invalidation.as_ref())?;
                    }
                }
                pending.after = Some(*tx);
                budget -= 1;
            }
            if !more {
                pending.nf += 1;
                pending.after = None;
                pending.receipt_checked = false;
                if pending.nf == 2 {
                    scan.next = scan.next.checked_add(1).ok_or(WalletError::Limit)?;
                    scan.pending = None;
                    self.store.stage_scan_chunk(&[], &[], scan.next)?;
                }
            }
        }
        while budget > 0
            && scan.next == completed.payment_count()
            && scan.pending.is_none()
            && scan.swap_next < completed.swap_release_count()
        {
            let row = completed.swap_release(scan.swap_next).map_err(history)?;
            let record = completed
                .swap_record(&row.lock_id)
                .map_err(history)?
                .ok_or(WalletError::History)?;
            let expected_status = match row.branch {
                cec_crypto::swap::SwapBranch::Claim => cec_ledger::SwapStatus::Claimed,
                cec_crypto::swap::SwapBranch::Refund => cec_ledger::SwapStatus::Refunded,
            };
            if record.status != expected_status
                || record.lock_id != row.lock_id
                || record.seal_id != row.seal_id
                || record.lock != row.lock
                || record.resolution_height != Some(row.height)
                || record.resolution_index != Some(row.index)
                || record.first_position != Some(row.first_position)
            {
                return Err(WalletError::History);
            }
            let hints = cec_crypto::swap::unverified_swap_anchor_hints(
                &row.lock,
                &context,
                &completed.genesis_hash(),
            )
            .map_err(|_| WalletError::Artifact)?;
            let mut roots = Vec::with_capacity(2);
            for root in hints {
                if completed.accepted_root(&root).map_err(history)? {
                    roots.push(root);
                }
            }
            struct Roots(Vec<Id>);
            impl RootMembership for Roots {
                fn contains_root(&self, id: &Id) -> bool {
                    self.0.contains(id)
                }
            }
            let lock = crypto
                .verify_swap_lock(
                    &row.lock,
                    &context,
                    &completed.genesis_hash(),
                    &Roots(roots),
                )
                .map_err(|_| WalletError::Crypto)?;
            if *lock.lock_id() != row.lock_id || row.height > completed.height() {
                return Err(WalletError::History);
            }
            let mut notes = Vec::with_capacity(4);
            let mut spent = Vec::with_capacity(6);
            for scope in [Scope::External, Scope::Internal] {
                for received in lock.trial_decrypt(row.branch, &fvk.to_ivk(scope)) {
                    let data = received_data(
                        row.lock_id,
                        &lock.commitments(row.branch),
                        received,
                        fvk,
                        scope,
                        Some(row.first_position),
                    )?;
                    let position = data.position.ok_or(WalletError::Note)?;
                    if completed.commitment(position).map_err(history)? != data.commitment
                        || completed
                            .witness(position)
                            .map_err(history)?
                            .root(ExtractedNoteCommitment::from(
                                reconstruct(&data, fvk)?.commitment(),
                            ))
                            .to_bytes()
                            != completed.root()
                    {
                        return Err(WalletError::Note);
                    }
                    if completed.spend(&data.nullifier).map_err(history)?.is_some() {
                        spent.push(data.nullifier);
                    }
                    if notes
                        .iter()
                        .any(|n: &NoteData| n.nullifier == data.nullifier)
                    {
                        return Err(WalletError::Note);
                    }
                    notes.push(data);
                }
            }
            for nf in lock.nullifiers() {
                if completed.spend(nf).map_err(history)?.is_none() {
                    return Err(WalletError::History);
                }
                spent.push(*nf);
            }
            scan.swap_next = scan.swap_next.checked_add(1).ok_or(WalletError::Limit)?;
            self.store
                .stage_swap_scan_chunk(&notes, &spent, scan.swap_next)?;
            budget -= 1;
        }
        Ok(scan.next == completed.payment_count()
            && scan.pending.is_none()
            && scan.swap_next == completed.swap_release_count())
    }
    /// At most two real inputs and one live child. The completed native view
    /// supplies winners, inclusion and root authority; private rows are checked
    /// owner-note DATA. Child cleanup precedes parent lock removal regardless of
    /// candidate TX ordering, and all writes remain in one coherent selection.
    fn stage_completed_terminal_conflict(
        &mut self,
        crypto: &NativeCrypto,
        completed: &mut cec_abci::incremental::CompletedReplay,
        tx: Id,
        payment: &VerifiedPayment,
    ) -> Result<bool> {
        let operation = self
            .store
            .scan_operation(&tx)?
            .ok_or(WalletError::Artifact)?;
        if operation.original.is_some()
            || *payment.tx_id() != tx
            || payment.kind() != PaymentKind::Ordinary
            || *payment.nullifiers() != operation.candidate_scope
            || completed.applied(&tx).map_err(history)?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut consumed = Vec::with_capacity(2);
        for nf in &operation.owned_real_inputs {
            let Some(winner) = completed.spend(nf).map_err(history)? else {
                return Ok(false);
            };
            let (height, _) = completed
                .applied(&winner)
                .map_err(history)?
                .ok_or(WalletError::History)?;
            let data = self.store.scan_note(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::NotSynchronized)?;
            let witness = completed.witness(position).map_err(history)?;
            if winner == tx
                || height == 0
                || data.nullifier != *nf
                || !payment.nullifiers().contains(nf)
                || note.value().inner() == 0
                || completed.commitment(position).map_err(history)? != data.commitment
                || witness
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != completed.root()
            {
                return Err(WalletError::History);
            }
            consumed.push(OwnedSpendData {
                nullifier: *nf,
                spending_tx: winner,
                height,
                state_hash: completed.state_hash_at(height).map_err(history)?,
            });
        }
        if let Some(child) = self.store.scan_live_child(&tx)? {
            let child_op = self
                .store
                .scan_operation(&child)?
                .ok_or(WalletError::Artifact)?;
            let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
            self.store.stream_blob(&child_op.bytes, &mut *bytes)?;
            let context = completed_context(completed);
            let checked = verify_completed_payment(crypto, completed, &context, &bytes)?;
            if child_op.original != Some(tx)
                || *checked.tx_id() != child
                || checked.kind() != PaymentKind::Recovery
                || *checked.nullifiers() != child_op.candidate_scope
                || child_op.owned_real_inputs.is_empty()
                || child_op
                    .owned_real_inputs
                    .iter()
                    .any(|nf| !operation.owned_real_inputs.contains(nf))
            {
                return Err(WalletError::Artifact);
            }
            if completed.applied(&child).map_err(history)?.is_some() {
                let included = self.inspect_completed_inclusion(crypto, completed, child)?;
                self.store.stage_inclusion(
                    included.tx,
                    included.original,
                    &included.consumed,
                    included.late_child.as_ref(),
                )?;
                return Ok(true);
            }
            let nf = child_op.owned_real_inputs[0];
            let winner = consumed
                .iter()
                .find(|spent| spent.nullifier == nf)
                .ok_or(WalletError::Artifact)?;
            self.store.stage_conflict(
                child,
                Some(&ChildInvalidationData {
                    child,
                    nullifier: nf,
                    spending_tx: winner.spending_tx,
                    height: winner.height,
                    state_hash: winner.state_hash,
                }),
            )?;
        }
        self.store.stage_terminal_conflict(&TerminalConflictData {
            original: tx,
            consumed,
        })?;
        Ok(true)
    }
    pub(crate) fn commit_runtime_replay(
        &mut self,
        mut scan: RuntimeReplayScan,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        pages: &std::path::Path,
    ) -> Result<VerifiedIncremental> {
        let completed = scan.completed.take().ok_or(WalletError::Artifact)?;
        if scan.next != completed.payment_count()
            || scan.swap_next != completed.swap_release_count()
        {
            return Err(WalletError::NotSynchronized);
        }
        if scan.swap_seal_transition {
            crate::swap_fault::point("wallet-seal-scan-before")?;
        }
        if scan.swap_fund_transition {
            crate::swap_fault::point("wallet-fund-scan-before")?;
        }
        if let Err(error) = self.store.select_completed_scan(completed) {
            // Only an unchanged authenticated selected head permits discarding
            // the unselected view. An uncertain selection is never rewound.
            self.store
                .abort_coherent_update()
                .map_err(|_| WalletError::JournalRollback)?;
            self.selection.clear();
            return Err(error);
        }
        if scan.swap_seal_transition {
            crate::swap_fault::point("wallet-seal-scan-after")?;
        }
        if scan.swap_fund_transition {
            crate::swap_fault::point("wallet-fund-scan-after")?;
        }
        VerifiedIncremental::restore(genesis, self.store.joint_head()?, pages).map_err(history)
    }
    pub(crate) fn command_status(&mut self, id: &Id) -> Result<CommandStatus> {
        Ok(match self.store.intent_state(id)? {
            None => CommandStatus::Unknown,
            Some(IntentState::Prepared) => CommandStatus::Reserved,
            Some(IntentState::Proved { tx }) => CommandStatus::Outbox { tx },
        })
    }
    /// Exact selected-prefix transaction attribution; no aggregate balance,
    /// fabricated empty state or caller-supplied spendability assertion.
    pub(crate) fn received_spendability(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        tx: Id,
    ) -> Result<ReceivedSpendability> {
        // The verified descriptor selects its existing profile-specific guard.
        // Do not route public-only payments through the Legacy profile gate.
        #[cfg(feature = "pndr-note-import-candidate")]
        let context = if view.network_descriptor().is_pndr_public_candidate() {
            self.pndr_context(view)?
        } else {
            self.check_view(view)?
        };
        #[cfg(not(feature = "pndr-note-import-candidate"))]
        let context = self.check_view(view)?;
        let metadata = self.store.metadata()?;
        let private = metadata
            .private_floor
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if private.height != view.height()
            || private.state_hash != view.state_hash()
            || metadata.public_scan_count != view.payment_count()
            || metadata.observed_floor.as_ref().is_none_or(|floor| {
                floor.height != view.height() || floor.state_hash != view.state_hash()
            })
        {
            return Err(WalletError::NotSynchronized);
        }
        let private_scan_height = private.height;
        let mut output = ReceivedSpendability {
            included: false,
            owned_output_count: 0,
            witness_verified_output_count: 0,
            verified_height: view.height(),
            private_scan_height,
        };
        let Some((height, index)) = view.applied(&tx).map_err(history)? else {
            return Ok(output);
        };
        let position = self
            .store
            .payment_position(&tx)?
            .ok_or(WalletError::NotSynchronized)?;
        if position.global_index >= view.payment_count() {
            return Err(WalletError::History);
        }
        let row = view.payment(position.global_index).map_err(history)?;
        if row.tx != tx
            || row.height != height
            || row.index != index
            || position.height != height
            || position.index != index
            || position.first_position != row.first_position
        {
            return Err(WalletError::History);
        }
        #[cfg(feature = "pndr-note-import-candidate")]
        if view.network_descriptor().is_pndr_public_candidate() {
            return self.received_pndr_spendability(
                view,
                crypto,
                &context,
                tx,
                &row.payment,
                row.first_position,
                output,
            );
        }
        let payment = verify_payment(crypto, view, &context, &row.payment)?;
        if *payment.tx_id() != tx {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        for received in payment_notes(&payment, &fvk, Some(row.first_position))? {
            if received.value == 0 {
                continue;
            }
            output.owned_output_count = output
                .owned_output_count
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
            if output.owned_output_count > 2 {
                return Err(WalletError::Note);
            }
            let owned = self
                .store
                .note_data(&received.nullifier)?
                .ok_or(WalletError::Note)?;
            if owned.origin != tx
                || owned.action != received.action
                || owned.nullifier != received.nullifier
                || owned.commitment != received.commitment
                || owned.position != received.position
            {
                return Err(WalletError::Note);
            }
            let note = reconstruct(&owned, &fvk)?;
            let position = owned.position.ok_or(WalletError::Note)?;
            if view.commitment(position).map_err(history)? != owned.commitment {
                return Err(WalletError::Note);
            }
            let witness = view.witness(position).map_err(history)?;
            if u64::from(witness.position()) != position
                || witness
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != view.root()
            {
                return Err(WalletError::Note);
            }
            if view.spend(&owned.nullifier).map_err(history)?.is_none()
                && view.sealed_by(&owned.nullifier).map_err(history)?.is_none()
                && self.store.lock_data(&owned.nullifier)?.is_none()
            {
                output.witness_verified_output_count += 1;
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        output.included = true;
        Ok(output)
    }
    #[cfg(feature = "pndr-note-import-candidate")]
    fn received_pndr_spendability(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        context: &PaymentContext,
        tx: Id,
        bytes: &[u8],
        first_position: u64,
        mut output: ReceivedSpendability,
    ) -> Result<ReceivedSpendability> {
        let candidate = cec_crypto::pndr_public::parse(bytes).map_err(|_| WalletError::Artifact)?;
        if !view
            .accepted_root(&candidate.effects.anchor)
            .map_err(history)?
        {
            return Err(WalletError::History);
        }
        let payment = crypto
            .verify_checked_payment(
                bytes,
                context,
                &view.genesis_hash(),
                &SelectedRoot(candidate.effects.anchor),
                view.network_descriptor().payment_profile(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if payment.legacy().is_some() || *payment.tx_id() != tx {
            return Err(WalletError::Artifact);
        }
        // Public-only payments carry no LegacyBundle/decryption facade. Only
        // genuine prior ND1 imports identify owned outputs at these two exact
        // native positions; an absent import never manufactures a credit.
        for (action, commitment) in payment.commitments().iter().enumerate() {
            let position = first_position
                .checked_add(action as u64)
                .ok_or(WalletError::Arithmetic)?;
            let Some(nf) = self.store.pndr_imported_nullifier_at_position(position)? else {
                continue;
            };
            let note = self.store.note_data(&nf)?.ok_or(WalletError::Note)?;
            let association = self.store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
            check_received_pndr_binding(
                context,
                &view.genesis_hash(),
                tx,
                &candidate.effects.id(),
                action,
                position,
                commitment,
                &nf,
                &note,
                &association,
            )?;
            if note.value == 0 {
                continue;
            }
            // Reconstruct ownership and the current commitment/witness every
            // call, including when a lock/spend makes the output unavailable.
            let verified_note = self.pndr_eligible_note(view, &note, &association)?;
            drop(verified_note);
            output.owned_output_count = output
                .owned_output_count
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
            if view.spend(&nf).map_err(history)?.is_none()
                && view.sealed_by(&nf).map_err(history)?.is_none()
                && self.store.lock_data(&nf)?.is_none()
            {
                output.witness_verified_output_count += 1;
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        output.included = true;
        Ok(output)
    }
    pub(crate) fn receiver_status(&mut self, id: Id) -> Result<Option<String>> {
        let Some(used) = self.store.receiver_assignment(&id)? else {
            return Ok(None);
        };
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let network = self.store.metadata()?.network;
        Ok(Some(address::encode_address(
            &network,
            &fvk.address_at(zip32::DiversifierIndex::from(used), Scope::External),
        )?))
    }
    pub(crate) fn receive_for_command(&mut self, id: Id) -> Result<String> {
        if self.store.runtime_job_record(id)?.is_some() {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let network = self.store.metadata()?.network;
        let used = self.store.receiver_for_command(id)?;
        address::encode_address(
            &network,
            &fvk.address_at(zip32::DiversifierIndex::from(used), Scope::External),
        )
    }
    pub(crate) fn receiver(&mut self) -> Result<String> {
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let network = self.store.metadata()?.network;
        let used = self.store.consume_counter(false)?;
        address::encode_address(
            &network,
            &fvk.address_at(zip32::DiversifierIndex::from(used), Scope::External),
        )
    }
    /// Actor selects at most 128 indexed candidates. Missing/corrupt state is
    /// an explicit error, and a bounded unfinished selection cannot masquerade
    /// as an empty wallet or an insufficient-balance conclusion.
    pub(crate) fn selection_pending(&self, id: &Id) -> bool {
        self.selection.contains_key(id)
    }
    pub(crate) fn select_payment(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &PaymentRequest,
    ) -> Result<SelectedIntent> {
        let context = self.check_view(view)?;
        self.select_payment_context(view, command, request, context)
    }
    fn select_payment_context(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &PaymentRequest,
        context: PaymentContext,
    ) -> Result<SelectedIntent> {
        if request.network != context.network_id {
            return Err(WalletError::Network);
        }
        if !matches!(self.command_status(&command)?, CommandStatus::Unknown) {
            return Err(WalletError::Busy);
        }
        let required = u128::from(request.amount)
            .checked_add(u128::from(context.fee))
            .ok_or(WalletError::Arithmetic)?;
        let sk = self.spending_key()?;
        let fvk = crate::retained_viewing_key(&sk);
        let receiver = request.receiver.to_raw_address_bytes();
        let continuation = self.selection.remove(&command).filter(|c| {
            c.command == command
                && c.receiver == receiver
                && c.amount == request.amount
                && c.generation == self.store.generation()
                && c.selection == view.selection_hash()
        });
        let (ids, next) = self.store.candidate_ids_seek(
            continuation.as_ref().map(|c| c.logical_cursor.as_slice()),
            SELECTION_ROWS,
        )?;
        let mut eligible_total = continuation.as_ref().map(|c| c.eligible_total).unwrap_or(0);
        let mut candidates = continuation.map(|c| c.candidates).unwrap_or_default();
        for nf in ids {
            if self.store.lock_data(&nf)?.is_some()
                || view.spend(&nf).map_err(history)?.is_some()
                || view.sealed_by(&nf).map_err(history)?.is_some()
            {
                continue;
            }
            let data = self.store.note_data(&nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            if note.value().inner() == 0 {
                continue;
            }
            let Some(position) = data.position else {
                continue;
            };
            if view.commitment(position).map_err(history)? != data.commitment {
                return Err(WalletError::Note);
            }
            let path = view.witness(position).map_err(history)?;
            if u64::from(path.position()) != position
                || path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != view.root()
            {
                return Err(WalletError::Note);
            }
            eligible_total = eligible_total
                .checked_add(u128::from(note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
            candidates.push((data, note, path));
        }
        let chosen = match choose(&candidates, required, next.is_some()) {
            Ok(chosen) => chosen,
            Err(error) => {
                if let Some(cursor) = next {
                    // Two greatest eligible values suffice to retain feasibility
                    // across bounded turns; each turn authenticates one page.
                    candidates.sort_by_key(|c| std::cmp::Reverse(c.0.value));
                    candidates.truncate(2);
                    if self.selection.len() >= 256 {
                        return Err(WalletError::Busy);
                    }
                    self.selection.insert(
                        command,
                        SelectionContinuation {
                            command,
                            receiver,
                            amount: request.amount,
                            generation: self.store.generation(),
                            selection: view.selection_hash(),
                            logical_cursor: cursor,
                            candidates,
                            eligible_total,
                        },
                    );
                    return Err(WalletError::NotSynchronized);
                }
                return if eligible_total >= required {
                    Err(WalletError::Consolidation)
                } else {
                    Err(error)
                };
            }
        };
        let mut inputs = Vec::with_capacity(chosen.len());
        let mut nullifiers = Vec::with_capacity(chosen.len());
        let mut witnesses = Vec::with_capacity(chosen.len());
        let mut total = 0u128;
        for index in chosen {
            let (data, note, path) = &candidates[index];
            total = total
                .checked_add(u128::from(note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note: *note,
                path: path.clone(),
            });
            nullifiers.push(data.nullifier);
            witnesses.push(WitnessData {
                position: path.position(),
                siblings: path.auth_path().iter().map(|n| n.to_bytes()).collect(),
            });
        }
        let change = u64::try_from(total.checked_sub(required).ok_or(WalletError::Arithmetic)?)
            .map_err(|_| WalletError::Arithmetic)?;
        Ok(SelectedIntent {
            request: IntentData {
                id: command,
                original: None,
                snapshot: CursorData {
                    height: view.height(),
                    state_hash: view.state_hash(),
                },
                anchor: view.root(),
                inputs: nullifiers,
                receiver: request.receiver.to_raw_address_bytes().to_vec(),
                amount: request.amount,
                change,
                change_index: None,
                sequence: 0,
                witnesses,
                selection_hash: view.selection_hash(),
            },
            inputs,
            context,
            expected_private_generation: self.store.generation(),
            receipt_limit: crate::wallet_store::receipt_parser_max(
                view.network_descriptor().roster(),
            )? as u64,
        })
    }
    /// Call after dropping the selected VerifiedIncremental view. The staged
    /// backend must compare request.selection_hash under the same joint lease;
    /// the draft backend separately compares its private generation here.
    pub(crate) fn reserve_selected(&mut self, selected: SelectedIntent) -> Result<ReservedSend> {
        if self.store.generation() != selected.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store
            .check_joint_selection(selected.request.selection_hash)?;
        if self
            .store
            .runtime_job_record(selected.request.id)?
            .is_some()
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        if selected.request.original.is_some() {
            let used = self.store.metadata()?.next_change;
            if selected.request.receiver
                != fvk
                    .address_at(zip32::DiversifierIndex::from(used), Scope::Internal)
                    .to_raw_address_bytes()
                    .to_vec()
            {
                return Err(WalletError::Artifact);
            }
        }
        let intent = self
            .store
            .reserve_intent_budget(selected.request, selected.receipt_limit)?;
        let outputs = outputs(&intent, &fvk)?;
        let anchor =
            Option::<Anchor>::from(Anchor::from_bytes(intent.anchor)).ok_or(WalletError::Note)?;
        Ok(ReservedSend::Proof(ProofIntent {
            request: intent,
            inputs: selected.inputs,
            outputs,
            context: selected.context,
            anchor,
        }))
    }
    /// Reconstructs exactly the retained reservation, including its original
    /// bounded witness paths and consumed change receiver. A failed worker never
    /// frees the reservation, and no fresh change counter is consumed on retry.
    pub(crate) fn retry_reserved(
        &mut self,
        view: &mut VerifiedIncremental,
        id: Id,
    ) -> Result<ProofIntent> {
        let context = self.check_view(view)?;
        self.rebuild_reserved_in_context(view, id, context)
    }
    /// Internal reconstruction after the caller's existing profile-specific
    /// observer gate. This does not select inputs, reserve, or consume counters.
    fn rebuild_reserved_in_context(
        &mut self,
        view: &mut VerifiedIncremental,
        id: Id,
        context: PaymentContext,
    ) -> Result<ProofIntent> {
        if !matches!(self.store.intent_state(&id)?, Some(IntentState::Prepared)) {
            return Err(WalletError::TerminalOperation);
        }
        let request = self.store.intent_data(&id)?;
        if !view.accepted_root(&request.anchor).map_err(history)? {
            return Err(WalletError::History);
        }
        let sk = self.spending_key()?;
        let fvk = crate::retained_viewing_key(&sk);
        let mut inputs = Vec::with_capacity(request.inputs.len());
        for (nf, witness) in request.inputs.iter().zip(&request.witnesses) {
            if view.spend(nf).map_err(history)?.is_some()
                || (request.original.is_none() && view.sealed_by(nf).map_err(history)?.is_some())
                || self.store.lock_data(nf)?.is_none_or(|lock| {
                    lock.original != request.original.unwrap_or(id)
                        || lock.current_child != request.original.map(|_| id)
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            if data.position != Some(u64::from(witness.position))
                || view
                    .commitment(u64::from(witness.position))
                    .map_err(history)?
                    != data.commitment
            {
                return Err(WalletError::Note);
            }
            let path = decode_witness(witness)?;
            if path
                .root(ExtractedNoteCommitment::from(note.commitment()))
                .to_bytes()
                != request.anchor
            {
                return Err(WalletError::Note);
            }
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note,
                path,
            });
        }
        let outputs = outputs(&request, &fvk)?;
        let anchor =
            Option::<Anchor>::from(Anchor::from_bytes(request.anchor)).ok_or(WalletError::Note)?;
        Ok(ProofIntent {
            request,
            inputs,
            outputs,
            context,
            anchor,
        })
    }
    /// Read/recheck phase. It consumes the opaque worker result and returns a
    /// private actor-only completion object; durable publication follows after
    /// dropping the immutable observer view before mutable joint selection.
    pub(crate) fn check_proof(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        result: ProofResult,
    ) -> Result<CheckedProof> {
        let context = self.check_view(view)?;
        let intent = self.store.intent_data(&result.intent)?;
        if context != result.context
            || result.snapshot != intent.snapshot
            || result.anchor != intent.anchor
            || result.inputs != intent.inputs
        {
            return Err(WalletError::Artifact);
        }
        let payment = verify_payment(crypto, view, &context, &result.bytes)?;
        if (payment.kind() == PaymentKind::Recovery) != intent.original.is_some()
            || *payment.anchor() != intent.anchor
            || intent
                .inputs
                .iter()
                .any(|nf| !payment.nullifiers().contains(nf))
        {
            return Err(WalletError::Note);
        }
        if let Some(original) = intent.original {
            if view.applied(&original).map_err(history)?.is_some()
                || !view.network_descriptor().recovery_v2_enabled()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || (intent.original.is_none() && view.sealed_by(nf).map_err(history)?.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let lock = self
                .store
                .lock_data(nf)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != intent.original.unwrap_or(intent.id)
                || lock.current_child != intent.original.map(|_| intent.id)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::Note)?;
            if view.commitment(position).map_err(history)? != data.commitment {
                return Err(WalletError::Note);
            }
            let path = view.witness(position).map_err(history)?;
            if path
                .root(ExtractedNoteCommitment::from(note.commitment()))
                .to_bytes()
                != view.root()
            {
                return Err(WalletError::Note);
            }
        }
        if view.applied(payment.tx_id()).map_err(history)?.is_some() {
            return Err(WalletError::TerminalOperation);
        }
        Ok(CheckedProof {
            intent: intent.id,
            tx: *payment.tx_id(),
            scope: *payment.nullifiers(),
            bytes: result.bytes,
            expected_private_generation: self.store.generation(),
            selection_hash: view.selection_hash(),
        })
    }
    pub(crate) fn publish_checked(&mut self, proof: CheckedProof) -> Result<Submission> {
        if self.store.generation() != proof.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        // Integration backend compares the opaque object's expected selection
        // before staging/selecting; no root hash is accepted from a caller API.
        self.store.check_joint_selection(proof.selection_hash)?;
        self.store
            .finish_intent(proof.intent, proof.tx, &proof.bytes, proof.scope)?;
        Ok(Submission {
            tx: proof.tx,
            bytes: proof.bytes.to_vec(),
        })
    }
    /// Only independently replayed monetary inclusion can produce this opaque
    /// retirement object; cached receipt/status data cannot unlock real inputs.
    pub(crate) fn inspect_inclusion(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        tx: Id,
    ) -> Result<CheckedInclusion> {
        let context = self.check_view(view)?;
        let operation = self
            .store
            .operation(&tx)?
            .ok_or(WalletError::UnknownOperation)?;
        if view.applied(&tx).map_err(history)?.is_none() {
            return Err(WalletError::NotSynchronized);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != tx
            || *payment.nullifiers() != operation.candidate_scope
            || (payment.kind() == PaymentKind::Recovery) != operation.original.is_some()
        {
            return Err(WalletError::Artifact);
        }
        for nf in &operation.owned_real_inputs {
            if view.spend(nf).map_err(history)? != Some(tx) {
                return Err(WalletError::History);
            }
        }
        let consumed = if let Some(original) = operation.original {
            if view.applied(&original).map_err(history)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let parent = self
                .store
                .operation(&original)?
                .ok_or(WalletError::Artifact)?;
            for nf in &parent.owned_real_inputs {
                if view.spend(nf).map_err(history)?.is_none() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            parent.owned_real_inputs
        } else {
            operation.owned_real_inputs
        };
        let late_child = if operation.original.is_none() {
            if let Some(child) = self.store.live_child(&tx)? {
                let child_record = self.store.operation(&child)?.ok_or(WalletError::Artifact)?;
                if child_record.original != Some(tx)
                    || view.applied(&child).map_err(history)?.is_some()
                {
                    return Err(WalletError::History);
                }
                let nf = *child_record
                    .owned_real_inputs
                    .first()
                    .ok_or(WalletError::Artifact)?;
                if view.spend(&nf).map_err(history)? != Some(tx) {
                    return Err(WalletError::History);
                }
                let (height, _) = view
                    .applied(&tx)
                    .map_err(history)?
                    .ok_or(WalletError::History)?;
                Some(ChildInvalidationData {
                    child,
                    nullifier: nf,
                    spending_tx: tx,
                    height,
                    state_hash: view.state_hash_at(height).map_err(history)?,
                })
            } else {
                None
            }
        } else {
            None
        };
        Ok(CheckedInclusion {
            tx,
            original: operation.original,
            consumed,
            late_child,
            selection_hash: view.selection_hash(),
            expected_private_generation: self.store.generation(),
        })
    }
    fn inspect_completed_inclusion(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut cec_abci::incremental::CompletedReplay,
        tx: Id,
    ) -> Result<CheckedInclusion> {
        let context = completed_context(view);
        let operation = self
            .store
            .scan_operation(&tx)?
            .ok_or(WalletError::UnknownOperation)?;
        if view.applied(&tx).map_err(history)?.is_none() {
            return Err(WalletError::NotSynchronized);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.store.stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = verify_completed_payment(crypto, view, &context, &bytes)?;
        if *payment.tx_id() != tx
            || *payment.nullifiers() != operation.candidate_scope
            || (payment.kind() == PaymentKind::Recovery) != operation.original.is_some()
        {
            return Err(WalletError::Artifact);
        }
        for nf in &operation.owned_real_inputs {
            if view.spend(nf).map_err(history)? != Some(tx) {
                return Err(WalletError::History);
            }
        }
        let consumed = if let Some(original) = operation.original {
            if view.applied(&original).map_err(history)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let parent = self
                .store
                .scan_operation(&original)?
                .ok_or(WalletError::Artifact)?;
            for nf in &parent.owned_real_inputs {
                if view.spend(nf).map_err(history)?.is_none() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            parent.owned_real_inputs
        } else {
            operation.owned_real_inputs
        };
        let late_child = if operation.original.is_none() {
            if let Some(child) = self.store.scan_live_child(&tx)? {
                let child_record = self
                    .store
                    .scan_operation(&child)?
                    .ok_or(WalletError::Artifact)?;
                if child_record.original != Some(tx)
                    || view.applied(&child).map_err(history)?.is_some()
                {
                    return Err(WalletError::History);
                }
                let nf = *child_record
                    .owned_real_inputs
                    .first()
                    .ok_or(WalletError::Artifact)?;
                if view.spend(&nf).map_err(history)? != Some(tx) {
                    return Err(WalletError::History);
                }
                let (height, _) = view
                    .applied(&tx)
                    .map_err(history)?
                    .ok_or(WalletError::History)?;
                Some(ChildInvalidationData {
                    child,
                    nullifier: nf,
                    spending_tx: tx,
                    height,
                    state_hash: view.state_hash_at(height).map_err(history)?,
                })
            } else {
                None
            }
        } else {
            None
        };
        Ok(CheckedInclusion {
            tx,
            original: operation.original,
            consumed,
            late_child,
            selection_hash: view.source_selection_hash(),
            expected_private_generation: self.store.generation(),
        })
    }
    pub(crate) fn apply_inclusion(&mut self, inclusion: CheckedInclusion) -> Result<bool> {
        if self.store.generation() != inclusion.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(inclusion.selection_hash)?;
        self.store.retire_included(
            inclusion.tx,
            inclusion.original,
            &inclusion.consumed,
            inclusion.late_child.as_ref(),
        )
    }

    pub(crate) fn history(
        &mut self,
        kind: crate::wallet_store::HistoryKind,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<crate::wallet_store::HistoryPage> {
        self.store.history(kind, cursor, limit)
    }
    // Call-local seed and spending key are dropped before the scan is returned.
    // FVK is scan-local only and deliberately has no serialization/debug path.
    fn scan_viewing_key(&mut self) -> Result<FullViewingKey> {
        let sk = self.spending_key()?;
        #[cfg(test)]
        let (metadata_ns, zip32_ns) = SPENDING_KEY_PROBE.with(|v| v.get());
        #[cfg(test)]
        let started = std::time::Instant::now();
        let fvk = crate::retained_viewing_key(&sk);
        #[cfg(test)]
        SCAN_FVK_PROBE.with(|v| {
            let mut p = v.get();
            p.calls += 1;
            p.metadata_seed_ns += metadata_ns;
            p.zip32_ns += zip32_ns;
            p.fvk_ns += started.elapsed().as_nanos() as u64;
            v.set(p);
        });
        Ok(fvk)
    }
    fn spending_key(&mut self) -> Result<SpendingKey> {
        #[cfg(not(test))]
        {
            SpendingKey::from_zip32_seed(
                self.store.seed_copy()?.as_ref(),
                1,
                zip32::AccountId::ZERO,
            )
            .map_err(|_| WalletError::Artifact)
        }
        #[cfg(test)]
        {
            let started = std::time::Instant::now();
            let seed = self.store.seed_copy()?;
            let metadata_ns = started.elapsed().as_nanos() as u64;
            let started = std::time::Instant::now();
            #[cfg(feature = "pndr-recovery-candidate")]
            crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::RetainedZip32);
            let sk = SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
                .map_err(|_| WalletError::Artifact);
            let zip32_ns = started.elapsed().as_nanos() as u64;
            drop(seed);
            SPENDING_KEY_PROBE.with(|v| v.set((metadata_ns, zip32_ns)));
            sk
        }
    }
    fn check_view(&mut self, view: &mut VerifiedIncremental) -> Result<PaymentContext> {
        let context = self.check_observer(view)?;
        let metadata = self.store.metadata()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(context)
    }
    fn check_observer(&mut self, view: &mut VerifiedIncremental) -> Result<PaymentContext> {
        self.store.check_joint_selection(view.selection_hash())?;
        let metadata = self.store.metadata()?;
        crate::require_active_profile(&metadata.profile)?;
        let binding = metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        let context = view.context();
        let descriptor = view.network_descriptor();
        if metadata.network != context.network
            || metadata.profile != context.profile
            || binding.config != context.config
            || binding.genesis != view.genesis_hash()
            || binding.fee != descriptor.fee()
            || metadata.recovery_v2 != descriptor.recovery_v2_enabled()
        {
            return Err(WalletError::Network);
        }
        for floor in [&metadata.observed_floor, &metadata.private_floor]
            .into_iter()
            .flatten()
        {
            if floor.height > view.height()
                || view.state_hash_at(floor.height).map_err(history)? != floor.state_hash
            {
                return Err(WalletError::History);
            }
        }
        Ok(PaymentContext {
            network_id: context.network,
            config_hash: context.config,
            profile_id: context.profile,
            fee: binding.fee,
        })
    }
}
pub(crate) struct CheckedInclusion {
    tx: Id,
    original: Option<Id>,
    consumed: Vec<Id>,
    late_child: Option<ChildInvalidationData>,
    selection_hash: Id,
    expected_private_generation: u64,
}
/// Neither its fields nor a bytes/root constructor are exposed to runtime IPC.
pub(crate) struct CheckedProof {
    intent: Id,
    tx: Id,
    scope: [Id; 2],
    bytes: Zeroizing<Vec<u8>>,
    expected_private_generation: u64,
    selection_hash: Id,
}
fn history<E>(_: E) -> WalletError {
    WalletError::History
}
pub(crate) fn reconstruct(data: &NoteData, fvk: &FullViewingKey) -> Result<Note> {
    if data.action > 1 || data.note_version != 3 {
        return Err(WalletError::Note);
    }
    let recipient_raw: [u8; 43] = data
        .recipient
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Note)?;
    let recipient = Option::<cec_crypto::Address>::from(
        cec_crypto::Address::from_raw_address_bytes(&recipient_raw),
    )
    .ok_or(WalletError::Note)?;
    let scope = fvk.scope_for_address(&recipient).ok_or(WalletError::Note)?;
    if (scope == Scope::Internal) != data.internal {
        return Err(WalletError::Note);
    }
    let rho = Option::<Rho>::from(Rho::from_bytes(&data.rho)).ok_or(WalletError::Note)?;
    let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes(data.rseed, &rho))
        .ok_or(WalletError::Note)?;
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(data.value),
        rho,
        seed,
        NoteVersion::V3,
    ))
    .ok_or(WalletError::Note)?;
    if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != data.commitment
        || note.nullifier(fvk).to_bytes() != data.nullifier
    {
        return Err(WalletError::Note);
    }
    Ok(note)
}
fn outputs(intent: &IntentData, fvk: &FullViewingKey) -> Result<Vec<PaymentOutput>> {
    let raw: [u8; 43] = intent
        .receiver
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Request)?;
    let receiver =
        Option::<cec_crypto::Address>::from(cec_crypto::Address::from_raw_address_bytes(&raw))
            .ok_or(WalletError::Request)?;
    let mut outputs = vec![PaymentOutput::new(receiver, intent.amount)];
    if intent.change > 0 {
        let used = intent.change_index.ok_or(WalletError::Artifact)?;
        outputs.push(PaymentOutput::new(
            fvk.address_at(zip32::DiversifierIndex::from(used), Scope::Internal),
            intent.change,
        ));
    } else if intent.change_index.is_some() {
        return Err(WalletError::Artifact);
    }
    Ok(outputs)
}
fn decode_witness(data: &WitnessData) -> Result<MerklePath> {
    if data.siblings.len() != 32 {
        return Err(WalletError::Artifact);
    }
    let mut siblings = Vec::with_capacity(32);
    for raw in &data.siblings {
        siblings.push(
            Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(raw))
                .ok_or(WalletError::Note)?,
        );
    }
    let siblings: [MerkleHashOrchard; 32] =
        siblings.try_into().map_err(|_| WalletError::Artifact)?;
    Ok(MerklePath::from_parts(data.position, siblings))
}
fn choose(
    candidates: &[(NoteData, Note, MerklePath)],
    required: u128,
    more: bool,
) -> Result<Vec<usize>> {
    let mut best = None;
    for (i, (_, note, _)) in candidates.iter().enumerate() {
        let first = u128::from(note.value().inner());
        if first >= required
            && first - required <= u128::from(u64::MAX)
            && best.as_ref().is_none_or(|(sum, _)| first < *sum)
        {
            best = Some((first, vec![i]));
        }
        for (j, (_, note, _)) in candidates.iter().enumerate().skip(i + 1) {
            let sum = first + u128::from(note.value().inner());
            if sum >= required
                && sum - required <= u128::from(u64::MAX)
                && best.as_ref().is_none_or(|(old, _)| sum < *old)
            {
                best = Some((sum, vec![i, j]));
            }
        }
    }
    if let Some((_, indices)) = best {
        return Ok(indices);
    }
    if more {
        return Err(WalletError::NotSynchronized);
    }
    if candidates
        .iter()
        .map(|(_, n, _)| u128::from(n.value().inner()))
        .sum::<u128>()
        >= required
    {
        Err(WalletError::Consolidation)
    } else {
        Err(WalletError::Insufficient)
    }
}
#[cfg(feature = "pndr-note-import-candidate")]
fn check_received_pndr_binding(
    context: &PaymentContext,
    genesis: &Id,
    tx: Id,
    eid: &Id,
    action: usize,
    position: u64,
    commitment: &Id,
    nf: &Id,
    note: &NoteData,
    association: &crate::wallet_store::pndr_import::ImportAssociation,
) -> Result<()> {
    if association.network != context.network_id
        || association.genesis != *genesis
        || association.profile != context.profile_id
        || association.tid != tx
        || association.eid != *eid
        || association.action as usize != action
        || association.position != position
        || association.commitment != *commitment
        || association.nullifier != *nf
        || note.origin != tx
        || note.action as usize != action
        || note.position != Some(position)
        || note.commitment != *commitment
        || note.nullifier != *nf
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

fn verify_payment(
    crypto: &NativeCrypto,
    view: &mut VerifiedIncremental,
    context: &PaymentContext,
    bytes: &[u8],
) -> Result<VerifiedPayment> {
    let root = cec_crypto::unverified_anchor_hint(bytes, context)
        .map_err(|_| WalletError::Artifact)?
        .root();
    let present = view.accepted_root(&root).map_err(history)?;
    struct Root {
        id: Id,
        present: bool,
    }
    impl RootMembership for Root {
        fn contains_root(&self, root: &Id) -> bool {
            self.present && *root == self.id
        }
    }
    crypto
        .verify_payment(bytes, context, &Root { id: root, present })
        .map_err(|_| WalletError::Crypto)
}

struct SelectedRoot(Id);
impl RootMembership for SelectedRoot {
    fn contains_root(&self, root: &Id) -> bool {
        *root == self.0
    }
}
fn completed_context(completed: &cec_abci::incremental::CompletedReplay) -> PaymentContext {
    let context = completed.context();
    PaymentContext {
        network_id: context.network,
        config_hash: context.config,
        profile_id: context.profile,
        fee: completed.network_descriptor().fee(),
    }
}
fn verify_completed_payment(
    crypto: &NativeCrypto,
    completed: &mut cec_abci::incremental::CompletedReplay,
    context: &PaymentContext,
    bytes: &[u8],
) -> Result<VerifiedPayment> {
    let anchor = cec_crypto::unverified_anchor_hint(bytes, context)
        .map_err(|_| WalletError::Artifact)?
        .root();
    if !completed.accepted_root(&anchor).map_err(history)? {
        return Err(WalletError::History);
    }
    crypto
        .verify_payment(bytes, context, &SelectedRoot(anchor))
        .map_err(|_| WalletError::Crypto)
}
fn received_data(
    origin: Id,
    commitments: &[Id; 2],
    received: cec_crypto::ReceivedNote,
    fvk: &FullViewingKey,
    scope: Scope,
    first: Option<u64>,
) -> Result<NoteData> {
    let commitment = ExtractedNoteCommitment::from(received.note.commitment()).to_bytes();
    if received.action_index >= 2
        || commitments[received.action_index] != commitment
        || received.note.recipient() != received.address
        || fvk.scope_for_address(&received.address) != Some(scope)
        || received.note.version() != NoteVersion::V3
    {
        return Err(WalletError::Note);
    }
    Ok(NoteData {
        origin,
        action: received.action_index as u8,
        nullifier: received.note.nullifier(fvk).to_bytes(),
        commitment,
        recipient: received.address.to_raw_address_bytes().to_vec(),
        value: received.note.value().inner(),
        rho: received.note.rho().to_bytes(),
        rseed: *received.note.rseed().as_bytes(),
        note_version: 3,
        internal: scope == Scope::Internal,
        position: first
            .map(|p| {
                p.checked_add(received.action_index as u64)
                    .ok_or(WalletError::Arithmetic)
            })
            .transpose()?,
    })
}
fn payment_notes(
    payment: &VerifiedPayment,
    fvk: &FullViewingKey,
    first: Option<u64>,
) -> Result<Vec<NoteData>> {
    let mut notes = Vec::with_capacity(4);
    for scope in [Scope::External, Scope::Internal] {
        for received in payment.trial_decrypt(&fvk.to_ivk(scope)) {
            let data = received_data(
                *payment.tx_id(),
                payment.commitments(),
                received,
                fvk,
                scope,
                first,
            )?;
            if notes
                .iter()
                .any(|old: &NoteData| old.nullifier == data.nullifier)
            {
                return Err(WalletError::Note);
            }
            notes.push(data);
        }
    }
    Ok(notes)
}

/// Match selector conservation without narrowing the sum of two u64 notes.
fn prepared_value_conserved(values: &[u64], amount: u64, change: u64, fee: u64) -> bool {
    !values.is_empty()
        && values.len() <= 2
        && !values.contains(&0)
        && amount > 0
        && values.iter().map(|value| u128::from(*value)).sum::<u128>()
            == u128::from(amount) + u128::from(change) + u128::from(fee)
}
#[cfg(test)]
mod terminal_conservation_tests {
    use super::prepared_value_conserved;
    #[test]
    fn selector_sized_two_note_totals_are_not_narrowed_to_u64() {
        assert!(prepared_value_conserved(&[u64::MAX, 1], u64::MAX, 0, 1));
        assert!(prepared_value_conserved(
            &[u64::MAX, u64::MAX],
            u64::MAX,
            u64::MAX - 1,
            1
        ));
        assert!(!prepared_value_conserved(
            &[u64::MAX, u64::MAX],
            u64::MAX,
            u64::MAX - 1,
            2
        ));
        assert!(!prepared_value_conserved(&[0, 100], 99, 0, 1));
    }
}

#[cfg(test)]
#[path = "runtime_v2_disposition_tests.rs"]
mod dispositions;

#[cfg(all(test, feature = "pndr-note-import-candidate"))]
mod received_pndr_binding_tests {
    use super::*;
    use crate::wallet_store::pndr_import::ImportAssociation;
    #[test]
    fn imported_public_output_requires_exact_context_position_and_native_identity() {
        // Binding DATA only; eligibility still requires genuine profile proof,
        // owned-note reconstruction, witness and current spend/lock checks.
        let context = PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
            fee: 1,
        };
        let genesis = [4; 32];
        let tx = [5; 32];
        let nf = [6; 32];
        let commitment = [7; 32];
        let eid = [10; 32];
        let note = NoteData {
            origin: tx,
            action: 1,
            nullifier: nf,
            commitment,
            recipient: vec![0; 43],
            value: 500,
            rho: [8; 32],
            rseed: [9; 32],
            note_version: 3,
            internal: false,
            position: Some(11),
        };
        let association = ImportAssociation {
            network: context.network_id,
            genesis,
            profile: context.profile_id,
            eid,
            tid: tx,
            action: 1,
            commitment,
            nullifier: nf,
            position: 11,
            accepted_height: 5,
            accepted_state: [11; 32],
            memo: vec![],
        };
        assert!(
            check_received_pndr_binding(
                &context,
                &genesis,
                tx,
                &eid,
                1,
                11,
                &commitment,
                &nf,
                &note,
                &association
            )
            .is_ok()
        );
        let mut changed = vec![association.clone(); 9];
        changed[0].network = [20; 32];
        changed[1].genesis = [20; 32];
        changed[2].profile = [20; 32];
        changed[3].tid = [20; 32];
        changed[4].action = 0;
        changed[5].position = 12;
        changed[6].commitment = [20; 32];
        changed[7].nullifier = [20; 32];
        changed[8].eid = [20; 32];
        for wrong in changed {
            assert!(matches!(
                check_received_pndr_binding(
                    &context,
                    &genesis,
                    tx,
                    &eid,
                    1,
                    11,
                    &commitment,
                    &nf,
                    &note,
                    &wrong
                ),
                Err(WalletError::Note)
            ));
        }
        let mut changed = vec![note.clone(); 5];
        changed[0].origin = [20; 32];
        changed[1].action = 0;
        changed[2].position = Some(12);
        changed[3].commitment = [20; 32];
        changed[4].nullifier = [20; 32];
        for wrong in changed {
            assert!(matches!(
                check_received_pndr_binding(
                    &context,
                    &genesis,
                    tx,
                    &eid,
                    1,
                    11,
                    &commitment,
                    &nf,
                    &wrong,
                    &association
                ),
                Err(WalletError::Note)
            ));
        }
    }
}
