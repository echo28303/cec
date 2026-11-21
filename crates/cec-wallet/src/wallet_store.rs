//! Current wallet-private domain storage. These DTOs retain data; none is a
//! verified replay, authenticated finality or note-spendability capability.
//! The owning Wallet must validate genuine payments/receipts/notes before use.
#[cfg(feature = "pndr-send-candidate")]
#[path = "dpos_owner_store.rs"]
pub(crate) mod dpos_owner_store;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_recovered_start.rs"]
pub(crate) mod pndr_recovered_start;
#[cfg(feature = "pndr-recovery-candidate")]
#[path = "pndr_recovery.rs"]
pub(crate) mod pndr_recovery;
#[cfg(feature = "pndr-send-candidate")]
#[path = "swap_offer_store.rs"]
pub(crate) mod swap_offer_store;
#[cfg(feature = "pndr-send-candidate")]
#[path = "swap_owner_store.rs"]
pub(crate) mod swap_owner_store;
use crate::{
    Result, WalletError,
    indexed_store::{self, CurrentIndexKey, Cursor, IndexedStore, Work},
};
use cec_abci::{incremental::CompletedReplay, joint_head::OpenedJointHead};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

type Id = [u8; 32];
pub(crate) const DOMAIN: &str = "cec-private-wallet-nam-v4";
const CHUNK: usize = 128 * 1024;
const MAX_BLOB: u64 = 64 * 1024 * 1024;
const MAX_BATCH_WRITES: usize = 64;
const OP_SEQUENCE: &[u8] = b"p/op-seq/";
const RECEIPT_SEQUENCE: &[u8] = b"p/receipt-seq/";
const EVENT_SEQUENCE: &[u8] = b"p/event/";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingData {
    pub config: Id,
    pub genesis: Id,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub ordinary_active: u16,
}
impl Admission {
    fn validate(&self) -> Result<()> {
        if self.ordinary_active == 0 || self.ordinary_active > 4096 {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
}

/// A persisted history floor, explicitly not a native continuation capability.
/// Logical completion credit, not physical disk allocation. A bounded COW write
/// uses at most 2*32+1 pages; each fanout32 page with <=128B keys encodes below
/// 64KiB (JSON byte arrays included), plus <=64KiB age overhead. Records allow
/// 4x JSON expansion of MAX_VALUE and an additional96KiB envelope/age margin.
/// Each phase includes a full64-write domain batch and bounded blob commits.
const CREDIT_ROW_OBJECT: u64 = 65 * 128 * 1024 + 4 * indexed_store::MAX_VALUE as u64 + 96 * 1024;
const CREDIT_MANIFEST_OBJECT: u64 = 512 * 1024;
// Three protected metadata objects at <=1MiB each, <=4KiB selector,
// temporary publication and filesystem-block rounding. No huge preallocation.
const CREDIT_HEAD_COMMIT: u64 = 4 * 1024 * 1024;
const CREDIT_PHASES: usize = 4;
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionBudget {
    pub object_remaining: u64,
    pub head_remaining: u64,
    pub object_assigned_highwater: u64,
    pub head_assigned_highwater: u64,
    pub object_consumed_highwater: u64,
    pub head_consumed_highwater: u64,
    pub ordinary_open: u16,
    pub emergency_object_highwater: u64,
    pub emergency_head_highwater: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionCredit {
    id: Id,
    objects: [u64; CREDIT_PHASES],
    heads: [u64; CREDIT_PHASES],
    done: u8,
}
fn protected_space(metadata: &Metadata) -> Result<(u64, u64)> {
    let emergency = completion_credit([0; 32], MAX_BLOB)?;
    Ok((
        metadata
            .completion
            .object_remaining
            .checked_add(credit_sum(&emergency.objects, 0)?)
            .and_then(|n| n.checked_add(CREDIT_ROW_OBJECT * MAX_BATCH_WRITES as u64))
            .ok_or(WalletError::Arithmetic)?,
        metadata
            .completion
            .head_remaining
            .checked_add(credit_sum(&emergency.heads, 0)?)
            .and_then(|n| n.checked_add(CREDIT_HEAD_COMMIT))
            .ok_or(WalletError::Arithmetic)?,
    ))
}
/// Validated numeric DATA for owner maintenance workers, never financial
/// authority. Input must be the engine's authenticated encrypted metadata.
pub(crate) fn maintenance_space_requirement(raw: &[u8]) -> Result<u64> {
    if raw.len() > indexed_store::MAX_METADATA {
        return Err(WalletError::Limit);
    }
    let metadata: Metadata = decode(raw)?;
    metadata.validate()?;
    let (objects, heads) = protected_space(&metadata)?;
    objects.checked_add(heads).ok_or(WalletError::Arithmetic)
}
fn completion_credit(id: Id, receipt_limit: u64) -> Result<CompletionCredit> {
    if receipt_limit == 0 || receipt_limit > MAX_BLOB {
        return Err(WalletError::Limit);
    }
    let phase = |length: u64| -> Result<(u64, u64)> {
        let chunks = length.div_ceil(CHUNK as u64);
        let writes = chunks
            .checked_add(1 + MAX_BATCH_WRITES as u64)
            .ok_or(WalletError::Arithmetic)?;
        let commits = chunks.checked_add(2).ok_or(WalletError::Arithmetic)?;
        Ok((
            writes
                .checked_mul(CREDIT_ROW_OBJECT)
                .and_then(|v| {
                    commits
                        .checked_mul(CREDIT_MANIFEST_OBJECT)
                        .and_then(|m| v.checked_add(m))
                })
                .ok_or(WalletError::Arithmetic)?,
            commits
                .checked_mul(CREDIT_HEAD_COMMIT)
                .ok_or(WalletError::Arithmetic)?,
        ))
    };
    let proof = phase(cec_nam::operation::MAX_CANDIDATE as u64)?;
    let receipt = phase(receipt_limit)?;
    let terminal = phase(1)?;
    Ok(CompletionCredit {
        id,
        objects: [proof.0, receipt.0, terminal.0, receipt.0],
        heads: [proof.1, receipt.1, terminal.1, receipt.1],
        done: 0,
    })
}
fn credit_sum(values: &[u64; CREDIT_PHASES], done: u8) -> Result<u64> {
    values
        .iter()
        .enumerate()
        .filter(|(i, _)| done & (1 << i) == 0)
        .try_fold(0u64, |sum, (_, v)| {
            sum.checked_add(*v).ok_or(WalletError::Arithmetic)
        })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorData {
    pub height: u64,
    pub state_hash: Id,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    schema: String,
    seed: [u8; 32],
    pub network: Id,
    pub profile: Id,
    pub binding: Option<BindingData>,
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    pub contradiction: Option<Id>,
    pub observed_floor: Option<CursorData>,
    pub private_floor: Option<CursorData>,
    pub operation_count: u64,
    pub receipt_count: u64,
    pub event_count: u64,
    pub intent_count: u64,
    pub public_scan_count: u64,
    pub active_ordinary: u16,
    pub admission: Admission,
    pub completion: CompletionBudget,
}
impl Drop for Metadata {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}
impl Metadata {
    fn validate(&self) -> Result<()> {
        self.admission.validate()?;
        if self.schema != DOMAIN
            || self
                .completion
                .object_assigned_highwater
                .checked_sub(self.completion.object_consumed_highwater)
                != Some(self.completion.object_remaining)
            || self
                .completion
                .head_assigned_highwater
                .checked_sub(self.completion.head_consumed_highwater)
                != Some(self.completion.head_remaining)
            || self.completion.ordinary_open != self.active_ordinary
            || self.active_ordinary > self.admission.ordinary_active
            || self.contradiction_guard != self.contradiction.is_some()
            || self.private_floor.as_ref().is_some_and(|private| {
                self.observed_floor.as_ref().is_none_or(|public| {
                    private.height > public.height
                        || (private.height == public.height
                            && private.state_hash != public.state_hash)
                })
            })
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub id: Id,
    pub length: u64,
    pub chunks: u32,
    pub digest: Id,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PaymentPositionData {
    pub global_index: u64,
    pub height: u64,
    pub index: u32,
    pub first_position: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub tx: Id,
    pub bytes: BlobRef,
    pub owned_real_inputs: Vec<Id>,
    pub candidate_scope: Vec<Id>,
    pub sequence: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRecord {
    pub tx: Id,
    pub bytes: BlobRef,
    pub candidate_scope: Vec<Id>,
    pub sequence: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurrentState {
    Pending,
    Final,
    Conflicted,
    Guarded,
    Checkpointed,
    ConditionalRetired,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateData {
    pub state: CurrentState,
    pub latest_event: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockData {
    pub original: Id,
}

/// Retained private DATA describing native winners of every owned real input.
/// This is not a certificate, replay capability, or permission to spend.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnedSpendData {
    pub nullifier: Id,
    pub spending_tx: Id,
    pub height: u64,
    pub state_hash: Id,
}

/// Authenticated target terminal observation; never a refund or an appended note.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConditionalRetirementData {
    pub target: Id,
    pub included_height: Option<u64>,
    pub invalidating_winner: Option<Id>,
    pub observed_height: u64,
    pub observed_state: Id,
}

/// Current NAM note DATA retained in the same encrypted wallet index. Neither
/// this row nor its delivery provenance confers eligibility; the owner checks
/// its opening, ownership and current authenticated history before selection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamNoteData {
    pub origin: Id,
    pub output_index: u16,
    pub nullifier: Id,
    pub commitment: Id,
    pub opening: Vec<u8>,
    pub internal: bool,
    pub position: u64,
}
impl NamNoteData {
    pub fn opening(&self) -> Result<cec_nam::note::Opening> {
        let opening =
            cec_nam::note::Opening::decode(&self.opening).map_err(|_| WalletError::Note)?;
        if opening.commitment().map_err(|_| WalletError::Note)?.bytes() != self.commitment {
            return Err(WalletError::Note);
        }
        Ok(opening)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", deny_unknown_fields)]
pub enum EventData {
    Operation { tx: Id },
    Receipt { tx: Id },
    State { tx: Id, state: CurrentState },
    Note { nullifier: Id },
    Contradiction { receipt: Id },
    Intent { intent: Id },
    IntentProved { intent: Id, tx: Id },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRecord {
    pub sequence: u64,
    pub data: EventData,
}
#[derive(Clone, Copy)]
pub enum HistoryKind {
    Operations,
    Receipts,
    Events,
}
pub enum HistoryItem {
    Operation(OperationRecord),
    Receipt(ReceiptRecord),
    Event(EventRecord),
}
pub struct HistoryPage {
    pub items: Vec<HistoryItem>,
    pub next: Option<Cursor>,
}

/// Private durable proof request data. It is neither a submission nor an
/// eligibility assertion. Only WalletV2 constructs it after genuine checks.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IntentData {
    pub id: Id,
    pub snapshot: CursorData,
    pub anchor: Id,
    pub inputs: Vec<Id>,
    pub receiver: Vec<u8>,
    pub sequence: u64,
    pub witnesses: Vec<WitnessData>,
    pub selection_hash: Id,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WitnessData {
    pub position: u32,
    pub siblings: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum IntentState {
    Prepared,
    Proved { tx: Id },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<T> {
    schema: String,
    data: T,
}
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_contact_store.rs"]
pub(crate) mod pndr_contact_store;
#[cfg(feature = "pndr-note-import-candidate")]
#[path = "pndr_import_store.rs"]
pub(crate) mod pndr_import;
#[path = "pndr_import_init_store.rs"]
mod pndr_import_init_store;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_send_store.rs"]
pub(crate) mod pndr_send_store;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_workflow_store.rs"]
pub(crate) mod pndr_workflow_store;

struct Batch {
    metadata: Metadata,
    retained: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    current: Vec<(CurrentIndexKey, Zeroizing<Vec<u8>>)>,
    removed: Vec<CurrentIndexKey>,
}
impl Batch {
    fn retained<T: Serialize>(&mut self, key: Vec<u8>, value: &T) -> Result<()> {
        self.bound()?;
        if self.retained.iter().any(|(existing, _)| existing == &key) {
            return Err(WalletError::Artifact);
        }
        self.retained.push((key, encode(value)?));
        Ok(())
    }
    fn current<T: Serialize>(&mut self, key: CurrentIndexKey, value: &T) -> Result<()> {
        self.bound()?;
        self.current.push((key, encode(value)?));
        Ok(())
    }
    fn bound(&self) -> Result<()> {
        if self.retained.len() + self.current.len() + self.removed.len() >= MAX_BATCH_WRITES {
            Err(WalletError::Limit)
        } else {
            Ok(())
        }
    }
    fn event(&mut self, data: EventData) -> Result<u64> {
        let sequence = self
            .metadata
            .event_count
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.retained(
            sequence_key(EVENT_SEQUENCE, sequence),
            &EventRecord { sequence, data },
        )?;
        self.metadata.event_count = sequence;
        Ok(sequence)
    }
}

pub struct WalletStore {
    engine: IndexedStore,
    metadata: Metadata,
    committed_metadata: Option<Metadata>,
    /// Complete private DPoS audit for this immutable owning generation only.
    /// Never serialized, restored, or reused across a different wallet handle.
    #[cfg(feature = "pndr-send-candidate")]
    dpos_owner_checked_generation: Option<u64>,
    committed_generation: u64,
    #[cfg(test)]
    final_operation_failure: Option<(Id, indexed_store::Failpoint, Option<std::fs::File>)>,
    #[cfg(test)]
    intent_reservation_failure: Option<(Id, indexed_store::Failpoint)>,
}
impl WalletStore {
    #[cfg(all(test, feature = "pndr-recovery-candidate"))]
    pub(crate) fn supplied_reconstruction_regression(&mut self, root: &Path) -> Result<()> {
        crate::indexed_store::pndr_native::supplied_reconstruction_regression(
            &mut self.engine,
            root,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_unsupported_archive_descriptors(&self, archive: &[u8]) {
        indexed_store::tests::unsupported_archive_descriptors_refuse_before_body(
            &self.engine,
            archive,
        );
    }

    #[cfg(test)]
    pub(crate) fn fail_once(&mut self, point: indexed_store::Failpoint) {
        self.engine.fail_once(point);
    }
    /// Arm process death only at the final selected reservation for this exact
    /// intent. Earlier scheduler/backing commits cannot consume this hook.
    #[cfg(test)]
    pub(crate) fn fail_next_intent_reservation(
        &mut self,
        intent: Id,
        point: indexed_store::Failpoint,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        self.engine
            .joint_head()?
            .private_selection()
            .map_err(|_| WalletError::JournalRollback)?;
        if point != indexed_store::Failpoint::KillHeadDurable
            || self.engine.coherent_update_pending()
            || self.intent_reservation_failure.is_some()
            || self.final_operation_failure.is_some()
            || self.engine.read(&key(b"p/intent/", &intent))?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        self.intent_reservation_failure = Some((intent, point));
        Ok(())
    }
    /// Qualification DATA configuration only. Real selected metadata commits
    /// under the existing joint lease; production builds expose no such knob.
    #[cfg(test)]
    pub(crate) fn configure_small_admission_for_test(&mut self) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        self.engine
            .joint_head()?
            .private_selection()
            .map_err(|_| WalletError::JournalRollback)?;
        if self.engine.coherent_update_pending()
            || self.final_operation_failure.is_some()
            || self.intent_reservation_failure.is_some()
            || self.metadata.active_ordinary != 0
            || self.metadata.completion.ordinary_open != 0
        {
            return Err(WalletError::Busy);
        }
        let mut batch = self.batch();
        batch.metadata.admission = Admission { ordinary_active: 1 };
        self.commit(batch)
    }
    /// Targets the final intent-to-operation selection, after blob staging has
    /// selected its complete immutable chunks and descriptor. The optional
    /// owned receipt records that exact source head for crash qualification.
    #[cfg(test)]
    pub(crate) fn fail_next_operation_selection(
        &mut self,
        intent: Id,
        point: indexed_store::Failpoint,
        source_head_receipt: Option<std::fs::File>,
    ) {
        self.final_operation_failure = Some((intent, point, source_head_receipt));
    }
    /// Reuse the exact final-selection crash seam for a checked receipt batch.
    /// The real receipt verifier and blob staging run before this hook fires.
    #[cfg(test)]
    pub(crate) fn fail_next_receipt_selection(
        &mut self,
        tx: Id,
        point: indexed_store::Failpoint,
        source_head_receipt: std::fs::File,
    ) -> Result<()> {
        self.ensure_committed()?;
        if self.final_operation_failure.is_some() || self.receipt(&tx)?.is_some() {
            return Err(WalletError::Artifact);
        }
        self.final_operation_failure = Some((tx, point, Some(source_head_receipt)));
        Ok(())
    }
    pub(crate) fn open_joint(directory: &Path, head: OpenedJointHead) -> Result<Self> {
        Self::from_joint_engine(IndexedStore::open_joint(directory, head)?)
    }
    pub(crate) fn from_joint_engine(mut engine: IndexedStore) -> Result<Self> {
        let metadata: Metadata = decode(engine.metadata()?)?;
        metadata.validate()?;
        let context = engine.joint_head()?.expected_context();
        if metadata.network != context.network
            || metadata.profile != context.profile
            || metadata
                .binding
                .as_ref()
                .is_some_and(|b| b.config != context.config || b.genesis != context.genesis)
        {
            return Err(WalletError::Network);
        }
        let generation = engine.generation();
        let mut store = Self {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: generation,
            #[cfg(test)]
            final_operation_failure: None,
            #[cfg(test)]
            intent_reservation_failure: None,
        };
        store.publish_selected_space()?;
        if store.metadata.event_count > 0 {
            let event: EventRecord =
                store.required(&sequence_key(EVENT_SEQUENCE, store.metadata.event_count))?;
            if event.sequence != store.metadata.event_count {
                return Err(WalletError::Artifact);
            }
        }
        if store.metadata.operation_count > 0 {
            let _: Id =
                store.required(&sequence_key(OP_SEQUENCE, store.metadata.operation_count))?;
        }
        if store.metadata.receipt_count > 0 {
            let _: Id = store.required(&sequence_key(
                RECEIPT_SEQUENCE,
                store.metadata.receipt_count,
            ))?;
        }
        Ok(store)
    }
    /// Candidate DATA only: the engine is a read-only export snapshot tied by
    /// the caller's owned lease to the prepared native candidate. It cannot
    /// start a transaction, select a head, or produce a replay capability.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn audit_publication_candidate(
        engine: IndexedStore,
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<IndexedStore> {
        let mut engine = engine;
        let metadata: Metadata = decode(engine.metadata()?)?;
        metadata.validate()?;
        let binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
        if metadata.network != expected.network
            || metadata.profile != expected.profile
            || binding.config != expected.config
            || binding.genesis != expected.genesis
        {
            return Err(WalletError::Network);
        }
        let generation = engine.generation();
        let mut store = Self {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: generation,
            #[cfg(test)]
            final_operation_failure: None,
            #[cfg(test)]
            intent_reservation_failure: None,
        };
        store.ensure_committed()?;
        // One complete audit of this immutable reader covers engine, credit,
        // ordered history and blobs, plus the export-only intent checks.
        audit_export_engine(&mut store.engine)?;
        pndr_recovery::audit_joint_keys(&mut store)?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_send()?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_contacts()?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_workflow_data(expected, wallet)?;

        if !store.runtime_page(None, 1)?.is_empty() {
            return Err(WalletError::Artifact);
        }
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_dpos_owner()?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_swap_owner()?;
        Ok(store.engine)
    }
    pub(crate) fn set_native_publication_budget(
        &mut self,
        budget: cec_ledger::page_store::PublicationBudget,
    ) -> Result<()> {
        self.engine.set_native_publication_budget(budget)
    }
    pub(crate) fn joint_head(&self) -> Result<&OpenedJointHead> {
        self.engine.joint_head()
    }
    pub(crate) fn check_native_writable(&mut self) -> Result<()> {
        // A coherent history scan owns an unselected staging view but must
        // still check the selected writer's current publication authority on
        // every actor turn. Domain mutation methods keep their own committed
        // view guards; this gate must allow Status and scan progress.
        self.engine.check_native_writable()
    }
    /// Resume this same guarded lease only under genuine current publication
    /// authority and the authenticated view selected before the outage. This
    /// does not create a new writer or replace any pending operation/policy.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn activate_private_reopen(
        &mut self,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
        view: &cec_abci::incremental::VerifiedIncremental,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        let pin = self
            .engine
            .read(b"p/private-transport-v1/")?
            .ok_or(WalletError::Artifact)?;
        let pin: Vec<u8> = decode(&pin)?;
        if pin.is_empty() || pin.len() > 64 * 1024 {
            return Err(WalletError::Artifact);
        }
        self.engine.check_joint_selection(view.selection_hash())?;
        let head = self.joint_head()?;
        let context = head.expected_context();
        let replay = view.context();
        if head.replay_height().map_err(|_| WalletError::History)? != view.height()
            || context.network != replay.network
            || context.config != replay.config
            || context.profile != replay.profile
            || context.genesis != view.genesis_hash()
        {
            return Err(WalletError::History);
        }
        // activate_publication independently checks native context, exact
        // selected head, original owner/writer identity, and current fencing.
        self.engine.activate_pndr_publication(authority)?;
        self.engine.check_native_writable()
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn install_local_capacity(
        &mut self,
        authority: &cec_abci::pndr_publication::Authority,
        expected: cec_core::pndr_publication::Capacity,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.engine.install_local_capacity(authority, expected)
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn install_s28_capacity(
        &mut self,
        authority: &cec_abci::pndr_publication::Authority,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.engine.install_s28_capacity(authority)
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn bootstrap_pndr_publication(
        &mut self,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
        archive: Vec<u8>,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.engine.bootstrap_pndr_publication(authority, archive)
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn check_recovered_joint_binding(
        &mut self,
        expected: &cec_abci::joint_head::Context,
    ) -> Result<()> {
        self.ensure_committed()?;
        let m = self.metadata()?;
        let b = m.binding.as_ref().ok_or(WalletError::Network)?;
        if m.schema != DOMAIN
            || m.network != expected.network
            || m.profile != expected.profile
            || b.config != expected.config
            || b.genesis != expected.genesis
            || self.joint_head()?.expected_context() != expected
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    pub(crate) fn synchronizing(&self) -> bool {
        self.committed_metadata.is_some()
    }
    fn ensure_committed(&self) -> Result<()> {
        if self.synchronizing() {
            Err(WalletError::Busy)
        } else {
            Ok(())
        }
    }
    pub(crate) fn abort_coherent_update(&mut self) -> Result<()> {
        let committed = self
            .committed_metadata
            .as_ref()
            .ok_or(WalletError::Busy)?
            .clone();
        self.engine.abort_coherent_update()?;
        let restored: Metadata = decode(self.engine.metadata()?)?;
        restored.validate()?;
        if encode(&restored)?.as_slice() != encode(&committed)?.as_slice() {
            return Err(WalletError::JournalRollback);
        }
        self.metadata = restored;
        self.committed_metadata = None;
        self.committed_generation = self.engine.generation();
        self.publish_selected_space()?;
        Ok(())
    }
    pub(crate) fn audit_initial_stage(&mut self) -> Result<()> {
        if !self.synchronizing() {
            return Err(WalletError::Busy);
        }
        audit_export_engine(&mut self.engine)
    }
    pub(crate) fn begin_initial_scan(&mut self) -> Result<()> {
        self.ensure_committed()?;
        if !self.engine.coherent_update_pending() {
            return Err(WalletError::NotSynchronized);
        }
        self.committed_generation = self.engine.generation();
        self.committed_metadata = Some(self.metadata.clone());
        Ok(())
    }
    pub(crate) fn begin_coherent_update(&mut self) -> Result<()> {
        self.ensure_committed()?;
        self.engine.begin_coherent_update()?;
        self.committed_generation = self.engine.generation();
        self.committed_metadata = Some(self.metadata.clone());
        Ok(())
    }

    pub(crate) fn stage_payment_position(
        &mut self,
        tx: Id,
        position: &PaymentPositionData,
    ) -> Result<()> {
        if !self.synchronizing() {
            return Err(WalletError::Busy);
        }
        if let Some(old) =
            self.optional::<PaymentPositionData>(current_key(b"public-payment/", &tx)?.as_bytes())?
        {
            if old != *position {
                return Err(WalletError::History);
            }
            return Ok(());
        }
        let mut batch = self.batch();
        batch.current(current_key(b"public-payment/", &tx)?, position)?;
        self.commit(batch)
    }
    pub(crate) fn stage_scan_chunk(&mut self, spent: &[Id], count: u64) -> Result<()> {
        if !self.synchronizing()
            || spent.len() > cec_nam::note::INPUTS
            || count < self.metadata.public_scan_count
        {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        batch.metadata.public_scan_count = count;
        self.commit(batch)
    }

    /// Only a genuine completed native observer capability can advance the
    /// protected public slot. Metadata and private cursor become visible with it.
    pub(crate) fn select_completed_scan(&mut self, mut completed: CompletedReplay) -> Result<u64> {
        let batch = self.completed_scan_batch(&mut completed)?;
        let generation = self.commit_joint_batch(batch, completed)?;
        self.committed_metadata = None;
        self.committed_generation = generation;
        Ok(generation)
    }
    fn completed_scan_batch(&mut self, completed: &mut CompletedReplay) -> Result<Batch> {
        if !self.synchronizing() || self.metadata.public_scan_count != completed.payment_count() {
            return Err(WalletError::NotSynchronized);
        }
        let context = completed.context();
        let binding = self
            .metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if self.metadata.network != context.network
            || self.metadata.profile != context.profile
            || binding.config != context.config
            || binding.genesis != completed.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        for floor in [&self.metadata.observed_floor, &self.metadata.private_floor]
            .into_iter()
            .flatten()
        {
            if floor.height > completed.height()
                || completed
                    .state_hash_at(floor.height)
                    .map_err(|_| WalletError::History)?
                    != floor.state_hash
            {
                return Err(WalletError::History);
            }
        }
        let mut batch = self.batch();
        let cursor = CursorData {
            height: completed.height(),
            state_hash: completed.app_hash(),
        };
        batch.metadata.observed_floor = Some(cursor.clone());
        batch.metadata.private_floor = Some(cursor);
        Ok(batch)
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn history_overlay_store(engine: IndexedStore) -> Result<Self> {
        if !engine.history_overlay_active() {
            return Err(WalletError::Permissions);
        }
        let mut store = pndr_recovery::retained_projection_store(engine)?;
        store.committed_metadata = Some(store.metadata.clone());
        store.publish_selected_space()?;
        Ok(store)
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn finish_history_overlay(
        mut self,
        completed: &mut CompletedReplay,
        target: IndexedStore,
        context: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<()> {
        if !self.engine.history_overlay_active() {
            return Err(WalletError::Permissions);
        }
        let batch = self.completed_scan_batch(completed)?;
        self.commit(batch)?;
        self.engine.compare_history_overlay(target, context, wallet)
    }
    fn commit_joint_batch(&mut self, batch: Batch, completed: CompletedReplay) -> Result<u64> {
        batch.metadata.validate()?;
        self.publish_batch_space(&batch.metadata)?;
        for (key, value) in &batch.retained {
            if self
                .engine
                .read(key)?
                .is_some_and(|old| old.as_slice() != value.as_slice())
            {
                return Err(WalletError::Artifact);
            }
        }
        let raw = encode(&batch.metadata)?;
        if raw.len() > indexed_store::MAX_METADATA {
            return Err(WalletError::Limit);
        }
        let mut transaction = self.engine.transaction()?;
        for (key, value) in batch.retained {
            transaction.put_retained(&key, &value)?;
        }
        for (key, value) in batch.current {
            transaction.put_current(&key, &value)?;
        }
        for key in batch.removed {
            transaction.remove_current(&key)?;
        }
        transaction.set_metadata(&raw)?;
        let generation = transaction.commit_joint(completed)?;
        self.metadata = batch.metadata;
        self.publish_selected_space()?;
        Ok(generation)
    }

    pub fn metadata(&mut self) -> Result<&Metadata> {
        self.engine.metadata()?;
        Ok(self.committed_metadata.as_ref().unwrap_or(&self.metadata))
    }
    pub fn work(&self) -> Work {
        self.engine.work()
    }

    pub fn operation(&mut self, tx: &Id) -> Result<Option<OperationRecord>> {
        self.ensure_committed()?;
        let record: Option<OperationRecord> = self.optional(&key(b"p/op/", tx))?;
        if let Some(record) = &record {
            validate_blob(&record.bytes)?;
            let inputless = if record.owned_real_inputs.is_empty() {
                let mut bytes = Zeroizing::new(Vec::new());
                self.stream_blob(&record.bytes, &mut *bytes)?;
                (nam_inputless_bytes(&bytes, *tx) && record.candidate_scope.is_empty())
                    || nam_protected_only_bytes(&bytes, *tx, &record.candidate_scope)
            } else {
                false
            };
            if record.tx != *tx
                || record.sequence == 0
                || record.sequence > self.metadata.operation_count
                || record.bytes.length > cec_nam::operation::MAX_CANDIDATE as u64
                || (record.owned_real_inputs.is_empty() && !inputless)
                || record.owned_real_inputs.len() > cec_nam::note::INPUTS
                || (!inputless && !valid_scope(&record.owned_real_inputs))
                || (!valid_scope(&record.candidate_scope) && !inputless)
                || record
                    .owned_real_inputs
                    .iter()
                    .any(|nf| !record.candidate_scope.contains(nf))
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(record)
    }
    pub fn receipt(&mut self, tx: &Id) -> Result<Option<ReceiptRecord>> {
        self.ensure_committed()?;
        let record: Option<ReceiptRecord> = self.optional(&key(b"p/receipt/", tx))?;
        if let Some(record) = &record {
            validate_blob(&record.bytes)?;
            if record.tx != *tx
                || record.sequence == 0
                || record.sequence > self.metadata.receipt_count
                || !valid_scope(&record.candidate_scope)
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(record)
    }
    /// Encrypted retained ancestry; importing it never confers replay authority.
    pub(crate) fn resume_export(
        &mut self,
        selected: Id,
        generation: u64,
    ) -> Result<indexed_store::FrozenExport> {
        self.ensure_committed()?;
        self.engine.resume_export(selected, generation)
    }
    pub(crate) fn prepare_export(&mut self) -> Result<indexed_store::FrozenExport> {
        self.ensure_committed()?;
        self.engine.prepare_export()
    }
    pub fn export_encrypted_history(&mut self, path: &Path) -> Result<()> {
        self.ensure_committed()?;
        self.engine.export(path)
    }
    pub fn state_data(&mut self, tx: &Id) -> Result<Option<StateData>> {
        self.ensure_committed()?;
        self.optional(state_key(tx)?.as_bytes())
    }
    pub fn lock_data(&mut self, nullifier: &Id) -> Result<Option<LockData>> {
        self.ensure_committed()?;
        self.optional(lock_key(nullifier)?.as_bytes())
    }

    fn retain_operation_with_extra(
        &mut self,
        tx: Id,
        bytes: &[u8],
        owned: &[Id],
        candidate_scope: impl AsRef<[Id]>,
        reservation: Id,
        extra: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    ) -> Result<bool> {
        let candidate_scope = candidate_scope.as_ref().to_vec();
        let inputless = owned.is_empty()
            && ((candidate_scope.is_empty() && nam_inputless_bytes(bytes, tx))
                || nam_protected_only_bytes(bytes, tx, &candidate_scope));
        self.metadata()?;
        if self.metadata.seed_only_guard || self.metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let candidate =
            cec_nam::operation::Candidate::decode(bytes).map_err(|_| WalletError::Artifact)?;
        if candidate.identity().map_err(|_| WalletError::Artifact)? != tx
            || candidate.body.context.proof != self.metadata.profile
            || (owned.is_empty() && !inputless)
            || owned.len() > cec_nam::note::INPUTS
            || (!inputless && !valid_scope(owned))
            || (!valid_scope(&candidate_scope) && !inputless)
            || owned.iter().any(|nf| !candidate_scope.contains(nf))
            || candidate
                .body
                .nullifiers
                .iter()
                .map(|nf| nf.bytes())
                .collect::<Vec<_>>()
                != candidate_scope
        {
            return Err(WalletError::Artifact);
        }
        if let Some(old) = self.operation(&tx)? {
            if old.owned_real_inputs != owned
                || old.candidate_scope != candidate_scope
                || !self.blob_equals(&old.bytes, bytes)?
            {
                return Err(WalletError::Artifact);
            }
            return Ok(false);
        }
        for nf in owned {
            if self
                .lock_data(nf)?
                .is_none_or(|lock| lock.original != reservation)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let blob = self.stage_blob(&mut std::io::Cursor::new(bytes), bytes.len() as u64)?;
        let mut batch = self.batch();
        batch.retained(key(b"p/credit-owner/", &tx), &reservation)?;
        self.charge_credit(&mut batch, reservation, 0, false)?;
        let sequence = batch
            .metadata
            .operation_count
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        let operation = OperationRecord {
            tx,
            bytes: blob,
            owned_real_inputs: owned.to_vec(),
            candidate_scope: candidate_scope.clone(),
            sequence,
        };
        batch.retained(key(b"p/op/", &tx), &operation)?;
        batch.retained(sequence_key(OP_SEQUENCE, sequence), &tx)?;
        let event = batch.event(EventData::Operation { tx })?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state: CurrentState::Pending,
                latest_event: event,
            },
        )?;
        for nf in owned {
            batch.current(lock_key(nf)?, &LockData { original: tx })?;
        }
        let intent = reservation;
        {
            batch.current(
                current_key(b"proof-intent/", &intent)?,
                &IntentState::Proved { tx },
            )?;
            batch.bound()?;
            batch.removed.push(current_key(b"active-intent/", &intent)?);
            batch.event(EventData::IntentProved { intent, tx })?;
        }
        batch.metadata.operation_count = sequence;
        if let Some((key, raw)) = extra {
            batch.retained.push((key, raw));
        }
        #[cfg(test)]
        if self
            .final_operation_failure
            .as_ref()
            .is_some_and(|(intent, _, _)| reservation == *intent)
        {
            let (_, point, receipt) = self.final_operation_failure.take().unwrap();
            if let Some(mut receipt) = receipt {
                let source_head = self
                    .engine
                    .joint_head()?
                    .selected_head_bytes()
                    .map_err(|_| WalletError::Artifact)?;
                receipt
                    .write_all(&source_head)
                    .map_err(|_| WalletError::Io)?;
                receipt.sync_all().map_err(|_| WalletError::Io)?;
            }
            self.engine.fail_once(point);
        }
        self.commit(batch)?;
        Ok(true)
    }

    /// Exact receipt bytes are retained. Receipt DTO storage alone cannot set
    /// Final/Checkpointed or release locks; authentication belongs to Wallet.
    pub fn retain_receipt_data(
        &mut self,
        tx: Id,
        bytes: &[u8],
        candidate_scope: impl AsRef<[Id]>,
    ) -> Result<bool> {
        self.ensure_committed()?;
        self.retain_checked_receipt(tx, bytes, candidate_scope, false)
    }
    pub(crate) fn receipt_for_input(&mut self, nf: &Id) -> Result<Option<Id>> {
        self.ensure_committed()?;
        self.metadata()?;
        self.optional(current_key(b"receipt-final/", nf)?.as_bytes())
    }
    pub(crate) fn retain_checked_receipt(
        &mut self,
        tx: Id,
        bytes: &[u8],
        candidate_scope: impl AsRef<[Id]>,
        contradiction: bool,
    ) -> Result<bool> {
        let candidate_scope = candidate_scope.as_ref().to_vec();
        self.ensure_committed()?;
        self.metadata()?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_BLOB || !valid_scope(&candidate_scope) {
            return Err(WalletError::Artifact);
        }
        if let Some(old) = self.receipt(&tx)? {
            if old.candidate_scope != candidate_scope || !self.blob_equals(&old.bytes, bytes)? {
                return Err(WalletError::Artifact);
            }
            if contradiction && !self.metadata.contradiction_guard {
                self.record_contradiction_data(tx)?;
            }
            return Ok(false);
        }
        let blob = self.stage_blob(&mut std::io::Cursor::new(bytes), bytes.len() as u64)?;
        #[cfg(test)]
        let staged_blob_for_crash = blob.clone();
        let mut batch = self.batch();
        let sequence = batch
            .metadata
            .receipt_count
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        batch.retained(
            key(b"p/receipt/", &tx),
            &ReceiptRecord {
                tx,
                bytes: blob,
                candidate_scope: candidate_scope.clone(),
                sequence,
            },
        )?;
        batch.retained(sequence_key(RECEIPT_SEQUENCE, sequence), &tx)?;
        for nf in candidate_scope {
            if self.receipt_for_input(&nf)?.is_none() {
                batch.current(current_key(b"receipt-final/", &nf)?, &tx)?;
            }
            let mut reverse = key(b"p/receipt-scope/", &nf);
            reverse.extend(tx);
            batch.retained(reverse, &tx)?;
        }
        self.charge_credit(&mut batch, tx, 1, false)?;
        batch.event(EventData::Receipt { tx })?;
        batch.metadata.receipt_count = sequence;
        if contradiction && !batch.metadata.contradiction_guard {
            batch.metadata.contradiction_guard = true;
            batch.metadata.contradiction = Some(tx);
            self.charge_credit(&mut batch, tx, 3, false)?;
            batch.event(EventData::Contradiction { receipt: tx })?;
        }
        #[cfg(test)]
        if self
            .final_operation_failure
            .as_ref()
            .is_some_and(|(id, _, _)| *id == tx)
        {
            let (_, point, receipt) = self.final_operation_failure.take().unwrap();
            if let Some(mut receipt) = receipt {
                let source_head = self
                    .engine
                    .joint_head()?
                    .selected_head_bytes()
                    .map_err(|_| WalletError::Artifact)?;
                let captured = serde_json::json!({"source_head":source_head,"staged_blob":staged_blob_for_crash});
                receipt
                    .write_all(&encode(&captured)?)
                    .map_err(|_| WalletError::Io)?;
                receipt.sync_all().map_err(|_| WalletError::Io)?;
            }
            self.engine.fail_once(point);
        }
        self.commit(batch)?;
        Ok(true)
    }

    pub(crate) fn payment_position(&mut self, tx: &Id) -> Result<Option<PaymentPositionData>> {
        self.ensure_committed()?;
        self.metadata()?;
        self.optional(current_key(b"public-payment/", tx)?.as_bytes())
    }

    pub fn record_contradiction_data(&mut self, receipt: Id) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if self.receipt(&receipt)?.is_none() {
            return Err(WalletError::Receipt);
        }
        if self.metadata.contradiction_guard {
            return if self.metadata.contradiction == Some(receipt) {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        self.charge_credit(&mut batch, receipt, 3, false)?;
        batch.event(EventData::Contradiction { receipt })?;
        batch.metadata.contradiction_guard = true;
        batch.metadata.contradiction = Some(receipt);
        self.commit(batch)
    }

    pub fn history(
        &mut self,
        kind: HistoryKind,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<HistoryPage> {
        self.ensure_committed()?;
        self.metadata()?;
        let prefix = match kind {
            HistoryKind::Operations => OP_SEQUENCE,
            HistoryKind::Receipts => RECEIPT_SEQUENCE,
            HistoryKind::Events => EVENT_SEQUENCE,
        };
        let page = self
            .engine
            .prefix(prefix, cursor, limit, indexed_store::MAX_PAGE_BYTES)?;
        let mut items = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            let suffix: [u8; 8] = key
                .get(prefix.len()..)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let sequence = u64::from_be_bytes(suffix);
            let item = match kind {
                HistoryKind::Operations => {
                    let tx: Id = decode(&raw)?;
                    HistoryItem::Operation(self.operation(&tx)?.ok_or(WalletError::Artifact)?)
                }
                HistoryKind::Receipts => {
                    let tx: Id = decode(&raw)?;
                    HistoryItem::Receipt(self.receipt(&tx)?.ok_or(WalletError::Artifact)?)
                }
                HistoryKind::Events => HistoryItem::Event(decode(&raw)?),
            };
            let actual = match &item {
                HistoryItem::Operation(record) => record.sequence,
                HistoryItem::Receipt(record) => record.sequence,
                HistoryItem::Event(record) => record.sequence,
            };
            if sequence == 0 || actual != sequence {
                return Err(WalletError::Artifact);
            }
            items.push(item);
        }
        Ok(HistoryPage {
            items,
            next: page.next,
        })
    }

    /// B06 financial uncertainty/barriers use the existing selected encrypted KV,
    /// so the ordinary native archive carries them through original-kit restore.
    /// The opaque payload keeps the existing metadata and archive codecs intact.
    pub(crate) fn b06_submission_record(&mut self, id: Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.engine
            .read(current_key(b"b06-submit/", &id)?.as_bytes())?
            .map(|raw| {
                let encoded: String = decode(&raw)?;
                cec_api::decode(&encoded, 64 * 1024)
                    .map(Zeroizing::new)
                    .map_err(|_| WalletError::Artifact)
            })
            .transpose()
    }
    pub(crate) fn b06_submission_records_write(&mut self, records: &[(Id, &[u8])]) -> Result<()> {
        if records.is_empty()
            || records.len() > 2
            || records.iter().any(|(_, bytes)| bytes.len() > 64 * 1024)
            || (records.len() == 2 && records[0].0 == records[1].0)
        {
            return Err(WalletError::Limit);
        }
        self.check_native_writable()?;
        let mut batch = self.batch();
        for (id, bytes) in records {
            batch.current(current_key(b"b06-submit/", id)?, &cec_api::encode(bytes))?;
        }
        self.commit(batch)
    }

    pub(crate) fn runtime_job_record(&mut self, id: Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.engine.runtime_job_record(id)
    }
    pub(crate) fn runtime_retained_job_record(
        &mut self,
        id: Id,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.engine.runtime_retained_job_record(id)
    }
    pub(crate) fn runtime_retained_job_write(&mut self, id: Id, bytes: &[u8]) -> Result<()> {
        // Physically separate inactive auxiliary records cannot select or
        // overwrite financial rows. Their operation/ticket codec is checked by
        // the dedicated completed-proof adapter, before future fresh adoption.
        self.engine.runtime_retained_job_write(id, bytes)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn b04_inactive_runtime_records(
        &mut self,
        selection: Id,
        slots: &std::collections::BTreeSet<Id>,
    ) -> Result<std::collections::BTreeMap<Id, Zeroizing<Vec<u8>>>> {
        self.engine.b04_inactive_runtime_records(selection, slots)
    }
    pub(crate) fn runtime_job_write(&mut self, id: Id, bytes: &[u8], active: bool) -> Result<()> {
        // Retained financial identities cannot change during coherent staging.
        if self.engine.read(&key(b"p/intent/", &id))?.is_some() {
            return Err(WalletError::Artifact);
        }
        self.engine.runtime_job_write(id, bytes, active)
    }
    pub(crate) fn recovered_start_runtime_inventory(&mut self, policy: Id) -> Result<Id> {
        self.engine.recovered_start_runtime_inventory(policy)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn recovered_b04_start_runtime_inventory(
        &mut self,
        policy: Id,
        expected: &crate::dpos_owner::B04InactiveRuntimeCensus,
    ) -> Result<Id> {
        self.engine
            .recovered_b04_start_runtime_inventory(policy, expected)
    }
    pub(crate) fn runtime_job_active(
        &mut self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<(Id, Zeroizing<Vec<u8>>)>> {
        if !(1..=32).contains(&limit) {
            return Err(WalletError::Limit);
        }
        self.engine.runtime_job_active(after, limit)
    }

    /// Once selected, the private transport's original authority is immutable
    /// wallet history. A missing/different selection on reopen cannot downgrade
    /// a pending private operation into development transport. Local socket paths
    /// are deliberately not part of this authority; callers supply canonical pins.
    const PRIVATE_TRANSPORT_KEY: &[u8] = b"p/private-transport-v1/";

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn require_private_transport_pin(&mut self, selection: &[u8]) -> Result<()> {
        self.ensure_committed()?;
        let retained: Vec<u8> = self.required(Self::PRIVATE_TRANSPORT_KEY)?;
        if selection != retained.as_slice() {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }

    pub(crate) fn private_transport_pin(&mut self, selection: Option<&[u8]>) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if selection.is_some_and(|pin| pin.is_empty() || pin.len() > 64 * 1024) {
            return Err(WalletError::Limit);
        }
        if let Some(retained) = self.engine.read(Self::PRIVATE_TRANSPORT_KEY)? {
            let retained: Vec<u8> = decode(&retained)?;
            if selection != Some(retained.as_slice()) {
                return Err(WalletError::Artifact);
            }
            return Ok(());
        }
        if let Some(pin) = selection {
            // Private selection is prospective enrollment, never a rerouting
            // decision retrofitted to an already created payment or intent.
            if self.metadata.operation_count != 0 || self.metadata.intent_count != 0 {
                return Err(WalletError::Artifact);
            }
            let mut batch = self.batch();
            batch.retained(Self::PRIVATE_TRANSPORT_KEY.to_vec(), &pin)?;
            self.commit(batch)?;
        }
        Ok(())
    }

    pub(crate) fn runtime_page(
        &mut self,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>> {
        self.ensure_committed()?;
        self.metadata()?;
        if !(1..=32).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(b"runtime/")?;
        let lower = match after {
            Some(after) => {
                let mut key = runtime_key(after)?.as_bytes().to_vec();
                key.push(0);
                key
            }
            None => prefix.as_bytes().to_vec(),
        };
        let mut upper = prefix.as_bytes().to_vec();
        let last = upper.len() - 1;
        upper[last] += 1;
        let page = self
            .engine
            .range(Some(&lower), Some(&upper), None, limit, 64 * 1024)?;
        let mut rows = Vec::with_capacity(page.rows.len());
        for (key, value) in page.rows {
            rows.push((
                key.get(prefix.as_bytes().len()..)
                    .ok_or(WalletError::Artifact)?
                    .to_vec(),
                value,
            ));
        }
        Ok(rows)
    }

    /// Bounded current reservation DATA for owner-local setup checks.
    pub(crate) fn inspection_locks(&mut self) -> Result<Vec<(Id, LockData)>> {
        self.ensure_committed()?;
        self.metadata()?;
        let prefix = CurrentIndexKey::new(b"lock/")?;
        let page =
            self.engine
                .prefix(prefix.as_bytes(), None, 32, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() {
            return Err(WalletError::Limit);
        }
        let mut reserved = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            if key.len() != prefix.as_bytes().len() + 32 {
                return Err(WalletError::Artifact);
            }
            let nf: Id = key[prefix.as_bytes().len()..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let lock: LockData = decode(&raw)?;
            reserved.push((nf, lock));
        }
        Ok(reserved)
    }

    pub(crate) fn seed_copy(&mut self) -> Result<Zeroizing<[u8; 32]>> {
        self.metadata()?;
        Ok(Zeroizing::new(self.metadata.seed))
    }

    /// Recheck the exact selected public/private head under the owned lease
    /// before mutation. A cached selection does not confer current authority.
    pub(crate) fn check_joint_selection(&mut self, expected: Id) -> Result<()> {
        self.ensure_committed()?;
        self.engine.check_joint_selection(expected)
    }

    pub(crate) fn generation(&self) -> u64 {
        if self.synchronizing() {
            self.committed_generation
        } else {
            self.engine.generation()
        }
    }
    pub(crate) fn intent_state(&mut self, id: &Id) -> Result<Option<IntentState>> {
        self.ensure_committed()?;
        self.optional(current_key(b"proof-intent/", id)?.as_bytes())
    }

    pub(crate) fn financial_metadata_bytes(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        encode(self.metadata()?)
    }

    fn nam_inputless_intent(&mut self, intent: &IntentData) -> Result<bool> {
        #[cfg(feature = "pndr-send-candidate")]
        if intent.receiver.len() == 32 {
            if let Some(request) = self.pndr_send_request(&intent.id)? {
                return Ok(request.allows_no_inputs() && request.matches_intent(intent)?);
            }
        }
        Ok(false)
    }
    pub(crate) fn intent_data(&mut self, id: &Id) -> Result<IntentData> {
        self.ensure_committed()?;
        let intent: IntentData = self.required(&key(b"p/intent/", id))?;
        if intent.id != *id
            || (intent.inputs.is_empty() && !self.nam_inputless_intent(&intent)?)
            || intent.inputs.len() > cec_nam::note::INPUTS
            || intent.receiver.len() != 32
            || intent.sequence == 0
            || intent.sequence > self.metadata.intent_count
            || intent.witnesses.len() != intent.inputs.len()
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
        {
            return Err(WalletError::Artifact);
        }
        Ok(intent)
    }

    /// Disposable owning fixture setup only; this issues no Send command,
    /// approval, proof, signature or dispatch. The actual reservation path owns
    /// the lock, completion credit and durable Prepared intent together.
    #[cfg(test)]
    pub(crate) fn test_reserve_planning_input(&mut self, intent: IntentData) -> Result<IntentData> {
        self.reserve_intent_with_extra(intent, 32768, None)
    }

    fn reserve_intent_with_extra(
        &mut self,
        mut intent: IntentData,
        receipt_limit: u64,
        extra: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    ) -> Result<IntentData> {
        self.ensure_committed()?;
        self.metadata()?;
        #[cfg(feature = "pndr-send-candidate")]
        let inputless = if intent.inputs.is_empty() {
            match &extra {
                Some((row_key, raw)) if *row_key == key(b"p/nam-send-request/", &intent.id) => {
                    let request: pndr_send_store::SendRequestData = decode(raw)?;
                    request.allows_no_inputs()
                        && request.matches_intent(&intent)?
                        && request.command == intent.id
                }
                _ => false,
            }
        } else {
            false
        };
        #[cfg(not(feature = "pndr-send-candidate"))]
        let inputless = false;
        if self.metadata.seed_only_guard
            || self.metadata.contradiction_guard
            || (intent.inputs.is_empty() && !inputless)
            || intent.inputs.len() > cec_nam::note::INPUTS
            || intent.receiver.len() != 32
            || (!valid_scope(&intent.inputs) && !(inputless && intent.inputs.is_empty()))
            || intent.witnesses.len() != intent.inputs.len()
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.metadata.active_ordinary >= self.metadata.admission.ordinary_active {
            eprintln!("PNDR_PREPARE stage=ACTIVE_INTENT_CAPACITY class=limit");
            return Err(WalletError::Limit);
        }
        if self.engine.read(&key(b"p/intent/", &intent.id))?.is_some() {
            return Err(WalletError::Artifact);
        }
        let credit = self
            .admission_credit(intent.id, receipt_limit)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=COMPLETION_ADMISSION class={error}");
            })?;
        let mut batch = self.batch();
        self.install_credit(&mut batch, credit)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=COMPLETION_CREDIT class={error}");
            })?;
        intent.sequence = batch
            .metadata
            .intent_count
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        for nf in &intent.inputs {
            let lock = self.lock_data(nf)?;
            if lock.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            #[cfg(feature = "pndr-note-import-candidate")]
            self.nam_note(nf)?.ok_or(WalletError::Note)?;
            #[cfg(not(feature = "pndr-note-import-candidate"))]
            return Err(WalletError::Network);
            batch.current(
                lock_key(nf)?,
                &LockData {
                    original: intent.id,
                },
            )?;
            batch.bound()?;
        }
        batch.retained(key(b"p/intent/", &intent.id), &intent)?;
        batch.retained(sequence_key(b"p/intent-seq/", intent.sequence), &intent.id)?;
        batch.current(
            current_key(b"proof-intent/", &intent.id)?,
            &IntentState::Prepared,
        )?;
        batch.current(current_key(b"active-intent/", &intent.id)?, &intent.id)?;
        batch.event(EventData::Intent { intent: intent.id })?;
        batch.metadata.intent_count = intent.sequence;
        #[cfg(feature = "pndr-send-candidate")]
        if let Some((row_key, raw)) = &extra {
            if *row_key == key(b"p/nam-send-request/", &intent.id) {
                let request: pndr_send_store::SendRequestData = decode(raw)?;
                if let Some(plan) = &request.swap {
                    self.reserve_swap_plan(&mut batch, &intent, plan)?;
                }
            }
        }
        if let Some((key, raw)) = extra {
            batch.retained.push((key, raw));
        }
        batch.metadata.active_ordinary += 1;
        #[cfg(test)]
        if self
            .intent_reservation_failure
            .as_ref()
            .is_some_and(|(id, _)| *id == intent.id)
        {
            let (_, point) = self.intent_reservation_failure.take().unwrap();
            self.engine.fail_once(point);
        }
        self.commit(batch).inspect_err(|error| {
            eprintln!("PNDR_PREPARE stage=RESERVATION_COMMIT class={error}");
        })?;
        Ok(intent)
    }

    /// The current wallet supplies authenticated target terminality and owned
    /// funding observations. This DATA method removes only current guards;
    /// immutable authorizations and the original uncharged funds remain.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn retire_conditional(
        &mut self,
        command: Id,
        data: &ConditionalRetirementData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        let request = self
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let approval = request.contribution.as_ref().ok_or(WalletError::Request)?;
        let target = approval
            .request
            .target()?
            .identity()
            .map_err(|_| WalletError::Artifact)?;
        let row = self
            .pndr_outbox(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let marker = key(b"p/nam-send-retired/", &command);
        if target != data.target
            || data.observed_state == [0; 32]
            || data.observed_height == 0
            || data.invalidating_winner == Some([0; 32])
            || data.included_height.is_some() == data.invalidating_winner.is_some()
            || data
                .included_height
                .is_some_and(|h| h > data.observed_height)
        {
            return Err(WalletError::History);
        }
        if let Some(old) = self.optional::<ConditionalRetirementData>(&marker)? {
            return if old.target == data.target
                && self
                    .state_data(&row.tx)?
                    .is_some_and(|s| s.state == CurrentState::ConditionalRetired)
            {
                Ok(false)
            } else {
                Err(WalletError::History)
            };
        }
        let op = self.operation(&row.tx)?.ok_or(WalletError::Artifact)?;
        if self
            .state_data(&row.tx)?
            .is_none_or(|s| s.state != CurrentState::Pending)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &op.owned_real_inputs {
            if self.lock_data(nf)?.is_none_or(|l| l.original != row.tx) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        let event = batch.event(EventData::State {
            tx: row.tx,
            state: CurrentState::ConditionalRetired,
        })?;
        batch.current(
            state_key(&row.tx)?,
            &StateData {
                state: CurrentState::ConditionalRetired,
                latest_event: event,
            },
        )?;
        batch.retained(marker, data)?;
        for nf in &op.owned_real_inputs {
            batch.bound()?;
            batch.removed.push(lock_key(nf)?);
        }
        batch.metadata.active_ordinary = batch
            .metadata
            .active_ordinary
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        self.charge_credit(&mut batch, row.tx, 2, true)?;
        self.commit(batch)?;
        Ok(true)
    }
    /// The proof worker may have run without returning a retainable result.
    /// Authenticate target terminality and still-unspent funding in WalletV2;
    /// retain that observation without inventing a contribution identity.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn retire_prepared_conditional(
        &mut self,
        command: Id,
        data: &ConditionalRetirementData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        if self.pndr_outbox(&command)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self
            .pndr_workflow_native_operation(command)?
            .ok_or(WalletError::Artifact)?;
        let approval = operation.contribution().ok_or(WalletError::Request)?;
        let target = approval
            .request
            .target()?
            .identity()
            .map_err(|_| WalletError::Artifact)?;
        if target != data.target
            || data.observed_state == [0; 32]
            || data.observed_height == 0
            || data.invalidating_winner == Some([0; 32])
            || data.included_height.is_some() == data.invalidating_winner.is_some()
            || data
                .included_height
                .is_some_and(|h| h > data.observed_height)
        {
            return Err(WalletError::History);
        }
        if let Some(old) = self.conditional_retirement(command)? {
            return if old.target == data.target {
                Ok(false)
            } else {
                Err(WalletError::History)
            };
        }
        let mut batch = self.batch();
        if let Some(state) = self.intent_state(&command)? {
            if !matches!(state, IntentState::Prepared) {
                return Err(WalletError::RecoveryGuarded);
            }
            let intent = self.intent_data(&command)?;
            let request = self
                .pndr_send_request(&command)?
                .ok_or(WalletError::Artifact)?;
            if !request.matches_intent(&intent)?
                || intent.inputs.is_empty()
                || request.contribution.as_ref() != Some(approval)
                || self.optional::<Id>(current_key(b"active-intent/", &command)?.as_bytes())?
                    != Some(command)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &intent.inputs {
                if self.lock_data(nf)?.is_none_or(|l| l.original != command) {
                    return Err(WalletError::RecoveryGuarded);
                }
                batch.bound()?;
                batch.removed.push(lock_key(nf)?);
            }
            batch.bound()?;
            batch
                .removed
                .push(current_key(b"active-intent/", &command)?);
            self.charge_credit(&mut batch, command, 2, true)?;
            batch.metadata.active_ordinary = batch
                .metadata
                .active_ordinary
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
        } else if self.pndr_send_request(&command)?.is_some()
            || self.pndr_workflow_proof_dispatched(&command)?
        {
            return Err(WalletError::Artifact);
        }
        batch.retained(key(b"p/nam-send-retired/", &command), data)?;
        self.commit(batch)?;
        Ok(true)
    }
    /// Structural retirement binding only. The recovery caller must separately
    /// authenticate its target result and unspent-at-observation funding through
    /// the selected complete native history before granting any writer.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn prepared_conditional_retired_binding(&mut self, command: Id) -> Result<bool> {
        let Some(terminal) = self.conditional_retirement(command)? else {
            return Ok(false);
        };
        let request = self
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let approval = request.contribution.as_ref().ok_or(WalletError::History)?;
        let operation = self
            .pndr_workflow_native_operation(command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(&command)?;
        let approved_funding = approval
            .request
            .funding
            .iter()
            .map(|nf| {
                hex::decode(nf)
                    .map_err(|_| WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)
            })
            .collect::<Result<Vec<Id>>>()?;
        if operation.contribution() != Some(approval)
            || intent.inputs.is_empty()
            || intent.inputs != approved_funding
            || !request.matches_intent(&intent)?
            || self.pndr_outbox(&command)?.is_some()
            || !matches!(self.intent_state(&command)?, Some(IntentState::Prepared))
            || self
                .optional::<Id>(current_key(b"active-intent/", &command)?.as_bytes())?
                .is_some()
            || approval
                .request
                .target()?
                .identity()
                .map_err(|_| WalletError::History)?
                != terminal.target
            || terminal.observed_height == 0
            || terminal.observed_state == [0; 32]
            || terminal.included_height.is_some() == terminal.invalidating_winner.is_some()
            || terminal
                .included_height
                .is_some_and(|h| h > terminal.observed_height)
            || terminal.invalidating_winner == Some([0; 32])
        {
            return Err(WalletError::History);
        }
        for nf in &intent.inputs {
            if self.lock_data(nf)?.is_some_and(|l| l.original == command) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(true)
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn conditional_retirement(
        &mut self,
        command: Id,
    ) -> Result<Option<ConditionalRetirementData>> {
        self.optional(&key(b"p/nam-send-retired/", &command))
    }

    // Shared retirement validator/effects. The caller owns exactly one final
    // commit; immutable events, credits and owned-input locks retire together.
    fn append_included(&mut self, batch: &mut Batch, tx: Id, consumed: &[Id]) -> Result<bool> {
        self.ensure_committed()?;
        self.metadata()?;
        let operation = self.operation(&tx)?.ok_or(WalletError::UnknownOperation)?;
        if operation.owned_real_inputs != consumed || consumed.len() > cec_nam::note::INPUTS {
            return Err(WalletError::Artifact);
        }
        if self.state_data(&tx)?.ok_or(WalletError::Artifact)?.state == CurrentState::Checkpointed {
            return Ok(false);
        }
        let event = batch.event(EventData::State {
            tx,
            state: CurrentState::Checkpointed,
        })?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state: CurrentState::Checkpointed,
                latest_event: event,
            },
        )?;
        batch.metadata.active_ordinary = batch
            .metadata
            .active_ordinary
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        self.charge_credit(batch, tx, 2, true)?;
        for nf in consumed {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != tx {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.bound()?;
            batch.removed.push(lock_key(nf)?);
        }
        Ok(true)
    }

    /// Output is provisional until this method returns Ok: final length/digest
    /// validation precedes any authority use, but cannot retract a caller sink.
    /// DATA only. Apply the exact existing parser's roster-specific bound
    /// before allocating an aggregate buffer or opening any blob chunk.
    pub(crate) fn read_receipt_blob(
        &mut self,
        blob: &BlobRef,
        roster: &cec_core::certificate::Roster,
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_blob(blob)?;
        let maximum = receipt_parser_max(roster)?;
        let length = usize::try_from(blob.length).map_err(|_| WalletError::Receipt)?;
        if length > maximum {
            return Err(WalletError::Receipt);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(length));
        self.stream_blob(blob, &mut *bytes)?;
        Ok(bytes)
    }
    pub fn stream_blob(&mut self, blob: &BlobRef, output: &mut impl Write) -> Result<()> {
        validate_blob(blob)?;
        let mut digest = Sha256::new();
        let mut length = 0u64;
        let descriptor: BlobRef = self.required(&key(b"p/blob/", &blob.id))?;
        if descriptor != *blob {
            return Err(WalletError::Artifact);
        }
        for index in 0..blob.chunks {
            let raw = self
                .engine
                .read(&chunk_key(&blob.id, index))?
                .ok_or(WalletError::Artifact)?;
            let expected =
                CHUNK.min(usize::try_from(blob.length - length).map_err(|_| WalletError::Limit)?);
            if raw.len() != expected {
                return Err(WalletError::Artifact);
            }
            digest.update(&raw);
            length = length
                .checked_add(raw.len() as u64)
                .ok_or(WalletError::Limit)?;
            output.write_all(&raw).map_err(|_| WalletError::Io)?;
        }
        if length != blob.length || Id::from(digest.finalize()) != blob.digest {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    /// Physical current-index/record integrity only. The private B04 audited
    /// Start token checks admitted context and exact selection on both sides;
    /// this does not replace its prior monetary/proof audit or scan ancestry.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn audit_b04_current_records(&mut self) -> Result<()> {
        self.audit_recovered_start_current_records()
    }
    /// Physical integrity of the same held recovered Start selection. Semantic
    /// audit reuse requires a private, nonserializable action owning its writer.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn audit_recovered_start_current_records(&mut self) -> Result<()> {
        self.ensure_committed()?;
        self.engine.audit()?;
        Ok(())
    }
    pub fn audit(&mut self) -> Result<()> {
        self.metadata()?;
        self.engine.audit()?;
        audit_credit_engine(&mut self.engine, &self.metadata)?;
        for (kind, expected) in [
            (HistoryKind::Operations, self.metadata.operation_count),
            (HistoryKind::Receipts, self.metadata.receipt_count),
            (HistoryKind::Events, self.metadata.event_count),
        ] {
            let mut cursor = None;
            let mut count = 0u64;
            loop {
                let page = self.history(
                    match kind {
                        HistoryKind::Operations => HistoryKind::Operations,
                        HistoryKind::Receipts => HistoryKind::Receipts,
                        HistoryKind::Events => HistoryKind::Events,
                    },
                    cursor.as_ref(),
                    32,
                )?;
                for item in &page.items {
                    count = count.checked_add(1).ok_or(WalletError::Limit)?;
                    let sequence = match item {
                        HistoryItem::Operation(record) => {
                            self.stream_blob(&record.bytes, &mut std::io::sink())?;
                            record.sequence
                        }
                        HistoryItem::Receipt(record) => {
                            self.stream_blob(&record.bytes, &mut std::io::sink())?;
                            record.sequence
                        }
                        HistoryItem::Event(record) => record.sequence,
                    };
                    if sequence != count {
                        return Err(WalletError::Artifact);
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
            if count != expected {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    fn check_admission_headroom(&mut self, objects: u64, heads: u64) -> Result<()> {
        // Publish prospective backing before any authorizing objects are
        // staged. A failed/uncertain admission leaves this conservative value.
        self.engine.raise_maintenance_space_requirement(
            objects.checked_add(heads).ok_or(WalletError::Arithmetic)?,
        )?;
        self.engine.check_admission_headroom(objects, heads)
    }
    fn publish_batch_space(&mut self, metadata: &Metadata) -> Result<()> {
        let prospective = maintenance_space_requirement(&encode(metadata)?)?;
        let selected = maintenance_space_requirement(&encode(
            self.committed_metadata.as_ref().unwrap_or(&self.metadata),
        )?)?;
        self.engine
            .raise_maintenance_space_requirement(prospective.max(selected))
    }
    fn publish_selected_space(&mut self) -> Result<()> {
        self.engine
            .set_maintenance_space_requirement(maintenance_space_requirement(&encode(
                &self.metadata,
            )?)?)
    }
    fn admission_credit(&mut self, id: Id, receipt_limit: u64) -> Result<CompletionCredit> {
        self.metadata()?;
        let credit = completion_credit(id, receipt_limit)?;
        if self.metadata.completion.ordinary_open >= self.metadata.admission.ordinary_active {
            return Err(WalletError::Limit);
        }
        let (objects, heads) = protected_space(&self.metadata)?;
        self.check_admission_headroom(
            objects
                .checked_add(credit_sum(&credit.objects, 0)?)
                .ok_or(WalletError::Arithmetic)?,
            heads
                .checked_add(credit_sum(&credit.heads, 0)?)
                .ok_or(WalletError::Arithmetic)?,
        )?;
        Ok(credit)
    }

    fn install_credit(&mut self, batch: &mut Batch, credit: CompletionCredit) -> Result<()> {
        if self
            .optional::<CompletionCredit>(current_key(b"completion/", &credit.id)?.as_bytes())?
            .is_some()
        {
            return Err(WalletError::Artifact);
        }
        let full_objects = credit_sum(&credit.objects, 0)?;
        let full_heads = credit_sum(&credit.heads, 0)?;
        let objects = credit_sum(&credit.objects, credit.done)?;
        let heads = credit_sum(&credit.heads, credit.done)?;
        let ledger = &mut batch.metadata.completion;
        ledger.object_consumed_highwater = ledger
            .object_consumed_highwater
            .checked_add(full_objects - objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.head_consumed_highwater = ledger
            .head_consumed_highwater
            .checked_add(full_heads - heads)
            .ok_or(WalletError::Arithmetic)?;
        ledger.object_remaining = ledger
            .object_remaining
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.head_remaining = ledger
            .head_remaining
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        ledger.object_assigned_highwater = ledger
            .object_assigned_highwater
            .checked_add(full_objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.head_assigned_highwater = ledger
            .head_assigned_highwater
            .checked_add(full_heads)
            .ok_or(WalletError::Arithmetic)?;
        ledger.ordinary_open = ledger
            .ordinary_open
            .checked_add(1)
            .ok_or(WalletError::Arithmetic)?;
        batch.retained(key(b"p/credit-assignment/", &credit.id), &credit)?;
        batch.current(current_key(b"completion/", &credit.id)?, &credit)
    }
    /// Charge only with the final coherent selected phase batch. Failed or
    /// uncertain blob/index writes retain old selected credit. Terminal native
    /// completion concludes all remaining phases; exact later evidence uses the
    /// reusable fixed emergency floor, never a new-work admission gate.
    fn charge_credit(
        &mut self,
        batch: &mut Batch,
        tx: Id,
        phase: usize,
        terminal: bool,
    ) -> Result<()> {
        if phase >= CREDIT_PHASES {
            return Err(WalletError::Artifact);
        }
        let id: Option<Id> = self.optional(&key(b"p/credit-owner/", &tx))?;
        let id = id.unwrap_or(tx);
        let credit_key = current_key(b"completion/", &id)?;
        let pending = batch
            .current
            .iter()
            .position(|(key, _)| key.as_bytes() == credit_key.as_bytes());
        let credit = match pending {
            Some(at) => Some(decode::<CompletionCredit>(&batch.current[at].1)?),
            None => self.optional::<CompletionCredit>(credit_key.as_bytes())?,
        };
        let Some(mut credit) = credit else {
            return self.charge_emergency(batch, phase);
        };
        if credit.id != id || credit.done & !15 != 0 {
            return Err(WalletError::Artifact);
        }
        if credit.done == 15 {
            return if terminal {
                Ok(())
            } else {
                self.charge_emergency(batch, phase)
            };
        }
        if credit.done & (1 << phase) != 0 {
            return Ok(());
        }
        let bits = if terminal { 15 } else { 1 << phase };
        let mut objects = 0u64;
        let mut heads = 0u64;
        for i in 0..CREDIT_PHASES {
            if bits & (1 << i) != 0 && credit.done & (1 << i) == 0 {
                objects = objects
                    .checked_add(credit.objects[i])
                    .ok_or(WalletError::Arithmetic)?;
                heads = heads
                    .checked_add(credit.heads[i])
                    .ok_or(WalletError::Arithmetic)?;
            }
        }
        let ledger = &mut batch.metadata.completion;
        ledger.object_remaining = ledger
            .object_remaining
            .checked_sub(objects)
            .ok_or(WalletError::Artifact)?;
        ledger.head_remaining = ledger
            .head_remaining
            .checked_sub(heads)
            .ok_or(WalletError::Artifact)?;
        ledger.object_consumed_highwater = ledger
            .object_consumed_highwater
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.head_consumed_highwater = ledger
            .head_consumed_highwater
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        credit.done |= bits;
        if credit.done == 15 {
            ledger.ordinary_open = ledger
                .ordinary_open
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
            batch.retained(key(b"p/credit-final/", &id), &credit)?;
            if let Some(at) = pending {
                batch.current.remove(at);
            }
            batch.bound()?;
            batch.removed.push(credit_key);
            Ok(())
        } else if let Some(at) = pending {
            batch.current[at].1 = encode(&credit)?;
            Ok(())
        } else {
            batch.current(credit_key, &credit)
        }
    }

    fn charge_emergency(&mut self, batch: &mut Batch, phase: usize) -> Result<()> {
        let credit = completion_credit([0; 32], MAX_BLOB)?;
        // Completed evidence loans do not create future obligations. Preserve
        // their separate highwater; fresh admissions always protect the floor.
        batch.metadata.completion.emergency_object_highwater = batch
            .metadata
            .completion
            .emergency_object_highwater
            .checked_add(credit.objects[phase])
            .ok_or(WalletError::Arithmetic)?;
        batch.metadata.completion.emergency_head_highwater = batch
            .metadata
            .completion
            .emergency_head_highwater
            .checked_add(credit.heads[phase])
            .ok_or(WalletError::Arithmetic)?;
        Ok(())
    }
    fn stage_blob(&mut self, reader: &mut impl Read, length: u64) -> Result<BlobRef> {
        if length == 0 || length > MAX_BLOB {
            return Err(WalletError::Limit);
        }
        let mut id = [0; 32];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| WalletError::Entropy)?;
        let chunks =
            u32::try_from(length.div_ceil(CHUNK as u64)).map_err(|_| WalletError::Limit)?;
        let mut remaining = length;
        let mut hash = Sha256::new();
        for index in 0..chunks {
            let size = CHUNK.min(usize::try_from(remaining).map_err(|_| WalletError::Limit)?);
            let mut raw = Zeroizing::new(vec![0; size]);
            reader
                .read_exact(&mut raw)
                .map_err(|_| WalletError::Artifact)?;
            hash.update(&raw);
            if self.engine.read(&chunk_key(&id, index))?.is_some() {
                return Err(WalletError::Artifact);
            }
            let mut transaction = self.engine.transaction()?;
            transaction.put_retained(&chunk_key(&id, index), &raw)?;
            transaction.set_metadata(&encode(&self.metadata)?)?;
            select_private(transaction)?;
            remaining -= size as u64;
        }
        let mut extra = [0; 1];
        if reader.read(&mut extra).map_err(|_| WalletError::Io)? != 0 {
            return Err(WalletError::Artifact);
        }
        let blob = BlobRef {
            id,
            length,
            chunks,
            digest: hash.finalize().into(),
        };
        let mut transaction = self.engine.transaction()?;
        transaction.put_retained(&key(b"p/blob/", &id), &encode(&blob)?)?;
        transaction.set_metadata(&encode(&self.metadata)?)?;
        select_private(transaction)?;
        Ok(blob)
    }
    fn blob_equals(&mut self, blob: &BlobRef, bytes: &[u8]) -> Result<bool> {
        if blob.length != bytes.len() as u64 || blob.digest != Id::from(Sha256::digest(bytes)) {
            return Ok(false);
        }
        struct Compare<'a> {
            expected: &'a [u8],
            offset: usize,
            equal: bool,
        }
        impl Write for Compare<'_> {
            fn write(&mut self, actual: &[u8]) -> std::io::Result<usize> {
                let end = self
                    .offset
                    .checked_add(actual.len())
                    .ok_or(std::io::ErrorKind::InvalidData)?;
                self.equal &= self.expected.get(self.offset..end) == Some(actual);
                self.offset = end;
                Ok(actual.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut comparison = Compare {
            expected: bytes,
            offset: 0,
            equal: true,
        };
        self.stream_blob(blob, &mut comparison)?;
        Ok(comparison.equal && comparison.offset == bytes.len())
    }

    /// Negative fixture only: irreversibly guard an actual current Joint state.
    /// It imports no unknown private history and provides no recovery assurance.
    #[cfg(test)]
    pub(crate) fn test_enable_seed_guard(&mut self) -> Result<()> {
        self.ensure_committed()?;
        let mut batch = self.batch();
        batch.metadata.seed_only_guard = true;
        self.commit(batch)
    }

    fn batch(&self) -> Batch {
        Batch {
            metadata: self.metadata.clone(),
            retained: Vec::new(),
            current: Vec::new(),
            removed: Vec::new(),
        }
    }
    fn commit(&mut self, batch: Batch) -> Result<()> {
        #[cfg(feature = "pndr-send-candidate")]
        let preserve_dpos_audit = {
            let prefix = CurrentIndexKey::new(b"dpos-")?;
            self.dpos_owner_checked_generation == Some(self.engine.generation())
                && !batch
                    .retained
                    .iter()
                    .any(|(k, _)| k.starts_with(b"p/dpos-"))
                && !batch
                    .current
                    .iter()
                    .any(|(k, _)| k.as_bytes().starts_with(prefix.as_bytes()))
                && !batch
                    .removed
                    .iter()
                    .any(|k| k.as_bytes().starts_with(prefix.as_bytes()))
        };
        #[cfg(feature = "pndr-send-candidate")]
        {
            self.dpos_owner_checked_generation = None;
        }
        batch.metadata.validate()?;
        indexed_store::history_stage("BATCH_BACKING", self.publish_batch_space(&batch.metadata))?;
        let raw = encode(&batch.metadata)?;
        if raw.len() > indexed_store::MAX_METADATA {
            return Err(WalletError::Limit);
        }
        // Check every retained identity before acquiring the draft transaction.
        // This bounded batch never edits an existing retained history identity.
        for (key, value) in &batch.retained {
            if self
                .engine
                .read(key)?
                .is_some_and(|old| old.as_slice() != value.as_slice())
            {
                return Err(WalletError::Artifact);
            }
        }
        let overlay = self.engine.history_overlay_active();
        let mut transaction = if overlay {
            self.engine.history_overlay_transaction()?
        } else {
            self.engine.transaction()?
        };
        for (key, value) in batch.retained {
            indexed_store::history_stage(
                "RETAINED_RECORD",
                transaction.put_retained(&key, &value),
            )?;
        }
        for (key, value) in batch.current {
            indexed_store::history_stage("CURRENT_RECORD", transaction.put_current(&key, &value))?;
        }
        for key in batch.removed {
            transaction.remove_current(&key)?;
        }
        transaction.set_metadata(&raw)?;
        if overlay {
            transaction.commit_history_overlay()?;
        } else {
            indexed_store::history_stage("PRIVATE_SELECTION", select_private(transaction))?;
        }
        self.metadata = batch.metadata;
        #[cfg(feature = "pndr-send-candidate")]
        if preserve_dpos_audit {
            self.dpos_owner_checked_generation = Some(self.engine.generation());
        }
        if !self.synchronizing() && !self.engine.coherent_update_pending() {
            self.publish_selected_space()?;
        }
        Ok(())
    }
    fn optional<T: DeserializeOwned>(&mut self, key: &[u8]) -> Result<Option<T>> {
        self.engine.read(key)?.map(|raw| decode(&raw)).transpose()
    }
    fn required<T: DeserializeOwned>(&mut self, key: &[u8]) -> Result<T> {
        self.optional(key)?.ok_or(WalletError::Artifact)
    }
}

fn audit_credit_engine(engine: &mut IndexedStore, metadata: &Metadata) -> Result<()> {
    let prefix = CurrentIndexKey::new(b"completion/")?;
    let mut cursor = None;
    let mut objects = 0u64;
    let mut heads = 0u64;
    let mut ordinary = 0u16;
    loop {
        let page = engine.prefix(
            prefix.as_bytes(),
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let credit: CompletionCredit = decode(&raw)?;
            if row != current_key(b"completion/", &credit.id)?.as_bytes()
                || credit.done & !15 != 0
                || credit.done == 15
            {
                return Err(WalletError::Artifact);
            }
            let assigned: CompletionCredit = decode(
                &engine
                    .read(&key(b"p/credit-assignment/", &credit.id))?
                    .ok_or(WalletError::Artifact)?,
            )?;
            if assigned.id != credit.id
                || assigned.objects != credit.objects
                || assigned.heads != credit.heads
            {
                return Err(WalletError::Artifact);
            }
            objects = objects
                .checked_add(credit_sum(&credit.objects, credit.done)?)
                .ok_or(WalletError::Arithmetic)?;
            heads = heads
                .checked_add(credit_sum(&credit.heads, credit.done)?)
                .ok_or(WalletError::Arithmetic)?;
            ordinary = ordinary.checked_add(1).ok_or(WalletError::Arithmetic)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let ledger = &metadata.completion;
    if objects != ledger.object_remaining
        || heads != ledger.head_remaining
        || ordinary != ledger.ordinary_open
    {
        return Err(WalletError::Artifact);
    }
    // Lifetime highwaters are independently checked against exact immutable
    // assignments and current/final credits during explicit backup audit only.
    let mut cursor = None;
    let mut assigned_objects = 0u64;
    let mut assigned_heads = 0u64;
    loop {
        let page = engine.prefix(
            b"p/credit-assignment/",
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let assigned: CompletionCredit = decode(&raw)?;
            if row != key(b"p/credit-assignment/", &assigned.id) || assigned.done & !15 != 0 {
                return Err(WalletError::Artifact);
            }
            let raw = engine
                .read(current_key(b"completion/", &assigned.id)?.as_bytes())?
                .or(engine.read(&key(b"p/credit-final/", &assigned.id))?)
                .ok_or(WalletError::Artifact)?;
            let current: CompletionCredit = decode(&raw)?;
            if current.id != assigned.id
                || current.objects != assigned.objects
                || current.heads != assigned.heads
                || current.done & !15 != 0
                || current.done & assigned.done != assigned.done
            {
                return Err(WalletError::Artifact);
            }
            assigned_objects = assigned_objects
                .checked_add(credit_sum(&assigned.objects, 0)?)
                .ok_or(WalletError::Arithmetic)?;
            assigned_heads = assigned_heads
                .checked_add(credit_sum(&assigned.heads, 0)?)
                .ok_or(WalletError::Arithmetic)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if assigned_objects != ledger.object_assigned_highwater
        || assigned_heads != ledger.head_assigned_highwater
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

fn encode<T: Serialize>(data: &T) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(
        serde_json::to_vec(&Record {
            schema: DOMAIN.into(),
            data,
        })
        .map_err(|_| WalletError::Artifact)?,
    );
    if raw.len() > indexed_store::MAX_VALUE {
        return Err(WalletError::Limit);
    }
    Ok(raw)
}
fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<T> {
    let record: Record<T> = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    if record.schema != DOMAIN {
        return Err(WalletError::Artifact);
    }
    Ok(record.data)
}
fn key(prefix: &[u8], id: &Id) -> Vec<u8> {
    let mut key = prefix.to_vec();
    key.extend(id);
    key
}
fn sequence_key(prefix: &[u8], sequence: u64) -> Vec<u8> {
    let mut key = prefix.to_vec();
    key.extend(sequence.to_be_bytes());
    key
}
fn current_key(prefix: &[u8], id: &Id) -> Result<CurrentIndexKey> {
    let mut suffix = prefix.to_vec();
    suffix.extend(id);
    CurrentIndexKey::new(&suffix)
}
fn state_key(tx: &Id) -> Result<CurrentIndexKey> {
    current_key(b"state/", tx)
}
fn lock_key(nf: &Id) -> Result<CurrentIndexKey> {
    current_key(b"lock/", nf)
}
fn chunk_key(id: &Id, index: u32) -> Vec<u8> {
    let mut key = key(b"p/chunk/", id);
    key.extend(index.to_be_bytes());
    key
}
fn validate_blob(blob: &BlobRef) -> Result<()> {
    if blob.length == 0
        || blob.length > MAX_BLOB
        || u64::from(blob.chunks) != blob.length.div_ceil(CHUNK as u64)
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

/// Select current private data under the existing protected Joint lease.
/// Coherent history updates remain provisional until their final public commit.
fn select_private(transaction: indexed_store::Transaction<'_>) -> Result<u64> {
    transaction.commit()
}

fn runtime_key(logical: &[u8]) -> Result<CurrentIndexKey> {
    if logical.is_empty() || logical.len() > 80 {
        return Err(WalletError::Limit);
    }
    let mut suffix = b"runtime/".to_vec();
    suffix.extend(logical);
    CurrentIndexKey::new(&suffix)
}

/// Worker-only read audit. It accepts an immutable engine without joint lease
/// and neither installs public authority nor constructs financial commands.
/// Strict publication-only extension: history is not sufficient if selected
/// private state silently discards the original keys or monotonic obligations.
pub(crate) fn audit_publication_metadata_retention(current: &[u8], previous: &[u8]) -> Result<()> {
    let current: Metadata = decode(current)?;
    let previous: Metadata = decode(previous)?;
    current.validate()?;
    previous.validate()?;
    if current.schema != previous.schema
        || current.seed != previous.seed
        || current.network != previous.network
        || current.profile != previous.profile
        || encode(&current.binding)? != encode(&previous.binding)?
        || (previous.seed_only_guard && !current.seed_only_guard)
        || (previous.contradiction_guard && !current.contradiction_guard)
        || (previous.contradiction.is_some() && current.contradiction != previous.contradiction)
    {
        return Err(WalletError::JournalRollback);
    }
    for (old, new) in [
        (previous.operation_count, current.operation_count),
        (previous.receipt_count, current.receipt_count),
        (previous.event_count, current.event_count),
        (previous.intent_count, current.intent_count),
        (previous.public_scan_count, current.public_scan_count),
        (
            previous.completion.object_assigned_highwater,
            current.completion.object_assigned_highwater,
        ),
        (
            previous.completion.object_consumed_highwater,
            current.completion.object_consumed_highwater,
        ),
        (
            previous.completion.head_assigned_highwater,
            current.completion.head_assigned_highwater,
        ),
        (
            previous.completion.head_consumed_highwater,
            current.completion.head_consumed_highwater,
        ),
        (
            previous.completion.emergency_object_highwater,
            current.completion.emergency_object_highwater,
        ),
        (
            previous.completion.emergency_head_highwater,
            current.completion.emergency_head_highwater,
        ),
    ] {
        if old > new {
            return Err(WalletError::JournalRollback);
        }
    }
    for (old, new) in [
        (&previous.observed_floor, &current.observed_floor),
        (&previous.private_floor, &current.private_floor),
    ] {
        if let Some(old) = old {
            if new.as_ref().is_none_or(|new| {
                new.height < old.height
                    || (new.height == old.height && new.state_hash != old.state_hash)
            }) {
                return Err(WalletError::JournalRollback);
            }
        }
    }
    Ok(())
}
pub(crate) fn audit_export_engine(engine: &mut IndexedStore) -> Result<()> {
    let metadata: Metadata = decode(engine.metadata()?)?;
    metadata.validate()?;
    engine.audit()?;
    audit_credit_engine(engine, &metadata)?;
    for (prefix, expected, kind) in [
        (OP_SEQUENCE, metadata.operation_count, 0u8),
        (RECEIPT_SEQUENCE, metadata.receipt_count, 1),
        (EVENT_SEQUENCE, metadata.event_count, 2),
    ] {
        let mut cursor = None;
        let mut count = 0u64;
        loop {
            let page = engine.prefix(prefix, cursor.as_ref(), 32, indexed_store::MAX_PAGE_BYTES)?;
            for (rowkey, raw) in page.rows {
                count = count.checked_add(1).ok_or(WalletError::Limit)?;
                if rowkey != sequence_key(prefix, count) {
                    return Err(WalletError::Artifact);
                }
                if kind == 2 {
                    let event: EventRecord = decode(&raw)?;
                    if event.sequence != count {
                        return Err(WalletError::Artifact);
                    }
                } else {
                    let tx: Id = decode(&raw)?;
                    let record = engine
                        .read(&key(if kind == 0 { b"p/op/" } else { b"p/receipt/" }, &tx))?
                        .ok_or(WalletError::Artifact)?;
                    let (actual, sequence, blob) = if kind == 0 {
                        let op: OperationRecord = decode(&record)?;
                        validate_blob(&op.bytes)?;
                        if op.bytes.length > cec_nam::operation::MAX_CANDIDATE as u64 {
                            return Err(WalletError::Artifact);
                        }
                        let inputless = if op.owned_real_inputs.is_empty() {
                            let mut bytes = Zeroizing::new(Vec::new());
                            for index in 0..op.bytes.chunks {
                                bytes.extend_from_slice(
                                    &engine
                                        .read(&chunk_key(&op.bytes.id, index))?
                                        .ok_or(WalletError::Artifact)?,
                                );
                            }
                            (op.candidate_scope.is_empty() && nam_inputless_bytes(&bytes, op.tx))
                                || nam_protected_only_bytes(&bytes, op.tx, &op.candidate_scope)
                        } else {
                            false
                        };
                        if (op.owned_real_inputs.is_empty() && !inputless)
                            || op.owned_real_inputs.len() > cec_nam::note::INPUTS
                            || (!inputless && !valid_scope(&op.owned_real_inputs))
                            || (!valid_scope(&op.candidate_scope) && !inputless)
                            || op
                                .owned_real_inputs
                                .iter()
                                .any(|nf| !op.candidate_scope.contains(nf))
                        {
                            return Err(WalletError::Artifact);
                        }
                        (op.tx, op.sequence, op.bytes)
                    } else {
                        let receipt: ReceiptRecord = decode(&record)?;
                        if !valid_scope(&receipt.candidate_scope) {
                            return Err(WalletError::Artifact);
                        }
                        (receipt.tx, receipt.sequence, receipt.bytes)
                    };
                    if actual != tx || sequence != count {
                        return Err(WalletError::Artifact);
                    }
                    audit_blob_engine(engine, &blob)?;
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if count != expected {
            return Err(WalletError::Artifact);
        }
    }
    for sequence in 1..=metadata.intent_count {
        let raw = engine
            .read(&sequence_key(b"p/intent-seq/", sequence))?
            .ok_or(WalletError::Artifact)?;
        let id: Id = decode(&raw)?;
        let raw = engine
            .read(&key(b"p/intent/", &id))?
            .ok_or(WalletError::Artifact)?;
        let intent: IntentData = decode(&raw)?;
        #[cfg(feature = "pndr-send-candidate")]
        let inputless = if intent.inputs.is_empty() {
            let raw = engine
                .read(&key(b"p/nam-send-request/", &id))?
                .ok_or(WalletError::Artifact)?;
            let request: pndr_send_store::SendRequestData = decode(&raw)?;
            request.allows_no_inputs() && request.matches_intent(&intent)?
        } else {
            false
        };
        #[cfg(not(feature = "pndr-send-candidate"))]
        let inputless = false;
        if intent.id != id
            || intent.sequence != sequence
            || (intent.inputs.is_empty() && !inputless)
            || intent.inputs.len() > cec_nam::note::INPUTS
            || intent.receiver.len() != 32
            || intent.witnesses.len() != intent.inputs.len()
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
        {
            return Err(WalletError::Artifact);
        }
    }
    Ok(())
}
fn audit_blob_engine(engine: &mut IndexedStore, blob: &BlobRef) -> Result<()> {
    validate_blob(blob)?;
    let descriptor = engine
        .read(&key(b"p/blob/", &blob.id))?
        .ok_or(WalletError::Artifact)?;
    let stored: BlobRef = decode(&descriptor)?;
    if stored != *blob {
        return Err(WalletError::Artifact);
    }
    let mut digest = Sha256::new();
    let mut length = 0u64;
    for index in 0..blob.chunks {
        let raw = engine
            .read(&chunk_key(&blob.id, index))?
            .ok_or(WalletError::Artifact)?;
        let expected =
            CHUNK.min(usize::try_from(blob.length - length).map_err(|_| WalletError::Limit)?);
        if raw.len() != expected {
            return Err(WalletError::Artifact);
        }
        digest.update(&raw);
        length += raw.len() as u64;
    }
    if length != blob.length || Id::from(digest.finalize()) != blob.digest {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

/// Bound both current explicit receipt grammars before blob allocation:
/// ordinary certificates and complete target-first conditional groups.
pub(crate) fn receipt_parser_max(roster: &cec_core::certificate::Roster) -> Result<usize> {
    let certificate =
        cec_core::certificate::Certificate::max_size(roster).map_err(|_| WalletError::Receipt)?;
    cec_nam::operation::MAX_CANDIDATE
        .checked_add(
            certificate
                .checked_mul(cec_nam::note::INPUTS)
                .ok_or(WalletError::Receipt)?,
        )
        .and_then(|bytes| bytes.checked_add(12))
        .map(|bytes| {
            bytes
                .max(cec_core::conditional::MAX_GROUP_BYTES)
                .min(MAX_BLOB as usize)
        })
        .ok_or(WalletError::Receipt)
}

#[cfg(test)]
#[path = "wallet_store_codec_tests.rs"]
mod codec_tests;

// Current format selection is explicit and rejects unsupported descriptors.
fn nam_inputless_bytes(bytes: &[u8], tx: Id) -> bool {
    cec_nam::operation::Candidate::decode(bytes).is_ok_and(|c| {
        c.identity().ok() == Some(tx)
            && c.body.nullifiers.is_empty()
            && matches!(
                c.body.kind,
                cec_nam::operation::Kind::Register { .. }
                    | cec_nam::operation::Kind::Mint { .. }
                    | cec_nam::operation::Kind::Rotate { .. }
            )
    })
}
// Structural storage shape only. The owner verifies the proof and the typed
// retained escrow/N reservation before this ordinary operation is installed.
// N remains in the candidate scope, never in owned ordinary note inputs.
fn nam_protected_only_bytes(bytes: &[u8], tx: Id, scope: &[Id]) -> bool {
    cec_nam::operation::Candidate::decode(bytes).is_ok_and(|c| {
        let cec_nam::operation::Kind::Swap { ref statement } = c.body.kind else {
            return false;
        };
        let Ok(s) = cec_nam::swap::Statement::decode(statement) else {
            return false;
        };
        c.identity().ok() == Some(tx)
            && c.body.fee == 0
            && s.branch != cec_nam::swap::Branch::Funding
            && scope == [s.consumption.bytes()]
            && c.body.nullifiers == s.nullifiers
            && c.body.nullifiers.len() == 1
            && c.body.nullifiers[0] == s.consumption
    })
}
fn valid_scope(scope: &[Id]) -> bool {
    !scope.is_empty()
        && scope.len() <= cec_nam::note::INPUTS
        && scope.iter().all(|v| *v != [0; 32])
        && scope
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == scope.len()
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "dpos_mixed_tests.rs"]
mod dpos_mixed_tests;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
#[path = "ordinary_balances_tests.rs"]
mod ordinary_balances_tests;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "assets_owning_tests.rs"]
mod assets_owning_tests;

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "swaps_s18_receipts_tests.rs"]
mod s18_receipts_tests;
