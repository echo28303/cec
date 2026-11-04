//! Inactive wallet-private domain storage. These DTOs retain data; none is a
//! verified replay, authenticated finality or note-spendability capability.
//! The owning Wallet must validate genuine payments/receipts/notes before use.
#[cfg(feature = "pndr-send-candidate")]
#[path = "dpos_owner_store.rs"]
pub(crate) mod dpos_owner_store;
#[cfg(feature = "pndr-recovery-candidate")]
#[path = "pndr_recovery.rs"]
pub(crate) mod pndr_recovery;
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
pub(crate) const DOMAIN: &str = "cec-private-wallet-nam-v3";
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
    pub fee: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub ordinary_active: u16,
    pub recovery_reserve: u16,
}
impl Admission {
    fn validate(&self) -> Result<()> {
        if self.ordinary_active == 0
            || self.ordinary_active > 4096
            || self.recovery_reserve == 0
            || self.recovery_reserve > 1024
        {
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
    pub recovery_open: u16,
    pub emergency_object_highwater: u64,
    pub emergency_head_highwater: u64,
    /// Independently backed future children of EVERY admitted original. These
    /// bytes are not available to ordinary admission; child draw moves them into
    /// its completion credit. Invalidation never restores drawn allowances.
    pub future_object_remaining: u64,
    pub future_head_remaining: u64,
    pub future_object_assigned_highwater: u64,
    pub future_head_assigned_highwater: u64,
    pub future_object_drawn_highwater: u64,
    pub future_head_drawn_highwater: u64,
    pub future_object_released_highwater: u64,
    pub future_head_released_highwater: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionCredit {
    id: Id,
    recovery: bool,
    objects: [u64; CREDIT_PHASES],
    heads: [u64; CREDIT_PHASES],
    done: u8,
    recovery_root: Option<Id>,
    draw_sequence: u32,
}
/// DATA accounting only; cannot authorize a payment. One initial child is
/// backed for each original using its actual roster receipt bound. Permission
/// to attempt more candidates requires a durable, headroom-backed expansion.
const MAX_RECOVERY_CANDIDATES: u32 = 256;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBudget {
    root: Id,
    unit_objects: u64,
    unit_heads: u64,
    assigned: u32,
    drawn: u32,
    closed: bool,
}
impl RecoveryBudget {
    fn remaining(&self) -> Result<(u64, u64)> {
        if self.assigned == 0
            || self.assigned > MAX_RECOVERY_CANDIDATES
            || self.drawn > self.assigned
            || self.unit_objects == 0
            || self.unit_heads == 0
        {
            return Err(WalletError::Artifact);
        }
        let count = if self.closed {
            0
        } else {
            self.assigned - self.drawn
        };
        Ok((
            self.unit_objects
                .checked_mul(u64::from(count))
                .ok_or(WalletError::Arithmetic)?,
            self.unit_heads
                .checked_mul(u64::from(count))
                .ok_or(WalletError::Arithmetic)?,
        ))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryTopup {
    root: Id,
    added: u32,
    total: u32,
    objects: u64,
    heads: u64,
}
fn recovery_unit(credit: &CompletionCredit) -> Result<(u64, u64)> {
    // Include the reservation batch itself as well as all child completion
    // phases. Child admission therefore needs no additional free-space gate.
    Ok((
        credit_sum(&credit.objects, 0)?
            .checked_add(CREDIT_ROW_OBJECT * MAX_BATCH_WRITES as u64)
            .ok_or(WalletError::Arithmetic)?,
        credit_sum(&credit.heads, 0)?
            .checked_add(CREDIT_HEAD_COMMIT)
            .ok_or(WalletError::Arithmetic)?,
    ))
}
fn future_total(ledger: &CompletionBudget) -> Result<(u64, u64)> {
    let objects = ledger
        .future_object_assigned_highwater
        .checked_sub(ledger.future_object_drawn_highwater)
        .and_then(|n| n.checked_sub(ledger.future_object_released_highwater));
    let heads = ledger
        .future_head_assigned_highwater
        .checked_sub(ledger.future_head_drawn_highwater)
        .and_then(|n| n.checked_sub(ledger.future_head_released_highwater));
    if objects != Some(ledger.future_object_remaining)
        || heads != Some(ledger.future_head_remaining)
    {
        return Err(WalletError::Artifact);
    }
    Ok((ledger.future_object_remaining, ledger.future_head_remaining))
}
fn protected_space(metadata: &Metadata) -> Result<(u64, u64)> {
    let (future_objects, future_heads) = future_total(&metadata.completion)?;
    let emergency = completion_credit([0; 32], false, MAX_BLOB)?;
    Ok((
        metadata
            .completion
            .object_remaining
            .checked_add(future_objects)
            .and_then(|n| n.checked_add(metadata.swap_credit_objects))
            .and_then(|n| n.checked_add(metadata.native_control_objects))
            .and_then(|n| n.checked_add(credit_sum(&emergency.objects, 0).ok()?))
            .and_then(|n| n.checked_add(CREDIT_ROW_OBJECT * MAX_BATCH_WRITES as u64))
            .ok_or(WalletError::Arithmetic)?,
        metadata
            .completion
            .head_remaining
            .checked_add(future_heads)
            .and_then(|n| n.checked_add(metadata.swap_credit_heads))
            .and_then(|n| n.checked_add(metadata.native_control_heads))
            .and_then(|n| n.checked_add(credit_sum(&emergency.heads, 0).ok()?))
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
fn completion_credit(id: Id, recovery: bool, receipt_limit: u64) -> Result<CompletionCredit> {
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
    let proof = phase(cec_crypto::PAYMENT_BYTES as u64)?;
    let receipt = phase(receipt_limit)?;
    let terminal = phase(1)?;
    Ok(CompletionCredit {
        id,
        recovery,
        objects: [proof.0, receipt.0, terminal.0, receipt.0],
        heads: [proof.1, receipt.1, terminal.1, receipt.1],
        done: 0,
        recovery_root: None,
        draw_sequence: 0,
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

// Private bounded runtime completion accounting; these identities grant no
// native authority. Every selected control has its own backing, including a
// recipient with no locally prepared escrow. Credits are logical free-space
// reservations, never a physical allocation or a disk availability guarantee.
const NATIVE_CONTROL_LIMIT: u16 = 512;
const NATIVE_CONTROL_CATEGORY_LIMIT: u16 = 128;
const NATIVE_DISPATCH_LIMIT: u16 = 128;
const NATIVE_CONTROL_EVENT_LIMIT: u16 = 2 * NATIVE_DISPATCH_LIMIT + 3;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeControlIdentity {
    pub id: Id,
    pub agreement: Id,
    pub payload: Id,
    pub lock_id: Id,
    pub action: u8,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum NativeControlPhase {
    Queue,
    ReserveRefund { funding: Id },
    Select { generation: u64 },
    Result { generation: u64 },
    Terminal,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeControlBudget {
    identity: NativeControlIdentity,
    category: u8,
    reserved: bool,
    reserved_from: Option<Id>,
    sequence: u16,
    attempts: u16,
    generation: u64,
    result_pending: bool,
    terminal: bool,
    assigned: u16,
    drawn: u16,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeControlEvent {
    phase: NativeControlPhase,
    budget: NativeControlBudget,
}
pub(crate) fn future_refund_identity(
    fund: &NativeControlIdentity,
) -> Result<NativeControlIdentity> {
    let payload = cec_core::swap::Control::Refund {
        lock_id: fund.lock_id,
    }
    .encode_entry()
    .map_err(|_| WalletError::Artifact)?;
    let payload: Id = Sha256::digest(payload).into();
    let mut h = Sha256::new();
    h.update(b"CEC-WALLET-NATIVE-OUTBOX-v1\0");
    h.update(fund.agreement);
    h.update(payload);
    Ok(NativeControlIdentity {
        id: h.finalize().into(),
        agreement: fund.agreement,
        payload,
        lock_id: fund.lock_id,
        action: 2,
    })
}
fn native_commit_unit() -> Result<(u64, u64)> {
    Ok((
        CREDIT_ROW_OBJECT
            .checked_mul(MAX_BATCH_WRITES as u64)
            .and_then(|v| v.checked_add(CREDIT_MANIFEST_OBJECT))
            .ok_or(WalletError::Arithmetic)?,
        CREDIT_HEAD_COMMIT,
    ))
}
fn advance_native_budget(b: &mut NativeControlBudget, phase: NativeControlPhase) -> Result<()> {
    if b.identity.action > 2 || b.attempts > NATIVE_DISPATCH_LIMIT || b.drawn > b.assigned {
        return Err(WalletError::Artifact);
    }
    match phase {
        NativeControlPhase::Queue => {
            if b.sequence == 0 {
                b.assigned = 3;
            } else if b.reserved && b.identity.action == 2 {
                // Funding reserved this future protective queue's publication.
                b.reserved = false;
                b.drawn += 1;
            } else {
                return Err(WalletError::Artifact);
            }
        }
        NativeControlPhase::ReserveRefund { funding } => {
            if b.sequence != 0 || b.identity.action != 2 || b.category != 2 {
                return Err(WalletError::Artifact);
            }
            b.assigned = 4;
            b.reserved = true;
            b.reserved_from = Some(funding);
        }
        NativeControlPhase::Select { generation } => {
            if b.terminal
                || b.attempts >= NATIVE_DISPATCH_LIMIT
                || generation == 0
                || (b.attempts != 0 && generation <= b.generation)
            {
                return Err(WalletError::Limit);
            }
            if b.attempts != 0 {
                // An abandoned result keeps its reserved credit after a crash;
                // fresh retry admission never restores/draws that allowance.
                b.assigned = b.assigned.checked_add(2).ok_or(WalletError::Arithmetic)?;
            }
            b.attempts += 1;
            b.generation = generation;
            b.result_pending = true;
            b.drawn += 1;
        }
        NativeControlPhase::Result { generation } => {
            if b.terminal || !b.result_pending || b.generation != generation {
                return Err(WalletError::Artifact);
            }
            b.result_pending = false;
            b.drawn += 1;
        }
        NativeControlPhase::Terminal => {
            if b.terminal {
                return Err(WalletError::Artifact);
            }
            b.terminal = true;
            b.drawn += 1;
        }
    }
    b.sequence = b.sequence.checked_add(1).ok_or(WalletError::Arithmetic)?;
    if b.drawn > b.assigned || b.sequence > NATIVE_CONTROL_EVENT_LIMIT {
        return Err(WalletError::Artifact);
    }
    Ok(())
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
    pub recovery_v2: bool,
    pub next_receiver: [u8; 11],
    pub next_change: [u8; 11],
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    pub contradiction: Option<Id>,
    pub observed_floor: Option<CursorData>,
    pub private_floor: Option<CursorData>,
    pub operation_count: u64,
    pub receipt_count: u64,
    pub event_count: u64,
    pub intent_count: u64,
    pub resolution_cursor: u64,
    pub public_scan_count: u64,
    #[serde(default)]
    pub swap_scan_count: u64,
    #[serde(default)]
    pub swap_credit_objects: u64,
    #[serde(default)]
    pub swap_credit_heads: u64,
    #[serde(default)]
    pub swap_count: u16,
    #[serde(default)]
    pub native_control_count: u16,
    #[serde(default)]
    pub native_control_objects: u64,
    #[serde(default)]
    pub native_control_heads: u64,
    #[serde(default)]
    pub native_control_counts: [u16; 4],
    pub active_ordinary: u16,
    pub active_recovery: u16,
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
        future_total(&self.completion)?;
        if self
            .completion
            .object_assigned_highwater
            .checked_sub(self.completion.object_consumed_highwater)
            != Some(self.completion.object_remaining)
            || self
                .completion
                .head_assigned_highwater
                .checked_sub(self.completion.head_consumed_highwater)
                != Some(self.completion.head_remaining)
            || self.completion.ordinary_open > self.admission.ordinary_active
            || self.completion.recovery_open > self.admission.recovery_reserve
            || self.completion.ordinary_open != self.active_ordinary
            || self.completion.recovery_open != self.active_recovery
        {
            return Err(WalletError::Artifact);
        }
        if self.schema != DOMAIN
            || self.swap_count > 128
            || self.native_control_count > NATIVE_CONTROL_LIMIT
            || self
                .native_control_counts
                .iter()
                .any(|n| *n > NATIVE_CONTROL_CATEGORY_LIMIT)
            || self
                .native_control_counts
                .iter()
                .map(|n| u32::from(*n))
                .sum::<u32>()
                != u32::from(self.native_control_count)
            || self.active_ordinary > self.admission.ordinary_active
            || self.active_recovery > self.admission.recovery_reserve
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
    pub original: Option<Id>,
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
    Recovered,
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
    pub current_child: Option<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChildInvalidationData {
    pub child: Id,
    pub nullifier: Id,
    pub spending_tx: Id,
    pub height: u64,
    pub state_hash: Id,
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TerminalConflictData {
    pub original: Id,
    pub consumed: Vec<OwnedSpendData>,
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
/// Native winners of an unpublished ordinary intent's owned real notes.
/// No original monetary transaction exists, and this DATA cannot create one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TerminalPreparedData {
    pub intent: Id,
    pub consumed: Vec<OwnedSpendData>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lineage {
    original: Id,
    child_count: u64,
    live_child: Option<Id>,
}

/// Validated note components must later be reconstructed and checked by Wallet.
/// There is deliberately no spendable/verified field or constructor here.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteData {
    pub origin: Id,
    pub action: u8,
    pub nullifier: Id,
    pub commitment: Id,
    pub recipient: Vec<u8>,
    pub value: u64,
    pub rho: Id,
    pub rseed: Id,
    pub note_version: u8,
    pub internal: bool,
    pub position: Option<u64>,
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
    Operation { tx: Id, original: Option<Id> },
    Receipt { tx: Id },
    Counter { internal: bool, used: [u8; 11] },
    State { tx: Id, state: CurrentState },
    Note { nullifier: Id },
    Contradiction { receipt: Id },
    Intent { intent: Id },
    IntentProved { intent: Id, tx: Id },
    Invalidation { child: Id, height: u64 },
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
    pub original: Option<Id>,
    pub snapshot: CursorData,
    pub anchor: Id,
    pub inputs: Vec<Id>,
    pub receiver: Vec<u8>,
    pub amount: u64,
    pub change: u64,
    pub change_index: Option<[u8; 11]>,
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

/// Native escrow has its own authorization domain. Never interpret this row as
/// an ordinary or recovery payment intent; its original inputs stay locked even
/// when the frozen outputs are released or a transport result is lost.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapIntentData {
    pub id: Id,
    pub request_digest: Id,
    pub terms: Vec<u8>,
    pub claim_receiver: Vec<u8>,
    pub refund_receiver: Vec<u8>,
    pub amount: u64,
    pub inputs: [Id; 2],
    pub witnesses: Vec<WitnessData>,
    pub anchor: Id,
    pub snapshot: CursorData,
    pub selection_hash: Id,
    pub change: u64,
    pub change_index: [u8; 11],
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapOutboxData {
    pub id: Id,
    pub request_digest: Id,
    pub lock_id: Id,
    pub inputs: [Id; 2],
    pub bytes: Vec<u8>,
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
    committed_generation: u64,
    #[cfg(test)]
    final_operation_failure: Option<(Id, indexed_store::Failpoint, Option<std::fs::File>)>,
    #[cfg(test)]
    intent_reservation_failure: Option<(Id, indexed_store::Failpoint)>,
}
impl WalletStore {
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
            || self.metadata.active_recovery != 0
            || self.metadata.completion.ordinary_open != 0
            || self.metadata.completion.recovery_open != 0
        {
            return Err(WalletError::Busy);
        }
        let mut batch = self.batch();
        batch.metadata.admission = Admission {
            ordinary_active: 1,
            recovery_reserve: 1,
        };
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
            committed_generation: generation,
            #[cfg(test)]
            final_operation_failure: None,
            #[cfg(test)]
            intent_reservation_failure: None,
        };
        store.audit()?;
        audit_export_engine(&mut store.engine)?;
        pndr_recovery::audit_joint_keys(&mut store)?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_send()?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_contacts()?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_pndr_workflow_data(expected, wallet)?;
        crate::runtime_backend::audit_pndr_runtime_data(&mut store, wallet)?;
        #[cfg(feature = "pndr-send-candidate")]
        store.audit_dpos_owner()?;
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
        fee: u64,
    ) -> Result<()> {
        self.ensure_committed()?;
        let m = self.metadata()?;
        let b = m.binding.as_ref().ok_or(WalletError::Network)?;
        if m.schema != DOMAIN
            || m.network != expected.network
            || m.profile != expected.profile
            || b.config != expected.config
            || b.genesis != expected.genesis
            || b.fee != fee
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
    /// Bounded private chunks remain unselected. Native-owning WalletV2 checks
    /// each note and spent reference against the opaque completed replay first.
    fn staging_domain<T>(&mut self, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if !self.synchronizing() || !self.engine.coherent_update_pending() {
            return Err(WalletError::Busy);
        }
        let committed = self.committed_metadata.take().ok_or(WalletError::Busy)?;
        let result = action(self);
        self.committed_metadata = Some(committed);
        result
    }
    pub(crate) fn scan_note(&mut self, nf: &Id) -> Result<Option<NoteData>> {
        self.staging_domain(|s| s.note_data(nf))
    }
    pub(crate) fn scan_operation(&mut self, tx: &Id) -> Result<Option<OperationRecord>> {
        self.staging_domain(|s| s.operation(tx))
    }
    pub(crate) fn scan_live_child(&mut self, tx: &Id) -> Result<Option<Id>> {
        self.staging_domain(|s| s.live_child(tx))
    }
    pub(crate) fn scan_receipt_input(&mut self, nf: &Id) -> Result<Option<ReceiptRecord>> {
        self.staging_domain(|s| match s.receipt_for_input(nf)? {
            Some(tx) => s.receipt(&tx),
            None => Ok(None),
        })
    }
    pub(crate) fn stage_contradiction(&mut self, tx: Id) -> Result<()> {
        self.staging_domain(|s| s.record_contradiction_data(tx))
    }
    pub(crate) fn stage_inclusion(
        &mut self,
        tx: Id,
        original: Option<Id>,
        consumed: &[Id],
        late_child: Option<&ChildInvalidationData>,
    ) -> Result<bool> {
        self.staging_domain(|s| s.retire_included(tx, original, consumed, late_child))
    }
    pub(crate) fn scan_candidate_current(&mut self, nf: &Id, tx: &Id) -> Result<bool> {
        if !self.synchronizing() {
            return Err(WalletError::Busy);
        }
        match self
            .engine
            .read(candidate_current_key(nf, tx)?.as_bytes())?
        {
            None => Ok(false),
            Some(raw) => {
                let stored: Id = decode(&raw)?;
                if stored != *tx {
                    return Err(WalletError::Artifact);
                }
                Ok(true)
            }
        }
    }
    pub(crate) fn scan_candidates(
        &mut self,
        nf: &Id,
        after: Option<&Id>,
        limit: usize,
    ) -> Result<(Vec<Id>, bool)> {
        if !self.synchronizing() || !(1..=32).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = current_key(b"candidate/", nf)?;
        let mut upper = prefix.as_bytes().to_vec();
        while upper.last() == Some(&255) {
            upper.pop();
        }
        let last = upper.last_mut().ok_or(WalletError::Artifact)?;
        *last += 1;
        let lower = match after {
            None => prefix.as_bytes().to_vec(),
            Some(tx) => {
                let mut k = candidate_current_key(nf, tx)?.as_bytes().to_vec();
                k.push(0);
                k
            }
        };
        let page = self
            .engine
            .range(Some(&lower), Some(&upper), None, limit, 64 * 1024)?;
        let mut ids = Vec::with_capacity(page.rows.len());
        for (k, raw) in page.rows {
            let tx: Id = decode(&raw)?;
            if k != candidate_current_key(nf, &tx)?.as_bytes() {
                return Err(WalletError::Artifact);
            }
            ids.push(tx);
        }
        Ok((ids, page.next.is_some()))
    }
    pub(crate) fn stage_conflict(
        &mut self,
        tx: Id,
        invalidation: Option<&ChildInvalidationData>,
    ) -> Result<()> {
        self.staging_domain(|s| {
            let operation = s.operation(&tx)?.ok_or(WalletError::Artifact)?;
            let old = s.state_data(&tx)?.ok_or(WalletError::Artifact)?;
            if matches!(
                old.state,
                CurrentState::Checkpointed | CurrentState::Recovered
            ) {
                return Err(WalletError::History);
            }
            let mut batch = s.batch();
            if let Some(data) = invalidation {
                let original = operation.original.ok_or(WalletError::Artifact)?;
                if data.child != tx
                    || data.spending_tx == tx
                    || data.height == 0
                    || !operation.candidate_scope.contains(&data.nullifier)
                {
                    return Err(WalletError::Artifact);
                }
                let mut lineage: Lineage =
                    s.required(current_key(b"lineage/", &original)?.as_bytes())?;
                if lineage.live_child != Some(tx) {
                    return Err(WalletError::History);
                }
                let event = batch.event(EventData::Invalidation {
                    child: tx,
                    height: data.height,
                })?;
                let mut key = key(b"p/invalidation/", &tx);
                key.extend(data.height.to_be_bytes());
                batch.retained(key, data)?;
                batch.current(current_key(b"invalidation/", &tx)?, data)?;
                batch.current(
                    state_key(&tx)?,
                    &StateData {
                        state: CurrentState::Conflicted,
                        latest_event: event,
                    },
                )?;
                batch.bound()?;
                batch.removed.push(current_key(b"active/", &tx)?);
                for nf in &operation.candidate_scope {
                    batch.bound()?;
                    batch.removed.push(candidate_current_key(nf, &tx)?);
                }
                for nf in &operation.owned_real_inputs {
                    let lock = s.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                    if lock.original != original || lock.current_child != Some(tx) {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    batch.current(
                        lock_key(nf)?,
                        &LockData {
                            original,
                            current_child: None,
                        },
                    )?;
                }
                s.charge_credit(&mut batch, tx, 2, true)?;
                lineage.live_child = None;
                batch.current(current_key(b"lineage/", &original)?, &lineage)?;
                batch.metadata.active_recovery = batch
                    .metadata
                    .active_recovery
                    .checked_sub(1)
                    .ok_or(WalletError::Artifact)?;
            } else if old.state != CurrentState::Conflicted {
                let event = batch.event(EventData::State {
                    tx,
                    state: CurrentState::Conflicted,
                })?;
                batch.current(
                    state_key(&tx)?,
                    &StateData {
                        state: CurrentState::Conflicted,
                        latest_event: event,
                    },
                )?;
            } else {
                return Ok(());
            }
            s.commit(batch)
        })
    }
    /// Only WalletV2's genuine completed replay path calls this after checking
    /// every real owned note, winner, position, and native inclusion. All chunks
    /// remain provisional until the same joint public/private selection commits.
    pub(crate) fn stage_terminal_conflict(&mut self, data: &TerminalConflictData) -> Result<()> {
        self.staging_domain(|s| s.retire_terminal_conflict(data, None))
    }
    /// Current protected-view reconciliation shares the scan cleanup, but a
    /// live invalidated child and parent are selected in ONE private batch.
    pub(crate) fn retire_terminal_conflict(
        &mut self,
        data: &TerminalConflictData,
        invalidation: Option<&ChildInvalidationData>,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        let tx = data.original;
        let operation = self.operation(&tx)?.ok_or(WalletError::Artifact)?;
        if operation.original.is_some()
            || data.consumed.len() != operation.owned_real_inputs.len()
            || data.consumed.is_empty()
            || data.consumed.len() > cec_nam::note::INPUTS
            || data
                .consumed
                .iter()
                .zip(&operation.owned_real_inputs)
                .any(|(spent, nf)| {
                    spent.nullifier != *nf || spent.spending_tx == tx || spent.height == 0
                })
        {
            return Err(WalletError::Artifact);
        }
        let retained = key(b"p/terminal-conflict/", &tx);
        if let Some(prior) = self.optional::<TerminalConflictData>(&retained)? {
            return if prior == *data {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        let state = self.state_data(&tx)?.ok_or(WalletError::Artifact)?;
        if matches!(
            state.state,
            CurrentState::Checkpointed | CurrentState::Recovered
        ) || self.live_child(&tx)? != invalidation.map(|row| row.child)
            || self.optional::<Id>(current_key(b"active/", &tx)?.as_bytes())? != Some(tx)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // A child reservation can precede published child lineage. Retire
        // that exact prepared intent only after ALL parent real inputs are
        // natively spent; do not strand its slot or replenish its draw.
        let mut prepared = None;
        for nf in &operation.owned_real_inputs {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != tx {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some(child) = lock.current_child {
                if invalidation.is_some_and(|row| row.child == child) {
                    continue;
                }
                if prepared.is_some_and(|prior| prior != child) {
                    return Err(WalletError::Artifact);
                }
                prepared = Some(child);
            }
        }
        let mut batch = self.batch();
        if let Some(invalidated) = invalidation {
            let child = self
                .operation(&invalidated.child)?
                .ok_or(WalletError::Artifact)?;
            if prepared.is_some()
                || child.original != Some(tx)
                || child.owned_real_inputs.is_empty()
                || child.owned_real_inputs.len() > 2
                || child
                    .owned_real_inputs
                    .iter()
                    .any(|nf| !operation.owned_real_inputs.contains(nf))
                || !data.consumed.iter().any(|spent| {
                    spent.nullifier == invalidated.nullifier
                        && spent.spending_tx == invalidated.spending_tx
                        && spent.height == invalidated.height
                        && spent.state_hash == invalidated.state_hash
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &operation.owned_real_inputs {
                let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                if lock.original != tx
                    || (lock.current_child == Some(invalidated.child))
                        != child.owned_real_inputs.contains(nf)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            self.append_terminal_child_invalidation(&mut batch, invalidated)?;
        }
        if let Some(child) = prepared {
            let intent = self.intent_data(&child)?;
            if intent.original != Some(tx)
                || !matches!(self.intent_state(&child)?, Some(IntentState::Prepared))
                || intent.inputs.is_empty()
                || intent.inputs.len() > cec_nam::note::INPUTS
                || !valid_scope(&intent.inputs)
                || intent
                    .inputs
                    .iter()
                    .any(|nf| !operation.owned_real_inputs.contains(nf))
                || self.optional::<Id>(current_key(b"active-intent/", &child)?.as_bytes())?
                    != Some(child)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &operation.owned_real_inputs {
                let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                if lock.original != tx
                    || (lock.current_child == Some(child)) != intent.inputs.contains(nf)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            batch.retained(key(b"p/terminal-prepared-child/", &child), &tx)?;
            batch.bound()?;
            batch.removed.push(current_key(b"active-intent/", &child)?);
            self.charge_credit(&mut batch, child, 2, true)?;
            batch.metadata.active_recovery = batch
                .metadata
                .active_recovery
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
        }
        let event = batch.event(EventData::State {
            tx,
            state: CurrentState::Conflicted,
        })?;
        batch.retained(retained, data)?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state: CurrentState::Conflicted,
                latest_event: event,
            },
        )?;
        for prefix in [b"active/".as_slice(), b"original/".as_slice()] {
            batch.bound()?;
            batch.removed.push(current_key(prefix, &tx)?);
        }
        for nf in &operation.candidate_scope {
            batch.bound()?;
            batch.removed.push(candidate_current_key(nf, &tx)?);
        }
        for nf in &operation.owned_real_inputs {
            batch.bound()?;
            batch.removed.push(lock_key(nf)?);
            let note = self.note_data(nf)?.ok_or(WalletError::Note)?;
            batch.bound()?;
            batch.removed.push(note_value_key(note.value, nf)?);
        }
        self.charge_credit(&mut batch, tx, 2, true)?;
        batch.metadata.active_ordinary = batch
            .metadata
            .active_ordinary
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        self.commit(batch)
    }
    fn append_terminal_child_invalidation(
        &mut self,
        batch: &mut Batch,
        data: &ChildInvalidationData,
    ) -> Result<()> {
        let tx = data.child;
        let operation = self.operation(&tx)?.ok_or(WalletError::Artifact)?;
        let old = self.state_data(&tx)?.ok_or(WalletError::Artifact)?;
        if matches!(
            old.state,
            CurrentState::Checkpointed | CurrentState::Recovered
        ) {
            return Err(WalletError::History);
        }
        let original = operation.original.ok_or(WalletError::Artifact)?;
        if data.child != tx
            || data.spending_tx == tx
            || data.height == 0
            || !operation.candidate_scope.contains(&data.nullifier)
        {
            return Err(WalletError::Artifact);
        }
        let mut lineage: Lineage =
            self.required(current_key(b"lineage/", &original)?.as_bytes())?;
        if lineage.live_child != Some(tx) {
            return Err(WalletError::History);
        }
        let event = batch.event(EventData::Invalidation {
            child: tx,
            height: data.height,
        })?;
        let mut key = key(b"p/invalidation/", &tx);
        key.extend(data.height.to_be_bytes());
        batch.retained(key, data)?;
        batch.current(current_key(b"invalidation/", &tx)?, data)?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state: CurrentState::Conflicted,
                latest_event: event,
            },
        )?;
        batch.bound()?;
        batch.removed.push(current_key(b"active/", &tx)?);
        for nf in &operation.candidate_scope {
            batch.bound()?;
            batch.removed.push(candidate_current_key(nf, &tx)?);
        }
        for nf in &operation.owned_real_inputs {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != original || lock.current_child != Some(tx) {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.current(
                lock_key(nf)?,
                &LockData {
                    original,
                    current_child: None,
                },
            )?;
        }
        self.charge_credit(batch, tx, 2, true)?;
        lineage.live_child = None;
        batch.current(current_key(b"lineage/", &original)?, &lineage)?;
        batch.metadata.active_recovery = batch
            .metadata
            .active_recovery
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        Ok(())
    }
    pub(crate) fn terminal_conflict(&mut self, tx: &Id) -> Result<Option<TerminalConflictData>> {
        self.ensure_committed()?;
        let data: Option<TerminalConflictData> =
            self.optional(&key(b"p/terminal-conflict/", tx))?;
        if data.as_ref().is_some_and(|row| {
            row.original != *tx
                || row.consumed.is_empty()
                || row.consumed.len() > cec_nam::note::INPUTS
        }) {
            return Err(WalletError::Artifact);
        }
        Ok(data)
    }
    pub(crate) fn terminal_prepared(&mut self, id: &Id) -> Result<Option<TerminalPreparedData>> {
        self.ensure_committed()?;
        let data: Option<TerminalPreparedData> =
            self.optional(&key(b"p/terminal-prepared/", id))?;
        if data.as_ref().is_some_and(|row| {
            row.intent != *id
                || row.consumed.is_empty()
                || row.consumed.len() > cec_nam::note::INPUTS
        }) {
            return Err(WalletError::Artifact);
        }
        Ok(data)
    }
    /// Called only after WalletV2 has authenticated the retained ordinary
    /// intent and each real note/witness/native winner on the same head.
    /// Retain immutable signing intent, counters, history and credit highwaters.
    pub(crate) fn retire_terminal_prepared(&mut self, data: &TerminalPreparedData) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        let id = data.intent;
        let intent = self.intent_data(&id)?;
        if intent.original.is_some()
            || !matches!(self.intent_state(&id)?, Some(IntentState::Prepared))
            || data.consumed.len() != intent.inputs.len()
            || !valid_scope(&intent.inputs)
            || data
                .consumed
                .iter()
                .zip(&intent.inputs)
                .any(|(spent, nf)| spent.nullifier != *nf || spent.height == 0)
        {
            return Err(WalletError::Artifact);
        }
        let retained = key(b"p/terminal-prepared/", &id);
        if let Some(prior) = self.optional::<TerminalPreparedData>(&retained)? {
            return if prior == *data {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        if self.optional::<Id>(current_key(b"active-intent/", &id)?.as_bytes())? != Some(id) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        for nf in &intent.inputs {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != id || lock.current_child.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let note = self.note_data(nf)?.ok_or(WalletError::Note)?;
            batch.bound()?;
            batch.removed.push(lock_key(nf)?);
            batch.bound()?;
            batch.removed.push(note_value_key(note.value, nf)?);
        }
        batch.retained(retained, data)?;
        batch.bound()?;
        batch.removed.push(current_key(b"active-intent/", &id)?);
        self.charge_credit(&mut batch, id, 2, true)?;
        batch.metadata.active_ordinary = batch
            .metadata
            .active_ordinary
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        self.commit(batch)
    }
    /// Same-head retry for a previously selected Included parent whose
    /// unpublished child was not yet retired. WalletV2 first authenticates
    /// that exact ordinary parent and native winners on the protected view.
    pub(crate) fn retire_included_prepared_child(&mut self, child: Id, original: Id) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if let Some(prior) = self.terminal_prepared_parent(&child)? {
            return if prior == original {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        let mut batch = self.batch();
        self.append_included_prepared_child(&mut batch, child, original, true)?;
        self.commit(batch)
    }
    fn append_included_prepared_child(
        &mut self,
        batch: &mut Batch,
        child: Id,
        original: Id,
        locks_removed: bool,
    ) -> Result<()> {
        let marker = key(b"p/terminal-prepared-child/", &child);
        if let Some(prior) = self.optional::<Id>(&marker)? {
            return if prior == original {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        let intent = self.intent_data(&child)?;
        let parent = self.operation(&original)?.ok_or(WalletError::Artifact)?;
        let state = self.state_data(&original)?.ok_or(WalletError::Artifact)?;
        if intent.original != Some(original)
            || parent.original.is_some()
            || !matches!(self.intent_state(&child)?, Some(IntentState::Prepared))
            || intent.inputs.is_empty()
            || intent.inputs.len() > cec_nam::note::INPUTS
            || !valid_scope(&intent.inputs)
            || intent
                .inputs
                .iter()
                .any(|nf| !parent.owned_real_inputs.contains(nf))
            || self.live_child(&original)?.is_some()
            || self.optional::<Id>(current_key(b"active-intent/", &child)?.as_bytes())?
                != Some(child)
            || (locks_removed && state.state != CurrentState::Checkpointed)
            || (!locks_removed
                && matches!(
                    state.state,
                    CurrentState::Checkpointed | CurrentState::Recovered
                ))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &parent.owned_real_inputs {
            let lock = self.lock_data(nf)?;
            if locks_removed {
                if lock.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                let lock = lock.ok_or(WalletError::RecoveryGuarded)?;
                if lock.original != original
                    || (lock.current_child == Some(child)) != intent.inputs.contains(nf)
                    || lock.current_child.is_some_and(|id| id != child)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        // This is retirement DATA, not a child inclusion or payment receipt.
        batch.retained(marker, &original)?;
        batch.bound()?;
        batch.removed.push(current_key(b"active-intent/", &child)?);
        self.charge_credit(batch, child, 2, true)?;
        batch.metadata.active_recovery = batch
            .metadata
            .active_recovery
            .checked_sub(1)
            .ok_or(WalletError::Artifact)?;
        Ok(())
    }
    pub(crate) fn terminal_prepared_parent(&mut self, child: &Id) -> Result<Option<Id>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/terminal-prepared-child/", child))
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
    pub(crate) fn stage_scan_chunk(
        &mut self,
        notes: &[NoteData],
        spent: &[Id],
        scan_count: u64,
    ) -> Result<()> {
        if !self.synchronizing()
            || notes.len() > 8
            || spent.len() > 8
            || scan_count < self.metadata.public_scan_count
        {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        for note in notes {
            self.stage_note(&mut batch, note)?;
        }
        for nf in spent {
            if let Some(note) = self.optional::<NoteData>(current_key(b"note/", nf)?.as_bytes())? {
                batch.bound()?;
                batch.removed.push(note_value_key(note.value, nf)?);
            }
        }
        batch.metadata.public_scan_count = scan_count;
        self.commit(batch)
    }
    pub(crate) fn stage_swap_scan_chunk(
        &mut self,
        notes: &[NoteData],
        spent: &[Id],
        count: u64,
    ) -> Result<()> {
        if !self.synchronizing()
            || notes.len() > 4
            || spent.len() > 6
            || count
                != self
                    .metadata
                    .swap_scan_count
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
        {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        for note in notes {
            self.stage_note(&mut batch, note)?;
        }
        for nf in spent {
            if let Some(note) = self.optional::<NoteData>(current_key(b"note/", nf)?.as_bytes())? {
                batch.bound()?;
                batch.removed.push(note_value_key(note.value, nf)?);
            }
        }
        batch.metadata.swap_scan_count = count;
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
        if !self.synchronizing()
            || self.metadata.public_scan_count != completed.payment_count()
            || self.metadata.swap_scan_count != completed.swap_release_count()
        {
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
    /// Read-only DATA for the explicitly gated offline child oracle. The
    /// existing writer lease and selected rooted index retain all authority.
    #[cfg(test)]
    pub(crate) fn child_component_oracle_page(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<indexed_store::Page> {
        self.ensure_committed()?;
        self.engine.page(cursor, limit)
    }
    #[cfg(test)]
    pub(crate) fn child_component_oracle_metadata(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_committed()?;
        Ok(Zeroizing::new(self.engine.metadata()?.to_vec()))
    }
    #[cfg(test)]
    pub(crate) fn child_component_oracle_count(&self) -> u64 {
        self.engine.count()
    }
    pub fn operation(&mut self, tx: &Id) -> Result<Option<OperationRecord>> {
        self.ensure_committed()?;
        let record: Option<OperationRecord> = self.optional(&key(b"p/op/", tx))?;
        if let Some(record) = &record {
            validate_blob(&record.bytes)?;
            let inputless = if record.owned_real_inputs.is_empty() {
                let mut bytes = Zeroizing::new(Vec::new());
                self.stream_blob(&record.bytes, &mut *bytes)?;
                nam_inputless_bytes(&bytes, *tx)
                    && record.original.is_none()
                    && record.candidate_scope.is_empty()
            } else {
                false
            };
            if record.tx != *tx
                || record.sequence == 0
                || record.sequence > self.metadata.operation_count
                || record.bytes.length > selected_payment_length(&self.metadata.profile) as u64
                || (record.owned_real_inputs.is_empty() && !inputless)
                || record.owned_real_inputs.len() > cec_nam::note::INPUTS
                || (record.owned_real_inputs.len() == 2
                    && record.owned_real_inputs[0] == record.owned_real_inputs[1])
                || (!valid_scope(&record.candidate_scope) && !inputless)
                || record
                    .owned_real_inputs
                    .iter()
                    .any(|nf| !record.candidate_scope.contains(nf))
                || record.original == Some(*tx)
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

    /// Records independently validated caller data, not financial authority.
    /// There is no Submission return and no public verified-prefix setter.
    pub fn retain_operation_data(
        &mut self,
        tx: Id,
        bytes: &[u8],
        owned: &[Id],
        candidate_scope: impl AsRef<[Id]>,
        original: Option<Id>,
    ) -> Result<bool> {
        self.ensure_committed()?;
        self.retain_operation(tx, bytes, owned, candidate_scope, original, true, None)
    }
    fn retain_operation(
        &mut self,
        tx: Id,
        bytes: &[u8],
        owned: &[Id],
        candidate_scope: impl AsRef<[Id]>,
        original: Option<Id>,
        active: bool,
        reservation: Option<Id>,
    ) -> Result<bool> {
        self.retain_operation_with_extra(
            tx,
            bytes,
            owned,
            candidate_scope,
            original,
            active,
            reservation,
            None,
        )
    }
    fn retain_operation_with_extra(
        &mut self,
        tx: Id,
        bytes: &[u8],
        owned: &[Id],
        candidate_scope: impl AsRef<[Id]>,
        original: Option<Id>,
        active: bool,
        reservation: Option<Id>,
        extra: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    ) -> Result<bool> {
        let candidate_scope = candidate_scope.as_ref().to_vec();
        let inputless = owned.is_empty()
            && candidate_scope.is_empty()
            && original.is_none()
            && nam_inputless_bytes(bytes, tx);
        self.metadata()?;
        if self.metadata.seed_only_guard || self.metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        if bytes.len() > selected_payment_length(&self.metadata.profile)
            || selected_transaction_id(&self.metadata.profile, bytes) != tx
            || (owned.is_empty() && !inputless)
            || owned.len() > cec_nam::note::INPUTS
            || (owned.len() == 2 && owned[0] == owned[1])
            || (!valid_scope(&candidate_scope) && !inputless)
            || owned.iter().any(|nf| !candidate_scope.contains(nf))
        {
            return Err(WalletError::Artifact);
        }
        if let Some(binding) = &self.metadata.binding {
            if let Ok(candidate) = cec_nam::operation::Candidate::decode(bytes) {
                if candidate.body.context.proof != self.metadata.profile
                    || candidate.identity().map_err(|_| WalletError::Artifact)? != tx
                    || original.is_some()
                {
                    return Err(WalletError::Network);
                }
            } else {
                let context = cec_crypto::PaymentContext {
                    network_id: self.metadata.network,
                    config_hash: binding.config,
                    profile_id: self.metadata.profile,
                    fee: binding.fee,
                };
                let header = context
                    .header_bytes_for(if original.is_some() {
                        cec_crypto::PaymentKind::Recovery
                    } else {
                        cec_crypto::PaymentKind::Ordinary
                    })
                    .map_err(|_| WalletError::Artifact)?;
                if selected_payment_header(&self.metadata.profile, bytes)? != header {
                    return Err(WalletError::Network);
                }
            }
        }
        if let Some(old) = self.operation(&tx)? {
            if old.owned_real_inputs != owned
                || old.candidate_scope != candidate_scope
                || old.original != original
                || !self.blob_equals(&old.bytes, bytes)?
            {
                return Err(WalletError::Artifact);
            }
            return Ok(false);
        }
        if active
            && reservation.is_none()
            && (if original.is_some() {
                self.metadata.active_recovery >= self.metadata.admission.recovery_reserve
            } else {
                self.metadata.active_ordinary >= self.metadata.admission.ordinary_active
            })
        {
            return Err(WalletError::Limit);
        }
        let root = original.unwrap_or(tx);
        let mut lineage = if let Some(original) = original {
            if !self.metadata.recovery_v2 {
                return Err(WalletError::RecoveryGuarded);
            }
            let parent = self
                .operation(&original)?
                .ok_or(WalletError::UnknownOperation)?;
            if parent.original.is_some()
                || owned
                    .iter()
                    .any(|nf| !parent.owned_real_inputs.contains(nf))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let lineage: Lineage =
                self.required(current_key(b"lineage/", &original)?.as_bytes())?;
            // Replacement requires the future owning-Wallet invalidation capability.
            if lineage.live_child.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            lineage
        } else {
            Lineage {
                original: tx,
                child_count: 0,
                live_child: None,
            }
        };
        if active {
            for nf in owned {
                if self.lock_data(nf)?.is_some_and(|lock| {
                    (lock.original != root && Some(lock.original) != reservation)
                        || (original.is_some()
                            && lock.current_child.is_some()
                            && lock.current_child != reservation)
                }) {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        let direct_credit = if active && reservation.is_none() {
            let mut c = self.admission_credit(tx, original, MAX_BLOB)?;
            c.done = 1;
            Some(c)
        } else {
            None
        };
        let blob = self.stage_blob(&mut std::io::Cursor::new(bytes), bytes.len() as u64)?;
        let mut batch = self.batch();
        if let Some(c) = direct_credit {
            self.install_credit(&mut batch, c)?;
        }
        if let Some(id) = reservation {
            batch.retained(key(b"p/credit-owner/", &tx), &id)?;
            self.charge_credit(&mut batch, id, 0, false)?;
        }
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
            original,
            sequence,
        };
        batch.retained(key(b"p/op/", &tx), &operation)?;
        batch.retained(sequence_key(OP_SEQUENCE, sequence), &tx)?;
        let event = batch.event(EventData::Operation { tx, original })?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state: if active {
                    CurrentState::Pending
                } else {
                    CurrentState::Checkpointed
                },
                latest_event: event,
            },
        )?;
        if let Some(original) = original {
            lineage.child_count = lineage
                .child_count
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
            lineage.live_child = active.then_some(tx);
            let mut child = key(b"p/child/", &original);
            child.extend(lineage.child_count.to_be_bytes());
            batch.retained(child, &tx)?;
        }
        // Mutable lineage summary is a current reference; the child's retained
        // identity and append-only child sequence preserve historical meaning.
        batch.current(current_key(b"lineage/", &root)?, &lineage)?;
        if original.is_none() {
            batch.retained(key(b"p/lineage/", &root), &lineage)?;
        }
        if active {
            for nf in owned {
                batch.current(
                    lock_key(nf)?,
                    &LockData {
                        original: root,
                        current_child: original.map(|_| tx),
                    },
                )?;
            }
            batch.current(current_key(b"active/", &tx)?, &tx)?;
            if original.is_none() {
                batch.current(current_key(b"original/", &tx)?, &tx)?;
            }
            for nf in &candidate_scope {
                batch.current(candidate_current_key(nf, &tx)?, &tx)?;
            }
            if reservation.is_none() {
                if original.is_some() {
                    batch.metadata.active_recovery += 1;
                } else {
                    batch.metadata.active_ordinary += 1;
                }
            }
        }
        for nf in candidate_scope {
            let mut reverse = key(b"p/candidate/", &nf);
            reverse.extend(tx);
            batch.retained(reverse, &tx)?;
        }
        if let Some(intent) = reservation {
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
            .is_some_and(|(intent, _, _)| reservation == Some(*intent))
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
        self.retain_checked_receipt(tx, bytes, candidate_scope, false, &[])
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
        notes: &[NoteData],
    ) -> Result<bool> {
        let candidate_scope = candidate_scope.as_ref().to_vec();
        self.ensure_committed()?;
        self.metadata()?;
        if notes.len() > 4 {
            return Err(WalletError::Limit);
        }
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
        for note in notes {
            self.stage_note(&mut batch, note)?;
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
    pub(crate) fn receiver_assignment(&mut self, id: &Id) -> Result<Option<[u8; 11]>> {
        self.ensure_committed()?;
        self.metadata()?;
        self.optional(&key(b"p/receiver-command/", id))
    }
    /// A retained command assignment and external counter advancement are one
    /// selected private batch. Unknown acknowledgement retries reuse exact bytes.
    pub(crate) fn receiver_for_command(&mut self, id: Id) -> Result<[u8; 11]> {
        self.ensure_committed()?;
        self.metadata()?;
        if let Some(used) = self.receiver_assignment(&id)? {
            return Ok(used);
        }
        if self.intent_state(&id)?.is_some() {
            return Err(WalletError::Artifact);
        }
        if self.metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        let used = batch.metadata.next_receiver;
        increment(&mut batch.metadata.next_receiver)?;
        batch.retained(key(b"p/receiver-command/", &id), &used)?;
        batch.event(EventData::Counter {
            internal: false,
            used,
        })?;
        self.commit(batch)?;
        Ok(used)
    }
    pub fn consume_counter(&mut self, internal: bool) -> Result<[u8; 11]> {
        self.ensure_committed()?;
        self.metadata()?;
        if self.metadata.contradiction_guard || (internal && self.metadata.seed_only_guard) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        let counter = if internal {
            &mut batch.metadata.next_change
        } else {
            &mut batch.metadata.next_receiver
        };
        let used = *counter;
        increment(counter)?;
        batch.event(EventData::Counter { internal, used })?;
        self.commit(batch)?;
        Ok(used)
    }

    /// Data-only current state updates cannot claim terminality or remove locks.
    pub fn record_current_state_data(&mut self, tx: Id, state: CurrentState) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if matches!(
            state,
            CurrentState::Checkpointed | CurrentState::Recovered | CurrentState::ConditionalRetired
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.operation(&tx)?.is_none() {
            return Err(WalletError::UnknownOperation);
        }
        if self
            .state_data(&tx)?
            .is_some_and(|old| old.state == CurrentState::ConditionalRetired)
        {
            return Err(WalletError::TerminalOperation);
        }
        if state == CurrentState::Final && self.receipt(&tx)?.is_none() {
            return Err(WalletError::Receipt);
        }
        let mut batch = self.batch();
        let event = batch.event(EventData::State { tx, state })?;
        batch.current(
            state_key(&tx)?,
            &StateData {
                state,
                latest_event: event,
            },
        )?;
        self.commit(batch)
    }
    pub fn retain_note_data(&mut self, note: NoteData) -> Result<bool> {
        self.ensure_committed()?;
        self.metadata()?;
        let mut batch = self.batch();
        let inserted = self.stage_note(&mut batch, &note)?;
        if !batch.retained.is_empty() || !batch.current.is_empty() {
            self.commit(batch)?;
        }
        Ok(inserted)
    }
    fn stage_note(&mut self, batch: &mut Batch, note: &NoteData) -> Result<bool> {
        if note.action > 1 || note.recipient.len() != 43 {
            return Err(WalletError::Note);
        }
        let mut identity = key(b"p/note/", &note.origin);
        identity.push(note.action);
        let inserted = if let Some(old) = self.optional::<NoteData>(&identity)? {
            let mut expected = note.clone();
            expected.position = old.position;
            if encode(&old)?.as_slice() != encode(&expected)?.as_slice() {
                return Err(WalletError::Note);
            }
            let current: NoteData =
                self.required(current_key(b"note/", &note.nullifier)?.as_bytes())?;
            if current.position.is_some() && current.position != note.position {
                return Err(WalletError::Note);
            }
            if encode(&current)?.as_slice() == encode(note)?.as_slice() {
                return Ok(false);
            }
            false
        } else {
            if self
                .optional::<(Id, u8)>(&key(b"p/note-nullifier/", &note.nullifier))?
                .is_some()
            {
                return Err(WalletError::Note);
            }
            batch.retained(identity, note)?;
            batch.retained(
                key(b"p/note-nullifier/", &note.nullifier),
                &(note.origin, note.action),
            )?;
            true
        };
        let event = batch.event(EventData::Note {
            nullifier: note.nullifier,
        })?;
        batch.current(current_key(b"note/", &note.nullifier)?, note)?;
        batch.current(current_key(b"note-event/", &note.nullifier)?, &event)?;
        if note.value != 0
            && note.position.is_some()
            && self
                .optional::<LockData>(lock_key(&note.nullifier)?.as_bytes())?
                .is_none()
        {
            batch.current(
                note_value_key(note.value, &note.nullifier)?,
                &note.nullifier,
            )?;
        }
        Ok(inserted)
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
    pub fn active(&mut self, cursor: Option<&Cursor>, limit: usize) -> Result<indexed_store::Page> {
        self.ensure_committed()?;
        self.metadata()?;
        let prefix = CurrentIndexKey::new(b"active/")?;
        self.engine.prefix(
            prefix.as_bytes(),
            cursor,
            limit,
            indexed_store::MAX_PAGE_BYTES,
        )
    }
    pub(crate) fn runtime_job_record(&mut self, id: Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.engine.runtime_job_record(id)
    }
    pub(crate) fn runtime_job_write(&mut self, id: Id, bytes: &[u8], active: bool) -> Result<()> {
        // Retained financial identities cannot change during coherent staging;
        // point checks preserve cross-kind binding without selecting that stage.
        if self
            .engine
            .read(&key(b"p/receiver-command/", &id))?
            .is_some()
            || self.engine.read(&key(b"p/intent/", &id))?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        self.engine.runtime_job_write(id, bytes, active)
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
    pub(crate) fn runtime_record(&mut self, logical: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.ensure_committed()?;
        self.metadata()?;
        self.engine.read(runtime_key(logical)?.as_bytes())
    }
    /// Once selected, the private transport's original authority is immutable
    /// wallet history. A missing/different selection on reopen cannot downgrade
    /// a pending private operation into development transport. Local socket paths
    /// are deliberately not part of this authority; callers supply canonical pins.
    pub(crate) fn private_transport_pin(&mut self, selection: Option<&[u8]>) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        const KEY: &[u8] = b"p/private-transport-v1/";
        if selection.is_some_and(|pin| pin.is_empty() || pin.len() > 64 * 1024) {
            return Err(WalletError::Limit);
        }
        if let Some(retained) = self.engine.read(KEY)? {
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
            batch.retained(KEY.to_vec(), &pin)?;
            self.commit(batch)?;
        }
        Ok(())
    }
    /// Only runtime CURRENT records can be edited, and removal is confined to
    /// derived active references. Canonical command/budget metadata is retained.
    /// Fresh owner authorizations create retained audit rows. Admit their worst
    /// bounded commit without consuming existing ordinary/native recovery backing.
    pub(crate) fn native_authorization_headroom(&mut self) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        let (objects, heads) = protected_space(&self.metadata)?;
        self.check_admission_headroom(
            objects
                .checked_add(
                    2 * (CREDIT_ROW_OBJECT * MAX_BATCH_WRITES as u64 + CREDIT_MANIFEST_OBJECT),
                )
                .ok_or(WalletError::Arithmetic)?,
            heads
                .checked_add(2 * CREDIT_HEAD_COMMIT)
                .ok_or(WalletError::Arithmetic)?,
        )
    }
    /// Atomic runtime publication plus independently backed, bounded control
    /// accounting. Existing queued controls are upgraded conservatively before
    /// dispatch. First protective dispatch/result/terminal need no fresh gate
    /// after admission; every auxiliary retry is freshly backed and drawn.
    pub(crate) fn native_control_commit(
        &mut self,
        identity: &NativeControlIdentity,
        phase: NativeControlPhase,
        changes: &[(Vec<u8>, Option<Zeroizing<Vec<u8>>>)],
    ) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if matches!(phase, NativeControlPhase::ReserveRefund { .. }) {
            return Err(WalletError::Artifact);
        }
        if changes.len() > MAX_BATCH_WRITES - 6 {
            return Err(WalletError::Limit);
        }
        let budget_key = current_key(b"native-control-budget/", &identity.id)?;
        let old: Option<NativeControlBudget> = self.optional(budget_key.as_bytes())?;
        if old.as_ref().is_some_and(|b| b.identity != *identity) {
            return Err(WalletError::Artifact);
        }
        if old.as_ref().is_some_and(|b| !b.reserved)
            && phase == NativeControlPhase::Queue
            && changes.is_empty()
        {
            return Ok(());
        }
        let (unit_objects, unit_heads) = native_commit_unit()?;
        let initial = old.is_none();
        let category = old.as_ref().map_or_else(
            || match identity.action {
                0 => Ok(0),
                1 => Ok(1),
                2 => self
                    .swap_outbox_for_lock(&identity.lock_id)
                    .map(|owned| if owned.is_some() { 2 } else { 3 }),
                _ => Err(WalletError::Artifact),
            },
            |b| Ok(b.category),
        )?;
        if initial
            && self.metadata.native_control_counts[usize::from(category)]
                >= NATIVE_CONTROL_CATEGORY_LIMIT
        {
            return Err(WalletError::Limit);
        }
        if initial && matches!(phase, NativeControlPhase::Result { .. }) {
            return Err(WalletError::Artifact);
        }
        let future = if initial && identity.action == 0 {
            let refund = future_refund_identity(identity)?;
            let existing: Option<NativeControlBudget> =
                self.optional(current_key(b"native-control-budget/", &refund.id)?.as_bytes())?;
            match existing {
                Some(b) if b.identity == refund && b.category == 2 => None,
                Some(_) => return Err(WalletError::Artifact),
                None => {
                    if self.metadata.native_control_counts[2] >= NATIVE_CONTROL_CATEGORY_LIMIT {
                        return Err(WalletError::Limit);
                    }
                    Some(refund)
                }
            }
        } else {
            None
        };
        let mut budget = old.clone().unwrap_or(NativeControlBudget {
            identity: identity.clone(),
            category,
            reserved: false,
            reserved_from: None,
            sequence: 0,
            attempts: 0,
            generation: 0,
            result_pending: false,
            terminal: false,
            assigned: 0,
            drawn: 0,
        });
        let retry = matches!(phase, NativeControlPhase::Select { .. }) && budget.attempts != 0;
        let admitted_units = (if initial {
            4u64
        } else if retry {
            2
        } else {
            0
        }) + if future.is_some() { 4 } else { 0 };
        if admitted_units != 0 {
            let (objects, heads) = protected_space(&self.metadata)?;
            self.check_admission_headroom(
                objects
                    .checked_add(
                        unit_objects
                            .checked_mul(admitted_units)
                            .ok_or(WalletError::Arithmetic)?,
                    )
                    .ok_or(WalletError::Arithmetic)?,
                heads
                    .checked_add(
                        unit_heads
                            .checked_mul(admitted_units)
                            .ok_or(WalletError::Arithmetic)?,
                    )
                    .ok_or(WalletError::Arithmetic)?,
            )?;
        }
        let before_remaining = old.as_ref().map_or(0, |b| b.assigned - b.drawn);
        let mut batch = self.batch();
        if initial {
            advance_native_budget(&mut budget, NativeControlPhase::Queue)?;
            let mut event_key = key(b"p/native-control-event/", &identity.id);
            event_key.extend(budget.sequence.to_be_bytes());
            batch.retained(
                event_key,
                &NativeControlEvent {
                    phase: NativeControlPhase::Queue,
                    budget: budget.clone(),
                },
            )?;
            batch.metadata.native_control_count += 1;
            batch.metadata.native_control_counts[usize::from(category)] += 1;
        }
        if future.is_some() {
            let refund = future.unwrap();
            let mut reserved = NativeControlBudget {
                identity: refund.clone(),
                category: 2,
                reserved: false,
                reserved_from: None,
                sequence: 0,
                attempts: 0,
                generation: 0,
                result_pending: false,
                terminal: false,
                assigned: 0,
                drawn: 0,
            };
            advance_native_budget(
                &mut reserved,
                NativeControlPhase::ReserveRefund {
                    funding: identity.id,
                },
            )?;
            let mut event_key = key(b"p/native-control-event/", &refund.id);
            event_key.extend(reserved.sequence.to_be_bytes());
            batch.retained(
                event_key,
                &NativeControlEvent {
                    phase: NativeControlPhase::ReserveRefund {
                        funding: identity.id,
                    },
                    budget: reserved.clone(),
                },
            )?;
            batch.current(
                current_key(b"native-control-budget/", &refund.id)?,
                &reserved,
            )?;
            batch.metadata.native_control_count += 1;
            batch.metadata.native_control_counts[2] += 1;
            batch.metadata.native_control_objects = batch
                .metadata
                .native_control_objects
                .checked_add(4 * unit_objects)
                .ok_or(WalletError::Arithmetic)?;
            batch.metadata.native_control_heads = batch
                .metadata
                .native_control_heads
                .checked_add(4 * unit_heads)
                .ok_or(WalletError::Arithmetic)?;
        }
        if phase != NativeControlPhase::Queue || old.as_ref().is_some_and(|b| b.reserved) {
            advance_native_budget(&mut budget, phase)?;
            let mut event_key = key(b"p/native-control-event/", &identity.id);
            event_key.extend(budget.sequence.to_be_bytes());
            batch.retained(
                event_key,
                &NativeControlEvent {
                    phase,
                    budget: budget.clone(),
                },
            )?;
        }
        let after_remaining = budget.assigned - budget.drawn;
        batch.metadata.native_control_objects = batch
            .metadata
            .native_control_objects
            .checked_sub(unit_objects * u64::from(before_remaining))
            .and_then(|v| v.checked_add(unit_objects * u64::from(after_remaining)))
            .ok_or(WalletError::Arithmetic)?;
        batch.metadata.native_control_heads = batch
            .metadata
            .native_control_heads
            .checked_sub(unit_heads * u64::from(before_remaining))
            .and_then(|v| v.checked_add(unit_heads * u64::from(after_remaining)))
            .ok_or(WalletError::Arithmetic)?;
        batch.current(budget_key, &budget)?;
        for (logical, value) in changes {
            let k = runtime_key(logical)?;
            match value {
                Some(value) => {
                    batch.bound()?;
                    batch.current.push((k, value.clone()));
                }
                None if logical.starts_with(b"native-active/") && logical.len() == 14 + 32 => {
                    batch.bound()?;
                    batch.removed.push(k);
                }
                None => return Err(WalletError::Artifact),
            }
        }
        self.commit(batch)
    }
    pub(crate) fn runtime_commit(
        &mut self,
        changes: &[(Vec<u8>, Option<Zeroizing<Vec<u8>>>)],
    ) -> Result<()> {
        self.ensure_committed()?;
        self.metadata()?;
        if changes.len() > MAX_BATCH_WRITES {
            return Err(WalletError::Limit);
        }
        let raw = encode(&self.metadata)?;
        let mut transaction = self.engine.transaction()?;
        for (logical, value) in changes {
            let key = runtime_key(logical)?;
            match value {
                Some(value) => transaction.put_current(&key, value)?,
                None => {
                    if !(logical.starts_with(b"active/") && logical.len() == 7 + 32
                        || logical.starts_with(b"native-active/") && logical.len() == 14 + 32)
                    {
                        return Err(WalletError::Artifact);
                    }
                    transaction.remove_current(&key)?;
                }
            }
        }
        transaction.set_metadata(&raw)?;
        select_private(transaction)?;
        Ok(())
    }
    /// Point-only financial DATA classification. A missing CURRENT proof
    /// state is insufficient: immutable intent or credit evidence still guards
    /// the reservation. This cannot authenticate a native monetary terminal.
    pub(crate) fn runtime_intent_unallocated(&mut self, id: Id) -> Result<bool> {
        self.ensure_committed()?;
        for prefix in [
            b"p/intent/".as_slice(),
            b"p/credit-assignment/",
            b"p/credit-final/",
            b"p/credit-owner/",
            b"p/receiver-command/",
            b"p/terminal-prepared/",
            b"p/terminal-prepared-child/",
        ] {
            if self.engine.read(&key(prefix, &id))?.is_some() {
                return Ok(false);
            }
        }
        for prefix in [
            b"proof-intent/".as_slice(),
            b"active-intent/",
            b"completion/",
        ] {
            if self
                .engine
                .read(current_key(prefix, &id)?.as_bytes())?
                .is_some()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Missing scheduler RootBudget is legitimate only before ANY child charge:
    /// zero financial draws, or the sole exact terminal Prepared draw whose
    /// reservation preceded the first scheduler charge. Earlier draws require
    /// the retained scheduler budget even for a new unreserved queued request.
    pub(crate) fn runtime_budgetless_terminal_child(
        &mut self,
        child: Id,
        original: Id,
    ) -> Result<bool> {
        self.ensure_committed()?;
        let root = self.credit_owner(original)?;
        let Some(budget) =
            self.optional::<RecoveryBudget>(&key(b"p/recovery-budget-final/", &root))?
        else {
            return Ok(false);
        };
        budget.remaining()?;
        if budget.root != root
            || !budget.closed
            || self
                .engine
                .read(current_key(b"recovery-budget/", &root)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Artifact);
        }
        if budget.drawn == 0 {
            return self.runtime_intent_unallocated(child);
        }
        if budget.drawn != 1
            || !matches!(self.intent_state(&child)?, Some(IntentState::Prepared))
            || self.intent_data(&child)?.original != Some(original)
            || self.terminal_prepared_parent(&child)? != Some(original)
            || self
                .engine
                .read(current_key(b"active-intent/", &child)?.as_bytes())?
                .is_some()
            || self
                .engine
                .read(current_key(b"completion/", &child)?.as_bytes())?
                .is_some()
            || self
                .engine
                .read(&key(b"p/credit-owner/", &child))?
                .is_some()
        {
            return Ok(false);
        }
        let assigned: CompletionCredit = self.required(&key(b"p/credit-assignment/", &child))?;
        let final_credit: CompletionCredit = self.required(&key(b"p/credit-final/", &child))?;
        let mut draw = key(b"p/recovery-budget-draw/", &root);
        draw.extend(1u32.to_be_bytes());
        let drawn: Id = self.required(&draw)?;
        if drawn != child
            || assigned.id != child
            || !assigned.recovery
            || assigned.recovery_root != Some(root)
            || assigned.draw_sequence != 1
            || assigned.done != 0
            || final_credit.id != child
            || !final_credit.recovery
            || final_credit.done != 15
            || final_credit.recovery_root != assigned.recovery_root
            || final_credit.draw_sequence != assigned.draw_sequence
            || final_credit.objects != assigned.objects
            || final_credit.heads != assigned.heads
        {
            return Err(WalletError::Artifact);
        }
        Ok(true)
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
    pub(crate) fn native_queue_ids(&mut self, after: Option<&Id>) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        self.metadata()?;
        let prefix = runtime_key(b"native-active/")?;
        let mut lower = prefix.as_bytes().to_vec();
        if let Some(after) = after {
            lower.extend_from_slice(after);
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self
            .engine
            .range(Some(&lower), Some(&upper), None, 32, 64 * 1024)?;
        page.rows
            .into_iter()
            .map(|(row_key, raw)| {
                // Actor runtime records use bounded plain JSON, independently
                // from the wallet's financial Record<T> envelope.
                let id: Id = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
                let mut expected = prefix.as_bytes().to_vec();
                expected.extend_from_slice(&id);
                if row_key != expected {
                    return Err(WalletError::Artifact);
                }
                Ok(id)
            })
            .collect()
    }
    pub(crate) fn seed_copy(&mut self) -> Result<Zeroizing<[u8; 32]>> {
        self.metadata()?;
        Ok(Zeroizing::new(self.metadata.seed))
    }
    pub(crate) fn note_data(&mut self, nf: &Id) -> Result<Option<NoteData>> {
        self.ensure_committed()?;
        let note: Option<NoteData> = self.optional(current_key(b"note/", nf)?.as_bytes())?;
        if note
            .as_ref()
            .is_some_and(|n| n.nullifier != *nf || n.action > 1 || n.recipient.len() != 43)
        {
            return Err(WalletError::Note);
        }
        Ok(note)
    }
    /// One authenticated bounded page of the complete current note inventory.
    /// A caller may fold pages for balances without imposing an arbitrary
    /// lifetime-note ceiling or treating a partial page as the full inventory.
    pub(crate) fn current_note_page(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<(Vec<NoteData>, Option<Cursor>)> {
        self.ensure_committed()?;
        self.metadata()?;
        let prefix = CurrentIndexKey::new(b"note/")?;
        let page = self.engine.prefix(
            prefix.as_bytes(),
            cursor,
            limit,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let mut notes = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            let note: NoteData = decode(&raw)?;
            if key != current_key(b"note/", &note.nullifier)?.as_bytes()
                || key.len() != prefix.as_bytes().len() + 32
                || note.action > 1
                || note.recipient.len() != 43
            {
                return Err(WalletError::Note);
            }
            notes.push(note);
        }
        Ok((notes, page.next))
    }

    /// Bounded complete current note/lock DATA for owner-local inspection.
    /// Unlike note-value candidates, this includes locked/spent/zero notes.
    pub(crate) fn inspection_notes_and_locks(
        &mut self,
    ) -> Result<(Vec<NoteData>, Vec<(Id, LockData)>)> {
        self.ensure_committed()?;
        self.metadata()?;
        let notes = self.engine.prefix(
            CurrentIndexKey::new(b"note/")?.as_bytes(),
            None,
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let locks = self.engine.prefix(
            CurrentIndexKey::new(b"lock/")?.as_bytes(),
            None,
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if notes.next.is_some() || locks.next.is_some() {
            return Err(WalletError::Limit);
        }
        let note_prefix = CurrentIndexKey::new(b"note/")?;
        let lock_prefix = CurrentIndexKey::new(b"lock/")?;
        let mut owned = Vec::new();
        for (key, raw) in notes.rows {
            let note: NoteData = decode(&raw)?;
            if key != current_key(b"note/", &note.nullifier)?.as_bytes()
                || key.len() != note_prefix.as_bytes().len() + 32
                || note.action > 1
                || note.recipient.len() != 43
            {
                return Err(WalletError::Note);
            }
            owned.push(note);
        }
        let mut reserved = Vec::new();
        for (key, raw) in locks.rows {
            if key.len() != lock_prefix.as_bytes().len() + 32 {
                return Err(WalletError::Artifact);
            }
            let nf: Id = key[key.len() - 32..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            reserved.push((nf, decode(&raw)?));
        }
        Ok((owned, reserved))
    }
    /// Descending-value candidate DATA. Eligibility always needs native checks.
    pub(crate) fn note_candidates(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<indexed_store::Page> {
        self.ensure_committed()?;
        self.metadata()?;
        self.engine.prefix(
            CurrentIndexKey::new(b"note-value/")?.as_bytes(),
            cursor,
            limit,
            indexed_store::MAX_PAGE_BYTES,
        )
    }
    /// Fail-closed draft seam: the immediate-head prototype cannot establish
    /// a joint selection. Root's staged backend replaces this with exact head
    /// comparison under its sole owned lease before any mutation. No authority
    /// constructor, caller trust trait or fresh-identity fallback is offered.
    pub(crate) fn check_joint_selection(&mut self, expected: Id) -> Result<()> {
        self.ensure_committed()?;
        self.engine.check_joint_selection(expected)
    }
    /// Active-original DATA only; the owning Wallet rechecks native eligibility.
    /// Logical continuation permits a durable cursor after an attempted original
    /// without collecting terminal history or retaining generation-stale pages.
    pub(crate) fn recovery_original_ids(
        &mut self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<(Vec<Id>, Option<Id>)> {
        self.ensure_committed()?;
        self.metadata()?;
        if !(1..=32).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(b"original/")?;
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let lower = match after {
            None => prefix.as_bytes().to_vec(),
            Some(id) => {
                let mut key = current_key(b"original/", &id)?.as_bytes().to_vec();
                key.push(0);
                key
            }
        };
        let page = self
            .engine
            .range(Some(&lower), Some(&upper), None, limit, 64 * 1024)?;
        let mut ids = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            let id: Id = decode(&raw)?;
            if key != current_key(b"original/", &id)?.as_bytes() {
                return Err(WalletError::Artifact);
            }
            ids.push(id);
        }
        let next = if page.next.is_some() {
            Some(*ids.last().ok_or(WalletError::Artifact)?)
        } else {
            None
        };
        Ok((ids, next))
    }
    /// Retained scope reverse lookup includes original and all child scopes,
    /// even after current work is retired. It supplies DATA for native recheck.
    /// Exactly one bounded index row is needed to establish an association.
    pub(crate) fn retained_scope_operation(&mut self, nf: &Id) -> Result<Option<OperationRecord>> {
        self.metadata()?;
        let prefix = key(b"p/candidate/", nf);
        let page = self.engine.prefix(&prefix, None, 1, 64 * 1024)?;
        let Some((row_key, raw)) = page.rows.into_iter().next() else {
            return Ok(None);
        };
        let tx: Id = decode(&raw)?;
        let mut expected = prefix;
        expected.extend(tx);
        if row_key != expected {
            return Err(WalletError::Artifact);
        }
        let record = self.operation(&tx)?.ok_or(WalletError::Artifact)?;
        if !record.candidate_scope.contains(nf) {
            return Err(WalletError::Artifact);
        }
        Ok(Some(record))
    }
    pub(crate) fn child_invalidation(
        &mut self,
        child: &Id,
    ) -> Result<Option<ChildInvalidationData>> {
        self.ensure_committed()?;
        self.metadata()?;
        let data: Option<ChildInvalidationData> =
            self.optional(current_key(b"invalidation/", child)?.as_bytes())?;
        if data.as_ref().is_some_and(|data| data.child != *child) {
            return Err(WalletError::Artifact);
        }
        Ok(data)
    }
    pub(crate) fn live_child(&mut self, original: &Id) -> Result<Option<Id>> {
        self.ensure_committed()?;
        let lineage: Lineage = self.required(current_key(b"lineage/", original)?.as_bytes())?;
        if lineage.original != *original {
            return Err(WalletError::Artifact);
        }
        Ok(lineage.live_child)
    }
    /// Private DATA guards for exact-byte outbox retry. Native full-scope
    /// spend/seal checks remain mandatory in the owning WalletV2 caller.
    pub(crate) fn outbox_retry_data(&mut self, tx: &Id) -> Result<()> {
        self.metadata()?;
        let operation = self.operation(tx)?.ok_or(WalletError::UnknownOperation)?;
        let state = self.state_data(tx)?.ok_or(WalletError::Artifact)?;
        if !matches!(state.state, CurrentState::Pending | CurrentState::Final) {
            return Err(WalletError::TerminalOperation);
        }
        if operation.original.is_none() && self.recovery_child_exists(tx)? {
            return Err(WalletError::TerminalOperation);
        }
        for nf in &operation.owned_real_inputs {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != operation.original.unwrap_or(*tx)
                || lock.current_child != operation.original.map(|_| *tx)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    /// Retained child existence blocks baseline ordinary retry, including the
    /// interval before proof publication (checked separately through locks).
    pub(crate) fn recovery_child_exists(&mut self, original: &Id) -> Result<bool> {
        self.metadata()?;
        let lineage: Lineage = self.required(current_key(b"lineage/", original)?.as_bytes())?;
        if lineage.original != *original
            || (lineage.child_count == 0 && lineage.live_child.is_some())
        {
            return Err(WalletError::Artifact);
        }
        Ok(lineage.child_count != 0)
    }
    /// Authenticated private terminal association DATA. It never supplies
    /// monetary finality; WalletV2 verifies the child and every original spend.
    pub(crate) fn recovered_child(&mut self, original: &Id) -> Result<Option<OperationRecord>> {
        self.metadata()?;
        let parent = self
            .operation(original)?
            .ok_or(WalletError::UnknownOperation)?;
        if parent.original.is_some() {
            return Err(WalletError::Artifact);
        }
        if self
            .state_data(original)?
            .ok_or(WalletError::Artifact)?
            .state
            != CurrentState::Recovered
        {
            return Ok(None);
        }
        let lineage: Lineage = self.required(current_key(b"lineage/", original)?.as_bytes())?;
        if lineage.original != *original || lineage.child_count == 0 || lineage.live_child.is_some()
        {
            return Err(WalletError::Artifact);
        }
        let mut key = key(b"p/child/", original);
        key.extend(lineage.child_count.to_be_bytes());
        let tx: Id = self.required(&key)?;
        let child = self.operation(&tx)?.ok_or(WalletError::Artifact)?;
        if child.original != Some(*original)
            || child
                .owned_real_inputs
                .iter()
                .any(|nf| !parent.owned_real_inputs.contains(nf))
            || self.state_data(&tx)?.ok_or(WalletError::Artifact)?.state
                != CurrentState::Checkpointed
        {
            return Err(WalletError::Artifact);
        }
        Ok(Some(child))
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
    pub(crate) fn swap_intent(&mut self, id: &Id) -> Result<Option<SwapIntentData>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/swap-intent/", id))
    }
    pub(crate) fn swap_outbox(&mut self, id: &Id) -> Result<Option<SwapOutboxData>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/swap-outbox/", id))
    }
    pub(crate) fn swap_outbox_for_lock(&mut self, lock: &Id) -> Result<Option<SwapOutboxData>> {
        self.ensure_committed()?;
        let mut cursor = None;
        let mut count = 0usize;
        let mut found = None;
        loop {
            let page = self.engine.prefix(
                b"p/swap-outbox/",
                cursor.as_ref(),
                32,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (row, raw) in page.rows {
                count += 1;
                if count > 128 {
                    return Err(WalletError::Artifact);
                }
                let outbox: SwapOutboxData = decode(&raw)?;
                if row != key(b"p/swap-outbox/", &outbox.id) {
                    return Err(WalletError::Artifact);
                }
                if &outbox.lock_id == lock {
                    if found.is_some() {
                        return Err(WalletError::Artifact);
                    }
                    found = Some(outbox);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(found);
            }
        }
    }
    /// One encrypted joint selection installs both real locks and the native
    /// request. A worker receives spending material only after this succeeds.
    pub(crate) fn reserve_swap(&mut self, mut intent: SwapIntentData) -> Result<SwapIntentData> {
        self.ensure_committed()?;
        self.metadata()?;
        if self.metadata.seed_only_guard
            || self.metadata.contradiction_guard
            || intent.inputs[0] == intent.inputs[1]
            || intent.witnesses.len() != 2
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
            || intent.claim_receiver.len() != 43
            || intent.refund_receiver.len() != 43
            || intent.amount == 0
            || intent.terms.len() != cec_crypto::swap::SWAP_TERMS_BYTES
            || self.intent_state(&intent.id)?.is_some()
            || self.swap_intent(&intent.id)?.is_some()
            || self.swap_outbox(&intent.id)?.is_some()
            || self.receiver_assignment(&intent.id)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.metadata.swap_count >= 128 {
            return Err(WalletError::Limit);
        }
        // Keep native escrow completion backing separate from ordinary/recovery
        // lineage credits. Until authenticated terminal compaction is supported,
        // this conservative backing is retained through terminal tombstones.
        let credit = completion_credit(intent.id, false, cec_crypto::swap::SWAP_LOCK_BYTES as u64)?;
        let objects = credit_sum(&credit.objects, 0)?;
        let heads = credit_sum(&credit.heads, 0)?;
        let (protected_objects, protected_heads) = protected_space(&self.metadata)?;
        self.check_admission_headroom(
            protected_objects
                .checked_add(objects)
                .ok_or(WalletError::Arithmetic)?,
            protected_heads
                .checked_add(heads)
                .ok_or(WalletError::Arithmetic)?,
        )?;
        let mut batch = self.batch();
        batch.metadata.swap_credit_objects = batch
            .metadata
            .swap_credit_objects
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        batch.metadata.swap_credit_heads = batch
            .metadata
            .swap_credit_heads
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        batch.metadata.swap_count += 1;
        intent.change_index = batch.metadata.next_change;
        increment(&mut batch.metadata.next_change)?;
        batch.event(EventData::Counter {
            internal: true,
            used: intent.change_index,
        })?;
        for nf in &intent.inputs {
            if self.lock_data(nf)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let note = self.note_data(nf)?.ok_or(WalletError::Note)?;
            if note.value == 0 {
                return Err(WalletError::Note);
            }
            batch.current(
                lock_key(nf)?,
                &LockData {
                    original: intent.id,
                    current_child: None,
                },
            )?;
            batch.removed.push(note_value_key(note.value, nf)?);
        }
        batch.retained(key(b"p/swap-intent/", &intent.id), &intent)?;
        batch.current(current_key(b"swap-pending/", &intent.id)?, &intent.id)?;
        crate::swap_fault::point("intent-before")?;
        self.commit(batch)?;
        crate::swap_fault::point("intent-after")?;
        Ok(intent)
    }
    /// Exact frozen lock and pre-existing reservations become durable together;
    /// retries compare all bytes and never consume another change address.
    pub(crate) fn finish_swap(&mut self, outbox: &SwapOutboxData) -> Result<()> {
        self.ensure_committed()?;
        if let Some(old) = self.swap_outbox(&outbox.id)? {
            return if old.lock_id == outbox.lock_id
                && old.request_digest == outbox.request_digest
                && old.inputs == outbox.inputs
                && old.bytes == outbox.bytes
            {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
        let intent = self
            .swap_intent(&outbox.id)?
            .ok_or(WalletError::UnknownOperation)?;
        if outbox.request_digest != intent.request_digest
            || outbox.inputs != intent.inputs
            || outbox.bytes.len() != cec_crypto::swap::SWAP_LOCK_BYTES
        {
            return Err(WalletError::Artifact);
        }
        for nf in &outbox.inputs {
            if self
                .lock_data(nf)?
                .is_none_or(|l| l.original != outbox.id || l.current_child.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        batch.retained(key(b"p/swap-outbox/", &outbox.id), outbox)?;
        batch
            .removed
            .push(current_key(b"swap-pending/", &outbox.id)?);
        crate::swap_fault::point("branches-before")?;
        self.commit(batch)?;
        crate::swap_fault::point("branches-after")
    }
    pub(crate) fn pending_swaps(&mut self, after: Option<&Id>, limit: usize) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        if !(1..=32).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(b"swap-pending/")?;
        let mut lower = prefix.as_bytes().to_vec();
        if let Some(after) = after {
            lower.extend_from_slice(after);
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self
            .engine
            .range(Some(&lower), Some(&upper), None, limit, 64 * 1024)?;
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn financial_metadata_bytes(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        encode(self.metadata()?)
    }
    /// Internally minted logical note key, bounded to the exact index shape.
    /// Every resumed range authenticates the newly selected complete root.
    pub(crate) fn candidate_ids_seek(
        &mut self,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<Id>, Option<Vec<u8>>)> {
        self.metadata()?;
        if !(1..=indexed_store::MAX_PAGE_ROWS).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(b"note-value/")?;
        let mut lower = prefix.as_bytes().to_vec();
        if let Some(after) = after {
            if !after.starts_with(prefix.as_bytes()) || after.len() != prefix.as_bytes().len() + 40
            {
                return Err(WalletError::Artifact);
            }
            lower = after.to_vec();
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            limit,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let next = if page.next.is_some() {
            Some(page.rows.last().ok_or(WalletError::Artifact)?.0.clone())
        } else {
            None
        };
        let mut ids = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            let id: Id = decode(&raw)?;
            if key.len() != prefix.as_bytes().len() + 40 || key[key.len() - 32..] != id {
                return Err(WalletError::Artifact);
            }
            ids.push(id);
        }
        Ok((ids, next))
    }
    pub(crate) fn candidate_ids(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<(Vec<Id>, Option<Cursor>)> {
        self.ensure_committed()?;
        let page = self.note_candidates(cursor, limit)?;
        let mut ids = Vec::with_capacity(page.rows.len());
        for (_, raw) in page.rows {
            ids.push(decode(&raw)?);
        }
        Ok((ids, page.next))
    }
    fn nam_inputless_intent(&mut self, intent: &IntentData) -> Result<bool> {
        #[cfg(feature = "pndr-send-candidate")]
        if intent.original.is_none() && intent.receiver.len() == 32 {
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
            || !matches!(intent.receiver.len(), 32 | 43)
            || intent.sequence == 0
            || intent.sequence > self.metadata.intent_count
            || intent.witnesses.len() != intent.inputs.len()
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
        {
            return Err(WalletError::Artifact);
        }
        Ok(intent)
    }
    /// Atomically reserves real-input locks, durable intent and change counter
    /// before the proof worker receives any spending material. Failed proofs do
    /// not unlock inputs. This is private to the owning genuine WalletV2 path.
    pub(crate) fn reserve_intent(&mut self, intent: IntentData) -> Result<IntentData> {
        self.reserve_intent_budget(intent, MAX_BLOB)
    }
    pub(crate) fn reserve_intent_budget(
        &mut self,
        intent: IntentData,
        receipt_limit: u64,
    ) -> Result<IntentData> {
        self.reserve_intent_with_extra(intent, receipt_limit, None)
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
                        && intent.original.is_none()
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
            || !matches!(intent.receiver.len(), 32 | 43)
            || intent.amount == 0
            || (!valid_scope(&intent.inputs) && !(inputless && intent.inputs.is_empty()))
            || intent.witnesses.len() != intent.inputs.len()
            || intent.witnesses.iter().any(|w| w.siblings.len() != 32)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if if intent.original.is_some() {
            self.metadata.active_recovery >= self.metadata.admission.recovery_reserve
        } else {
            self.metadata.active_ordinary >= self.metadata.admission.ordinary_active
        } {
            eprintln!("PNDR_PREPARE stage=ACTIVE_INTENT_CAPACITY class=limit");
            return Err(WalletError::Limit);
        }
        if self.engine.read(&key(b"p/intent/", &intent.id))?.is_some()
            || self.swap_intent(&intent.id)?.is_some()
            || self.swap_outbox(&intent.id)?.is_some()
            || self.receiver_assignment(&intent.id)?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        let credit = self
            .admission_credit(intent.id, intent.original, receipt_limit)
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
        if let Some(original) = intent.original {
            if !self.metadata.recovery_v2 || self.live_child(&original)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let parent = self
                .operation(&original)?
                .ok_or(WalletError::UnknownOperation)?;
            if parent.original.is_some()
                || intent
                    .inputs
                    .iter()
                    .any(|nf| !parent.owned_real_inputs.contains(nf))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let used = batch.metadata.next_change;
            increment(&mut batch.metadata.next_change)?;
            batch.event(EventData::Counter {
                internal: true,
                used,
            })?;
        }
        if intent.receiver.len() == 43 && intent.change > 0 {
            intent.change_index = Some(batch.metadata.next_change);
            increment(&mut batch.metadata.next_change)?;
            batch.event(EventData::Counter {
                internal: true,
                used: intent.change_index.ok_or(WalletError::Artifact)?,
            })?;
        } else {
            intent.change_index = None;
        }
        for nf in &intent.inputs {
            let lock = self.lock_data(nf)?;
            if match intent.original {
                None => lock.is_some(),
                Some(original) => {
                    lock.is_none_or(|l| l.original != original || l.current_child.is_some())
                }
            } {
                return Err(WalletError::RecoveryGuarded);
            }
            let old_note = if intent.receiver.len() == 43 {
                Some(self.note_data(nf)?.ok_or(WalletError::Note)?)
            } else {
                #[cfg(feature = "pndr-note-import-candidate")]
                self.nam_note(nf)?.ok_or(WalletError::Note)?;
                #[cfg(not(feature = "pndr-note-import-candidate"))]
                return Err(WalletError::Network);
                None
            };
            batch.current(
                lock_key(nf)?,
                &LockData {
                    original: intent.original.unwrap_or(intent.id),
                    current_child: intent.original.map(|_| intent.id),
                },
            )?;
            batch.bound()?;
            if let Some(note) = old_note {
                batch.removed.push(note_value_key(note.value, nf)?);
            }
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
        if let Some((key, raw)) = extra {
            batch.retained.push((key, raw));
        }
        if intent.original.is_some() {
            batch.metadata.active_recovery += 1;
        } else {
            batch.metadata.active_ordinary += 1;
        }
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
    /// WalletV2 calls this only after genuine verification and current-snapshot
    /// rechecks. One coherent commit changes the intent locks to operation locks
    /// and installs the exact outbox identity without releasing any baseline input.
    pub(crate) fn finish_intent(
        &mut self,
        id: Id,
        tx: Id,
        bytes: &[u8],
        scope: [Id; 2],
    ) -> Result<bool> {
        self.ensure_committed()?;
        let intent = self.intent_data(&id)?;
        let state: IntentState = self.required(current_key(b"proof-intent/", &id)?.as_bytes())?;
        if let IntentState::Proved { tx: old } = state {
            if old != tx {
                return Err(WalletError::Artifact);
            }
            let op = self.operation(&tx)?.ok_or(WalletError::Artifact)?;
            return if self.blob_equals(&op.bytes, bytes)? {
                Ok(false)
            } else {
                Err(WalletError::Artifact)
            };
        }
        for nf in &intent.inputs {
            if self.lock_data(nf)?.is_none_or(|lock| {
                lock.original != intent.original.unwrap_or(id)
                    || lock.current_child != intent.original.map(|_| id)
            }) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.retain_operation(
            tx,
            bytes,
            &intent.inputs,
            scope,
            intent.original,
            true,
            Some(id),
        )
    }

    /// Native-owning WalletV2 supplies checked inclusion data through its opaque
    /// CheckedInclusion object. This private DTO method cannot create that object.
    /// It removes only CURRENT references; immutable history and old roots remain.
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
        if op.original.is_some()
            || self
                .state_data(&row.tx)?
                .is_none_or(|s| s.state != CurrentState::Pending)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &op.owned_real_inputs {
            if self
                .lock_data(nf)?
                .is_none_or(|l| l.original != row.tx || l.current_child.is_some())
            {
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
        for nf in &op.candidate_scope {
            batch.bound()?;
            batch.removed.push(candidate_current_key(nf, &row.tx)?);
        }
        batch.bound()?;
        batch.removed.push(current_key(b"active/", &row.tx)?);
        batch.bound()?;
        batch.removed.push(current_key(b"original/", &row.tx)?);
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
            if intent.original.is_some()
                || !request.matches_intent(&intent)?
                || intent.inputs.is_empty()
                || request.contribution.as_ref() != Some(approval)
                || self.optional::<Id>(current_key(b"active-intent/", &command)?.as_bytes())?
                    != Some(command)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &intent.inputs {
                if self
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != command || l.current_child.is_some())
                {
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
            || intent.original.is_some()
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
    pub(crate) fn retire_included(
        &mut self,
        tx: Id,
        original: Option<Id>,
        consumed: &[Id],
        late_child: Option<&ChildInvalidationData>,
    ) -> Result<bool> {
        let mut batch = self.batch();
        let changed = self.append_included(&mut batch, tx, original, consumed, late_child)?;
        if changed {
            self.commit(batch)?;
        }
        Ok(changed)
    }
    // Shared retirement validator/effects. The caller owns exactly one final
    // commit; every immutable event, credit and lineage check remains here.
    fn append_included(
        &mut self,
        batch: &mut Batch,
        tx: Id,
        original: Option<Id>,
        consumed: &[Id],
        late_child: Option<&ChildInvalidationData>,
    ) -> Result<bool> {
        self.ensure_committed()?;
        self.metadata()?;
        let operation = self.operation(&tx)?.ok_or(WalletError::UnknownOperation)?;
        if operation.original != original
            || (consumed.is_empty() && !operation.owned_real_inputs.is_empty())
            || consumed.len() > cec_nam::note::INPUTS
            || (original.is_none() && operation.owned_real_inputs != consumed)
        {
            return Err(WalletError::Artifact);
        }
        let state = self.state_data(&tx)?.ok_or(WalletError::Artifact)?;
        if state.state == CurrentState::Checkpointed {
            return Ok(false);
        }
        if original.is_none() && late_child.is_none() && self.live_child(&tx)?.is_none() {
            // An unpublished child has locks but no published lineage. Close
            // its own reserved credit/slot with the parent in this SAME batch.
            let mut prepared = None;
            for nf in &operation.owned_real_inputs {
                if let Some(child) = self
                    .lock_data(nf)?
                    .ok_or(WalletError::RecoveryGuarded)?
                    .current_child
                {
                    if prepared.is_some_and(|prior| prior != child) {
                        return Err(WalletError::Artifact);
                    }
                    prepared = Some(child);
                }
            }
            if let Some(child) = prepared {
                self.append_included_prepared_child(batch, child, tx, false)?;
            }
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
        batch.bound()?;
        batch.removed.push(current_key(b"active/", &tx)?);
        if original.is_none() {
            batch.bound()?;
            batch.removed.push(current_key(b"original/", &tx)?);
        }
        for nf in &operation.candidate_scope {
            batch.bound()?;
            batch.removed.push(candidate_current_key(nf, &tx)?);
        }
        if original.is_some() {
            batch.metadata.active_recovery = batch
                .metadata
                .active_recovery
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
        } else {
            batch.metadata.active_ordinary = batch
                .metadata
                .active_ordinary
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
        }
        self.charge_credit(batch, tx, 2, true)?;
        let root = original.unwrap_or(tx);
        for nf in consumed {
            let lock = self.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
            if lock.original != root
                || (original.is_some()
                    && operation.owned_real_inputs.contains(nf)
                    && lock.current_child != Some(tx))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.bound()?;
            batch.removed.push(lock_key(nf)?);
            if let Some(note) = self.note_data(nf)? {
                batch.bound()?;
                batch.removed.push(note_value_key(note.value, nf)?);
            }
        }
        if let Some(original) = original {
            self.charge_credit(batch, original, 2, true)?;
            let parent = self.operation(&original)?.ok_or(WalletError::Artifact)?;
            if parent.original.is_some() || parent.owned_real_inputs != consumed {
                return Err(WalletError::Artifact);
            }
            let event = batch.event(EventData::State {
                tx: original,
                state: CurrentState::Recovered,
            })?;
            batch.current(
                state_key(&original)?,
                &StateData {
                    state: CurrentState::Recovered,
                    latest_event: event,
                },
            )?;
            batch.bound()?;
            batch.removed.push(current_key(b"active/", &original)?);
            batch.bound()?;
            batch.removed.push(current_key(b"original/", &original)?);
            for nf in &parent.candidate_scope {
                batch.bound()?;
                batch.removed.push(candidate_current_key(nf, &original)?);
            }
            batch.metadata.active_ordinary = batch
                .metadata
                .active_ordinary
                .checked_sub(1)
                .ok_or(WalletError::Artifact)?;
            let mut lineage: Lineage =
                self.required(current_key(b"lineage/", &original)?.as_bytes())?;
            if lineage.live_child != Some(tx) {
                return Err(WalletError::Artifact);
            }
            lineage.live_child = None;
            batch.current(current_key(b"lineage/", &original)?, &lineage)?;
        }
        if original.is_none() {
            let mut lineage: Lineage = self.required(current_key(b"lineage/", &tx)?.as_bytes())?;
            match (lineage.live_child, late_child) {
                (None, None) => {}
                (Some(child), Some(invalidation)) if child == invalidation.child => {
                    self.charge_credit(batch, child, 2, true)?;
                    let child_record = self.operation(&child)?.ok_or(WalletError::Artifact)?;
                    if child_record.original != Some(tx)
                        || invalidation.spending_tx != tx
                        || invalidation.height == 0
                        || !child_record
                            .owned_real_inputs
                            .contains(&invalidation.nullifier)
                    {
                        return Err(WalletError::Artifact);
                    }
                    let event = batch.event(EventData::Invalidation {
                        child,
                        height: invalidation.height,
                    })?;
                    let mut evidence = key(b"p/invalidation/", &child);
                    evidence.extend(invalidation.height.to_be_bytes());
                    batch.retained(evidence, invalidation)?;
                    batch.current(current_key(b"invalidation/", &child)?, invalidation)?;
                    batch.current(
                        state_key(&child)?,
                        &StateData {
                            state: CurrentState::Conflicted,
                            latest_event: event,
                        },
                    )?;
                    batch.bound()?;
                    batch.removed.push(current_key(b"active/", &child)?);
                    for nf in &child_record.candidate_scope {
                        batch.bound()?;
                        batch.removed.push(candidate_current_key(nf, &child)?);
                    }
                    batch.metadata.active_recovery = batch
                        .metadata
                        .active_recovery
                        .checked_sub(1)
                        .ok_or(WalletError::Artifact)?;
                    lineage.live_child = None;
                    batch.current(current_key(b"lineage/", &tx)?, &lineage)?;
                }
                _ => return Err(WalletError::Artifact),
            }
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
                            for nf in &record.candidate_scope {
                                let mut reverse = key(b"p/candidate/", nf);
                                reverse.extend(record.tx);
                                let id: Id = self.required(&reverse)?;
                                if id != record.tx {
                                    return Err(WalletError::Artifact);
                                }
                            }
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
    fn admission_credit(
        &mut self,
        id: Id,
        original: Option<Id>,
        receipt_limit: u64,
    ) -> Result<CompletionCredit> {
        self.metadata()?;
        let recovery = original.is_some();
        let mut credit = completion_credit(id, recovery, receipt_limit)?;
        #[cfg(feature = "pndr-send-candidate")]
        if self.metadata.profile == cec_crypto::pndr_public::descriptor_id() {
            // S17 keeps four individually durable frames backed until authentic
            // terminal inclusion. Shared ESCAPE decisions are charged by the
            // actual finite provider profile, not native acknowledgements.
            // No receipt/status can
            // release this conservative reserve early.
            const SEND_COMMITS: u64 = 6;
            credit.objects[2] = credit.objects[2]
                .checked_add(
                    SEND_COMMITS
                        .checked_mul(CREDIT_ROW_OBJECT * 2 + CREDIT_MANIFEST_OBJECT)
                        .ok_or(WalletError::Arithmetic)?,
                )
                .ok_or(WalletError::Arithmetic)?;
            credit.heads[2] = credit.heads[2]
                .checked_add(
                    SEND_COMMITS
                        .checked_mul(CREDIT_HEAD_COMMIT)
                        .ok_or(WalletError::Arithmetic)?,
                )
                .ok_or(WalletError::Arithmetic)?;
        }
        let ledger = &self.metadata.completion;
        if if recovery {
            ledger.recovery_open >= self.metadata.admission.recovery_reserve
        } else {
            ledger.ordinary_open >= self.metadata.admission.ordinary_active
        } {
            return Err(WalletError::Limit);
        }
        if let Some(original) = original {
            let root = self.credit_owner(original)?;
            let budget: RecoveryBudget =
                self.required(current_key(b"recovery-budget/", &root)?.as_bytes())?;
            budget.remaining()?;
            let (objects, heads) = recovery_unit(&credit)?;
            if budget.root != root
                || budget.closed
                || budget.drawn >= budget.assigned
                || objects > budget.unit_objects
                || heads > budget.unit_heads
            {
                return Err(WalletError::Limit);
            }
            credit.recovery_root = Some(root);
            // Already-authorized child draws its parent's backed allowance.
            // Completion/recovery progress has no new headroom admission gate.
        } else {
            let (objects, heads) = protected_space(&self.metadata)?;
            let future = if self.metadata.recovery_v2 {
                recovery_unit(&credit)?
            } else {
                (0, 0)
            };
            let objects = objects
                .checked_add(credit_sum(&credit.objects, 0)?)
                .and_then(|n| n.checked_add(future.0))
                .ok_or(WalletError::Arithmetic)?;
            let heads = heads
                .checked_add(credit_sum(&credit.heads, 0)?)
                .and_then(|n| n.checked_add(future.1))
                .ok_or(WalletError::Arithmetic)?;
            self.check_admission_headroom(objects, heads)?;
        }
        Ok(credit)
    }
    fn credit_owner(&mut self, tx: Id) -> Result<Id> {
        Ok(self.optional(&key(b"p/credit-owner/", &tx))?.unwrap_or(tx))
    }
    pub(crate) fn ensure_recovery_budget(
        &mut self,
        original: Id,
        total_candidates: u32,
    ) -> Result<()> {
        self.metadata()?;
        if total_candidates == 0 || total_candidates > MAX_RECOVERY_CANDIDATES {
            return Err(WalletError::Limit);
        }
        let operation = self.operation(&original)?.ok_or(WalletError::Artifact)?;
        if operation.original.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = self.credit_owner(original)?;
        let budget: RecoveryBudget =
            self.required(current_key(b"recovery-budget/", &root)?.as_bytes())?;
        budget.remaining()?;
        if budget.root != root || budget.closed {
            return Err(WalletError::RecoveryGuarded);
        }
        if total_candidates <= budget.assigned {
            return Ok(());
        }
        let added = total_candidates - budget.assigned;
        let objects = budget
            .unit_objects
            .checked_mul(u64::from(added))
            .ok_or(WalletError::Arithmetic)?;
        let heads = budget
            .unit_heads
            .checked_mul(u64::from(added))
            .ok_or(WalletError::Arithmetic)?;
        let required = protected_space(&self.metadata)?;
        self.check_admission_headroom(
            required
                .0
                .checked_add(objects)
                .ok_or(WalletError::Arithmetic)?,
            required
                .1
                .checked_add(heads)
                .ok_or(WalletError::Arithmetic)?,
        )?;
        let mut batch = self.batch();
        self.topup_recovery_budget(&mut batch, budget, total_candidates)?;
        self.commit(batch)
    }
    fn topup_recovery_budget(
        &mut self,
        batch: &mut Batch,
        mut budget: RecoveryBudget,
        total: u32,
    ) -> Result<()> {
        if total <= budget.assigned || total > MAX_RECOVERY_CANDIDATES || budget.closed {
            return Err(WalletError::Artifact);
        }
        let added = total - budget.assigned;
        let objects = budget
            .unit_objects
            .checked_mul(u64::from(added))
            .ok_or(WalletError::Arithmetic)?;
        let heads = budget
            .unit_heads
            .checked_mul(u64::from(added))
            .ok_or(WalletError::Arithmetic)?;
        let ledger = &mut batch.metadata.completion;
        ledger.future_object_remaining = ledger
            .future_object_remaining
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.future_head_remaining = ledger
            .future_head_remaining
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        ledger.future_object_assigned_highwater = ledger
            .future_object_assigned_highwater
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.future_head_assigned_highwater = ledger
            .future_head_assigned_highwater
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        budget.assigned = total;
        let mut row = key(b"p/recovery-budget-topup/", &budget.root);
        row.extend(total.to_be_bytes());
        batch.retained(
            row,
            &RecoveryTopup {
                root: budget.root,
                added,
                total,
                objects,
                heads,
            },
        )?;
        batch.current(current_key(b"recovery-budget/", &budget.root)?, &budget)
    }
    fn install_credit(&mut self, batch: &mut Batch, mut credit: CompletionCredit) -> Result<()> {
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
        if !credit.recovery && batch.metadata.recovery_v2 {
            let (unit_objects, unit_heads) = recovery_unit(&credit)?;
            let budget = RecoveryBudget {
                root: credit.id,
                unit_objects,
                unit_heads,
                assigned: 0,
                drawn: 0,
                closed: false,
            };
            self.topup_recovery_budget(batch, budget, 1)?;
        } else if let Some(root) = credit.recovery_root {
            let budget_key = current_key(b"recovery-budget/", &root)?;
            let mut budget: RecoveryBudget = self.required(budget_key.as_bytes())?;
            budget.remaining()?;
            if budget.root != root || budget.closed || budget.drawn >= budget.assigned {
                return Err(WalletError::Limit);
            }
            budget.drawn = budget.drawn.checked_add(1).ok_or(WalletError::Arithmetic)?;
            credit.draw_sequence = budget.drawn;
            let ledger = &mut batch.metadata.completion;
            ledger.future_object_remaining = ledger
                .future_object_remaining
                .checked_sub(budget.unit_objects)
                .ok_or(WalletError::Artifact)?;
            ledger.future_head_remaining = ledger
                .future_head_remaining
                .checked_sub(budget.unit_heads)
                .ok_or(WalletError::Artifact)?;
            ledger.future_object_drawn_highwater = ledger
                .future_object_drawn_highwater
                .checked_add(budget.unit_objects)
                .ok_or(WalletError::Arithmetic)?;
            ledger.future_head_drawn_highwater = ledger
                .future_head_drawn_highwater
                .checked_add(budget.unit_heads)
                .ok_or(WalletError::Arithmetic)?;
            // Immutable child assignment records its one-shot draw. No refund
            // on invalidation; a later child needs another backed allowance.
            let mut draw = key(b"p/recovery-budget-draw/", &root);
            draw.extend(budget.drawn.to_be_bytes());
            batch.retained(draw, &credit.id)?;
            batch.current(budget_key, &budget)?;
        }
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
        if credit.recovery {
            ledger.recovery_open = ledger
                .recovery_open
                .checked_add(1)
                .ok_or(WalletError::Arithmetic)?;
        } else {
            ledger.ordinary_open = ledger
                .ordinary_open
                .checked_add(1)
                .ok_or(WalletError::Arithmetic)?;
        }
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
            if credit.recovery {
                ledger.recovery_open = ledger
                    .recovery_open
                    .checked_sub(1)
                    .ok_or(WalletError::Artifact)?;
            } else {
                ledger.ordinary_open = ledger
                    .ordinary_open
                    .checked_sub(1)
                    .ok_or(WalletError::Artifact)?;
            }
        }
        if credit.done == 15 {
            if !credit.recovery && batch.metadata.recovery_v2 {
                self.close_recovery_budget(batch, id)?;
            }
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
    fn close_recovery_budget(&mut self, batch: &mut Batch, root: Id) -> Result<()> {
        let row = current_key(b"recovery-budget/", &root)?;
        let pending = batch
            .current
            .iter()
            .position(|(k, _)| k.as_bytes() == row.as_bytes());
        let mut budget: RecoveryBudget = match pending {
            Some(i) => decode(&batch.current[i].1)?,
            None => self.required(row.as_bytes())?,
        };
        if budget.root != root || budget.closed {
            return Err(WalletError::Artifact);
        }
        let (objects, heads) = budget.remaining()?;
        let ledger = &mut batch.metadata.completion;
        ledger.future_object_remaining = ledger
            .future_object_remaining
            .checked_sub(objects)
            .ok_or(WalletError::Artifact)?;
        ledger.future_head_remaining = ledger
            .future_head_remaining
            .checked_sub(heads)
            .ok_or(WalletError::Artifact)?;
        ledger.future_object_released_highwater = ledger
            .future_object_released_highwater
            .checked_add(objects)
            .ok_or(WalletError::Arithmetic)?;
        ledger.future_head_released_highwater = ledger
            .future_head_released_highwater
            .checked_add(heads)
            .ok_or(WalletError::Arithmetic)?;
        budget.closed = true;
        batch.retained(key(b"p/recovery-budget-final/", &root), &budget)?;
        if let Some(i) = pending {
            batch.current.remove(i);
        }
        batch.bound()?;
        batch.removed.push(row);
        Ok(())
    }
    fn charge_emergency(&mut self, batch: &mut Batch, phase: usize) -> Result<()> {
        let credit = completion_credit([0; 32], false, MAX_BLOB)?;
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
    /// Negative fixture only: audit supplied metadata against the actual current
    /// retained native rows. No metadata, head, or financial state is changed.
    #[cfg(test)]
    pub(crate) fn audit_native_metadata_for_test(&mut self, metadata: &Metadata) -> Result<()> {
        self.ensure_committed()?;
        audit_native_swap_backing(&mut self.engine, metadata)?;
        audit_native_control_backing(&mut self.engine, metadata)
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

fn audit_recovery_budget_engine(engine: &mut IndexedStore, metadata: &Metadata) -> Result<()> {
    let mut cursor = None;
    let mut assigned_objects = 0u64;
    let mut assigned_heads = 0u64;
    let mut drawn_objects = 0u64;
    let mut drawn_heads = 0u64;
    let mut released_objects = 0u64;
    let mut released_heads = 0u64;
    let mut remaining_objects = 0u64;
    let mut remaining_heads = 0u64;
    loop {
        let page = engine.prefix(
            b"p/recovery-budget-topup/",
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let topup: RecoveryTopup = decode(&raw)?;
            let mut expected = key(b"p/recovery-budget-topup/", &topup.root);
            expected.extend(topup.total.to_be_bytes());
            if row != expected
                || topup.added == 0
                || topup.added > topup.total
                || topup.total > MAX_RECOVERY_CANDIDATES
            {
                return Err(WalletError::Artifact);
            }
            let current = engine.read(current_key(b"recovery-budget/", &topup.root)?.as_bytes())?;
            let final_row = engine.read(&key(b"p/recovery-budget-final/", &topup.root))?;
            if current.is_some() == final_row.is_some() {
                return Err(WalletError::Artifact);
            }
            let budget: RecoveryBudget =
                decode(&current.or(final_row).ok_or(WalletError::Artifact)?)?;
            let remaining = budget.remaining()?;
            if budget.root != topup.root
                || budget.assigned < topup.total
                || budget.closed
                    != engine
                        .read(&key(b"p/recovery-budget-final/", &budget.root))?
                        .is_some()
                || topup.objects
                    != budget
                        .unit_objects
                        .checked_mul(u64::from(topup.added))
                        .ok_or(WalletError::Arithmetic)?
                || topup.heads
                    != budget
                        .unit_heads
                        .checked_mul(u64::from(topup.added))
                        .ok_or(WalletError::Arithmetic)?
            {
                return Err(WalletError::Artifact);
            }
            let previous = topup.total - topup.added;
            if previous == 0 {
                if topup.total != 1 {
                    return Err(WalletError::Artifact);
                }
                let credit: CompletionCredit = decode(
                    &engine
                        .read(&key(b"p/credit-assignment/", &budget.root))?
                        .ok_or(WalletError::Artifact)?,
                )?;
                if credit.id != budget.root
                    || credit.recovery
                    || recovery_unit(&credit)? != (budget.unit_objects, budget.unit_heads)
                {
                    return Err(WalletError::Artifact);
                }
                // Exactly once per root, sum current/final budget and verify
                // every retained one-shot draw (<=256, no lifetime vector).
                remaining_objects = remaining_objects
                    .checked_add(remaining.0)
                    .ok_or(WalletError::Arithmetic)?;
                remaining_heads = remaining_heads
                    .checked_add(remaining.1)
                    .ok_or(WalletError::Arithmetic)?;
                let objects = budget
                    .unit_objects
                    .checked_mul(u64::from(budget.drawn))
                    .ok_or(WalletError::Arithmetic)?;
                let heads = budget
                    .unit_heads
                    .checked_mul(u64::from(budget.drawn))
                    .ok_or(WalletError::Arithmetic)?;
                drawn_objects = drawn_objects
                    .checked_add(objects)
                    .ok_or(WalletError::Arithmetic)?;
                drawn_heads = drawn_heads
                    .checked_add(heads)
                    .ok_or(WalletError::Arithmetic)?;
                if budget.closed {
                    released_objects = released_objects
                        .checked_add(
                            budget
                                .unit_objects
                                .checked_mul(u64::from(budget.assigned - budget.drawn))
                                .ok_or(WalletError::Arithmetic)?,
                        )
                        .ok_or(WalletError::Arithmetic)?;
                    released_heads = released_heads
                        .checked_add(
                            budget
                                .unit_heads
                                .checked_mul(u64::from(budget.assigned - budget.drawn))
                                .ok_or(WalletError::Arithmetic)?,
                        )
                        .ok_or(WalletError::Arithmetic)?;
                }
                for sequence in 1..=budget.drawn {
                    let mut draw = key(b"p/recovery-budget-draw/", &budget.root);
                    draw.extend(sequence.to_be_bytes());
                    let child: Id = decode(&engine.read(&draw)?.ok_or(WalletError::Artifact)?)?;
                    let credit: CompletionCredit = decode(
                        &engine
                            .read(&key(b"p/credit-assignment/", &child))?
                            .ok_or(WalletError::Artifact)?,
                    )?;
                    if credit.id != child
                        || !credit.recovery
                        || credit.recovery_root != Some(budget.root)
                        || credit.draw_sequence != sequence
                        || recovery_unit(&credit)?.0 > budget.unit_objects
                        || recovery_unit(&credit)?.1 > budget.unit_heads
                    {
                        return Err(WalletError::Artifact);
                    }
                }
            } else {
                let mut prior = key(b"p/recovery-budget-topup/", &budget.root);
                prior.extend(previous.to_be_bytes());
                let prior: RecoveryTopup =
                    decode(&engine.read(&prior)?.ok_or(WalletError::Artifact)?)?;
                if prior.root != budget.root || prior.total != previous {
                    return Err(WalletError::Artifact);
                }
            }
            // Require exact last top-up, so deleting an intermediate/last row
            // cannot authenticate a smaller available reserve.
            let mut last = key(b"p/recovery-budget-topup/", &budget.root);
            last.extend(budget.assigned.to_be_bytes());
            let last: RecoveryTopup = decode(&engine.read(&last)?.ok_or(WalletError::Artifact)?)?;
            if last.root != budget.root || last.total != budget.assigned {
                return Err(WalletError::Artifact);
            }
            assigned_objects = assigned_objects
                .checked_add(topup.objects)
                .ok_or(WalletError::Arithmetic)?;
            assigned_heads = assigned_heads
                .checked_add(topup.heads)
                .ok_or(WalletError::Arithmetic)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let ledger = &metadata.completion;
    future_total(ledger)?;
    if (
        assigned_objects,
        assigned_heads,
        drawn_objects,
        drawn_heads,
        released_objects,
        released_heads,
        remaining_objects,
        remaining_heads,
    ) != (
        ledger.future_object_assigned_highwater,
        ledger.future_head_assigned_highwater,
        ledger.future_object_drawn_highwater,
        ledger.future_head_drawn_highwater,
        ledger.future_object_released_highwater,
        ledger.future_head_released_highwater,
        ledger.future_object_remaining,
        ledger.future_head_remaining,
    ) {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

fn audit_credit_engine(engine: &mut IndexedStore, metadata: &Metadata) -> Result<()> {
    audit_recovery_budget_engine(engine, metadata)?;
    audit_native_swap_backing(engine, metadata)?;
    audit_native_control_backing(engine, metadata)?;
    let prefix = CurrentIndexKey::new(b"completion/")?;
    let mut cursor = None;
    let mut objects = 0u64;
    let mut heads = 0u64;
    let mut ordinary = 0u16;
    let mut recovery = 0u16;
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
                || assigned.recovery != credit.recovery
                || assigned.objects != credit.objects
                || assigned.heads != credit.heads
                || assigned.recovery_root != credit.recovery_root
                || assigned.draw_sequence != credit.draw_sequence
            {
                return Err(WalletError::Artifact);
            }
            objects = objects
                .checked_add(credit_sum(&credit.objects, credit.done)?)
                .ok_or(WalletError::Arithmetic)?;
            heads = heads
                .checked_add(credit_sum(&credit.heads, credit.done)?)
                .ok_or(WalletError::Arithmetic)?;
            if credit.recovery {
                recovery = recovery.checked_add(1).ok_or(WalletError::Arithmetic)?;
            } else {
                ordinary = ordinary.checked_add(1).ok_or(WalletError::Arithmetic)?;
            }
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
        || recovery != ledger.recovery_open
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
                || current.recovery != assigned.recovery
                || current.recovery_root != assigned.recovery_root
                || current.draw_sequence != assigned.draw_sequence
                || current.done & !15 != 0
                || current.done & assigned.done != assigned.done
            {
                return Err(WalletError::Artifact);
            }
            if !assigned.recovery && metadata.recovery_v2 {
                let budget_raw =
                    engine.read(current_key(b"recovery-budget/", &assigned.id)?.as_bytes())?;
                let final_row = engine.read(&key(b"p/recovery-budget-final/", &assigned.id))?;
                if budget_raw.is_some() == final_row.is_some() {
                    return Err(WalletError::Artifact);
                }
                let budget: RecoveryBudget =
                    decode(&budget_raw.or(final_row).ok_or(WalletError::Artifact)?)?;
                if budget.root != assigned.id || budget.closed != (current.done == 15) {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(root) = assigned.recovery_root {
                if !assigned.recovery
                    || assigned.draw_sequence == 0
                    || assigned.draw_sequence > MAX_RECOVERY_CANDIDATES
                {
                    return Err(WalletError::Artifact);
                }
                let mut draw = key(b"p/recovery-budget-draw/", &root);
                draw.extend(assigned.draw_sequence.to_be_bytes());
                let child: Id = decode(&engine.read(&draw)?.ok_or(WalletError::Artifact)?)?;
                if child != assigned.id {
                    return Err(WalletError::Artifact);
                }
            } else if assigned.draw_sequence != 0 || assigned.recovery {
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
fn audit_native_control_backing(engine: &mut IndexedStore, metadata: &Metadata) -> Result<()> {
    let prefix = CurrentIndexKey::new(b"native-control-budget/")?;
    let mut cursor = None;
    let mut count = 0u16;
    let mut remaining = 0u64;
    let mut counts = [0u16; 4];
    let mut identities = std::collections::BTreeMap::new();
    loop {
        let page = engine.prefix(
            prefix.as_bytes(),
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let budget: NativeControlBudget = decode(&raw)?;
            if row != current_key(b"native-control-budget/", &budget.identity.id)?.as_bytes()
                || budget.sequence == 0
                || budget.sequence > NATIVE_CONTROL_EVENT_LIMIT
            {
                return Err(WalletError::Artifact);
            }
            count = count.checked_add(1).ok_or(WalletError::Arithmetic)?;
            if count > NATIVE_CONTROL_LIMIT {
                return Err(WalletError::Artifact);
            }
            if usize::from(budget.category) >= counts.len() {
                return Err(WalletError::Artifact);
            }
            counts[usize::from(budget.category)] += 1;
            if counts[usize::from(budget.category)] > NATIVE_CONTROL_CATEGORY_LIMIT {
                return Err(WalletError::Artifact);
            }
            let mut expected = NativeControlBudget {
                identity: budget.identity.clone(),
                category: budget.category,
                reserved: false,
                reserved_from: None,
                sequence: 0,
                attempts: 0,
                generation: 0,
                result_pending: false,
                terminal: false,
                assigned: 0,
                drawn: 0,
            };
            for sequence in 1..=budget.sequence {
                let mut k = key(b"p/native-control-event/", &budget.identity.id);
                k.extend(sequence.to_be_bytes());
                let event: NativeControlEvent =
                    decode(&engine.read(&k)?.ok_or(WalletError::Artifact)?)?;
                advance_native_budget(&mut expected, event.phase)?;
                if event.budget != expected {
                    return Err(WalletError::Artifact);
                }
            }
            if budget != expected {
                return Err(WalletError::Artifact);
            }
            if let Some(funding) = budget.reserved_from {
                let parent: NativeControlBudget = decode(
                    &engine
                        .read(current_key(b"native-control-budget/", &funding)?.as_bytes())?
                        .ok_or(WalletError::Artifact)?,
                )?;
                if parent.identity.action != 0
                    || future_refund_identity(&parent.identity)? != budget.identity
                {
                    return Err(WalletError::Artifact);
                }
            }
            identities.insert(budget.identity.id, budget.sequence);
            remaining = remaining
                .checked_add(u64::from(budget.assigned - budget.drawn))
                .ok_or(WalletError::Arithmetic)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let mut cursor = None;
    let mut events = 0usize;
    loop {
        let page = engine.prefix(
            b"p/native-control-event/",
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            events += 1;
            if events > usize::from(NATIVE_CONTROL_LIMIT) * usize::from(NATIVE_CONTROL_EVENT_LIMIT)
            {
                return Err(WalletError::Artifact);
            }
            let event: NativeControlEvent = decode(&raw)?;
            let mut expected_key = key(b"p/native-control-event/", &event.budget.identity.id);
            expected_key.extend(event.budget.sequence.to_be_bytes());
            if row != expected_key
                || identities
                    .get(&event.budget.identity.id)
                    .is_none_or(|last| event.budget.sequence == 0 || event.budget.sequence > *last)
            {
                return Err(WalletError::Artifact);
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let (objects, heads) = native_commit_unit()?;
    if count != metadata.native_control_count
        || counts != metadata.native_control_counts
        || remaining.checked_mul(objects) != Some(metadata.native_control_objects)
        || remaining.checked_mul(heads) != Some(metadata.native_control_heads)
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn audit_native_swap_backing(engine: &mut IndexedStore, metadata: &Metadata) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    for prefix in [b"p/swap-intent/".as_slice(), b"p/swap-outbox/".as_slice()] {
        let mut cursor = None;
        loop {
            let page = engine.prefix(prefix, cursor.as_ref(), 32, indexed_store::MAX_PAGE_BYTES)?;
            for (row, raw) in page.rows {
                let id = if prefix == b"p/swap-intent/" {
                    let intent: SwapIntentData = decode(&raw)?;
                    if intent.inputs[0] == intent.inputs[1]
                        || intent.witnesses.len() != 2
                        || intent.terms.len() != cec_crypto::swap::SWAP_TERMS_BYTES
                    {
                        return Err(WalletError::Artifact);
                    }
                    intent.id
                } else {
                    let outbox: SwapOutboxData = decode(&raw)?;
                    if outbox.inputs[0] == outbox.inputs[1]
                        || outbox.bytes.len() != cec_crypto::swap::SWAP_LOCK_BYTES
                    {
                        return Err(WalletError::Artifact);
                    }
                    outbox.id
                };
                if row != key(prefix, &id) {
                    return Err(WalletError::Artifact);
                }
                ids.insert(id);
                if ids.len() > 128 {
                    return Err(WalletError::Artifact);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
    }
    let credit = completion_credit([0; 32], false, cec_crypto::swap::SWAP_LOCK_BYTES as u64)?;
    let count = u64::try_from(ids.len()).map_err(|_| WalletError::Arithmetic)?;
    if ids.len() != usize::from(metadata.swap_count)
        || credit_sum(&credit.objects, 0)?.checked_mul(count) != Some(metadata.swap_credit_objects)
        || credit_sum(&credit.heads, 0)?.checked_mul(count) != Some(metadata.swap_credit_heads)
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
fn increment(counter: &mut [u8; 11]) -> Result<()> {
    for digit in counter {
        if *digit == u8::MAX {
            *digit = 0;
        } else {
            *digit += 1;
            return Ok(());
        }
    }
    Err(WalletError::Arithmetic)
}

/// Select current private data under the existing protected Joint lease.
/// Coherent history updates remain provisional until their final public commit.
fn select_private(transaction: indexed_store::Transaction<'_>) -> Result<u64> {
    transaction.commit()
}

fn note_value_key(value: u64, nf: &Id) -> Result<CurrentIndexKey> {
    let mut suffix = b"note-value/".to_vec();
    suffix.extend((u64::MAX - value).to_be_bytes());
    suffix.extend(nf);
    CurrentIndexKey::new(&suffix)
}

fn candidate_current_key(nf: &Id, tx: &Id) -> Result<CurrentIndexKey> {
    let mut suffix = key(b"candidate/", nf);
    suffix.extend(tx);
    CurrentIndexKey::new(&suffix)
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
        || current.recovery_v2 != previous.recovery_v2
        || (previous.seed_only_guard && !current.seed_only_guard)
        || (previous.contradiction_guard && !current.contradiction_guard)
        || (previous.contradiction.is_some() && current.contradiction != previous.contradiction)
    {
        return Err(WalletError::JournalRollback);
    }
    for (old, new) in [
        (
            previous.next_receiver.as_slice(),
            current.next_receiver.as_slice(),
        ),
        (
            previous.next_change.as_slice(),
            current.next_change.as_slice(),
        ),
    ] {
        // Diversifier counters are little endian, rather than bytewise order.
        if old.iter().rev().cmp(new.iter().rev()).is_gt() {
            return Err(WalletError::JournalRollback);
        }
    }
    for (old, new) in [
        (previous.operation_count, current.operation_count),
        (previous.receipt_count, current.receipt_count),
        (previous.event_count, current.event_count),
        (previous.intent_count, current.intent_count),
        (previous.resolution_cursor, current.resolution_cursor),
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
        (
            previous.completion.future_object_assigned_highwater,
            current.completion.future_object_assigned_highwater,
        ),
        (
            previous.completion.future_head_assigned_highwater,
            current.completion.future_head_assigned_highwater,
        ),
        (
            previous.completion.future_object_drawn_highwater,
            current.completion.future_object_drawn_highwater,
        ),
        (
            previous.completion.future_head_drawn_highwater,
            current.completion.future_head_drawn_highwater,
        ),
        (
            previous.completion.future_object_released_highwater,
            current.completion.future_object_released_highwater,
        ),
        (
            previous.completion.future_head_released_highwater,
            current.completion.future_head_released_highwater,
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
                        let inputless = if op.owned_real_inputs.is_empty()
                            && op.candidate_scope.is_empty()
                            && op.original.is_none()
                        {
                            let mut bytes = Zeroizing::new(Vec::new());
                            for index in 0..op.bytes.chunks {
                                bytes.extend_from_slice(
                                    &engine
                                        .read(&chunk_key(&op.bytes.id, index))?
                                        .ok_or(WalletError::Artifact)?,
                                );
                            }
                            nam_inputless_bytes(&bytes, op.tx)
                        } else {
                            false
                        };
                        if (op.owned_real_inputs.is_empty() && !inputless)
                            || op.owned_real_inputs.len() > cec_nam::note::INPUTS
                            || op.bytes.length > selected_payment_length(&metadata.profile) as u64
                            || (!valid_scope(&op.candidate_scope) && !inputless)
                        {
                            return Err(WalletError::Artifact);
                        }
                        for nf in op.candidate_scope {
                            let mut reverse = key(b"p/candidate/", &nf);
                            reverse.extend(op.tx);
                            let id: Id =
                                decode(&engine.read(&reverse)?.ok_or(WalletError::Artifact)?)?;
                            if id != op.tx {
                                return Err(WalletError::Artifact);
                            }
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
            request.allows_no_inputs()
                && request.matches_intent(&intent)?
                && intent.original.is_none()
        } else {
            false
        };
        #[cfg(not(feature = "pndr-send-candidate"))]
        let inputless = false;
        if intent.id != id
            || intent.sequence != sequence
            || (intent.inputs.is_empty() && !inputless)
            || intent.inputs.len() > cec_nam::note::INPUTS
            || !matches!(intent.receiver.len(), 32 | 43)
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
/// ordinary/recovery certificates and complete target-first conditional groups.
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
fn selected_payment_length(profile: &Id) -> usize {
    if *profile == cec_crypto::reference_profile_id() {
        // Still-used escrow/recovery consumers have their separate S08/S09 port.
        cec_crypto::PAYMENT_BYTES
    } else {
        cec_nam::operation::MAX_CANDIDATE
    }
}
fn selected_transaction_id(profile: &Id, bytes: &[u8]) -> Id {
    if *profile == cec_crypto::reference_profile_id() {
        cec_crypto::transaction_id(bytes)
    } else {
        cec_nam::operation::Candidate::decode(bytes)
            .and_then(|c| c.identity())
            .unwrap_or([0; 32])
    }
}
fn selected_payment_header(profile: &Id, bytes: &[u8]) -> Result<[u8; cec_crypto::HEADER_BYTES]> {
    if *profile != cec_crypto::reference_profile_id() {
        return Err(WalletError::Artifact);
    }
    bytes
        .get(..cec_crypto::HEADER_BYTES)
        .ok_or(WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "dpos_mixed_tests.rs"]
mod dpos_mixed_tests;
