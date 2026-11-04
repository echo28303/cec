//! Serialized signing authority and exact replay. All native validation precedes
//! intents; intents and computed votes have separate synchronous durable batches.
#[path = "financial_handover.rs"]
mod financial_handover;
#[path = "publication_index.rs"]
mod publication_index;
use financial_handover::FinancialState;
pub use financial_handover::{FinancialCandidateStatus, FinancialHandoverStatus};
use publication_index::PublicationIndex;

use crate::{
    StorageMetricsSnapshot, Store, StoreError,
    codec::{self, Record},
    events::Event,
    guard::{Guard, PreparedBatch, check_private},
    identity::{ProvisionedIdentity, load_key},
    performance::{Counter, PerformanceMetrics, Span, Timing},
    validation::Validated,
};
use cec_core::block_context::{BlockContext, ConsensusTime};
use cec_core::{
    Id,
    certificate::{AuthorityTag, Certificate, Receipt, Roster, Vote},
    protocol::{LocalState, Outcome, PaymentFacts},
    recovery_v2::{Candidate, Report},
    wire::{Phase, Reader},
};
use cec_crypto::{CheckedPayment, NativeCrypto, PaymentKind, ProfileArtifacts};
use cec_ledger::{CheckpointDelta, Ledger, Mode, PreparedCheckpoint};
use ed25519_dalek::{Signer, SigningKey};
use im::{OrdMap, OrdSet};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};

/// Identity/guard directory must be outside the database directory. Keep both
/// under an owner-only CEC runtime directory, and retain them for this key's life.
#[derive(Clone, Debug)]
pub struct WriterConfig {
    pub database: PathBuf,
    pub identity: PathBuf,
}
/// Local operational admission limits, never part of consensus state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterResourceLimits {
    pub proof_workers: usize,
    pub queued_verifications: usize,
    pub max_pending_votes: usize,
    pub max_journal_bytes: u64,
}
impl Default for WriterResourceLimits {
    fn default() -> Self {
        Self {
            proof_workers: 2,
            queued_verifications: 64,
            max_pending_votes: 4096,
            max_journal_bytes: 16 * 1024 * 1024 * 1024,
        }
    }
}
impl WriterResourceLimits {
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        if !(1..=32).contains(&self.proof_workers)
            || self.queued_verifications > 4096
            || !(1..=1_000_000).contains(&self.max_pending_votes)
            || !(1024 * 1024..=1024 * 1024 * 1024 * 1024).contains(&self.max_journal_bytes)
        {
            return Err(StoreError::Configuration);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingVote {
    pub id: u64,
    pub vote: Vote,
    pub delivered: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteOutcome {
    Vote(PendingVote),
    AlreadyCheckpointed,
    SafetyHalt,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedHead {
    pub height: u64,
    pub state_hash: Id,
    pub root: Id,
    pub tree_size: u64,
    pub history: Id,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub height: u64,
    pub time: Option<ConsensusTime>,
    pub input_hash: Id,
    pub previous_hash: Id,
    pub state_hash: Id,
    pub root: Id,
    pub history: Id,
    pub tree_size: u64,
    pub engine_block_hash: Id,
    pub native_input: Option<cec_ledger::NativeBlockInput>,
    pub validator_update: Option<Vec<cec_ledger::staking::Power>>,
    pub entries: Vec<Vec<u8>>,
    pub committed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterStatus {
    pub reserve_count: u64,
    pub recovery_count: u64,
    pub recovery_budget: u64,
    pub reserve_budget: u64,
    pub signing_halted: bool,
    pub durable_sequence: u64,
    pub resources: WriterResourceLimits,
    pub active_verifications: usize,
    pub queued_verifications: usize,
}
pub const MAX_RECOVERY_INTENTS: u64 = 2048;
pub const PAYMENT_BACKLOG_SCHEMA: &str = "cec-local-payment-backlog-v2";
pub const PAYMENT_BACKLOG_SCOPE: &str = "local_retained_cec_payments";
pub const PAYMENT_BACKLOG_LIMIT: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentBacklogState {
    Complete,
    Truncated,
    Unavailable,
    NotApplicable,
}
impl PaymentBacklogState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Truncated => "truncated",
            Self::Unavailable => "unavailable",
            Self::NotApplicable => "not_applicable",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentBacklogUnavailable {
    SigningHalted,
    StorageFailure,
    StoreIntegrityFailure,
    BftControlNoCecFastPath,
}
impl PaymentBacklogUnavailable {
    pub const fn code(self) -> &'static str {
        match self {
            Self::SigningHalted => "SIGNING_HALTED",
            Self::StorageFailure => "STORAGE_FAILURE",
            Self::StoreIntegrityFailure => "STORE_INTEGRITY_FAILURE",
            Self::BftControlNoCecFastPath => "BFT_CONTROL_NO_CEC_FAST_PATH",
        }
    }
}
/// Local retained IDs only, never global finality. Production snapshots use
/// durable aggregate counters with zero key scans per sample; the legacy prefix
/// fields remain only for the explicit diagnostic census in component tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentBacklogSnapshot {
    pub state: PaymentBacklogState,
    pub observation: &'static str,
    pub pending_total: Option<u64>,
    pub final_total: Option<u64>,
    pub retained_total: Option<u64>,
    pub scanned_keys: Option<u64>,
    pub pending_observed: Option<u64>,
    pub final_observed: Option<u64>,
    pub examined: Option<u64>,
    pub limit: u64,
    pub unavailable_reason: Option<PaymentBacklogUnavailable>,
}
impl PaymentBacklogSnapshot {
    pub(crate) fn aggregate(pending: u64, finalized: u64, retained: u64) -> Self {
        Self {
            state: PaymentBacklogState::Complete,
            observation: "durable_aggregate",
            pending_total: Some(pending),
            final_total: Some(finalized),
            retained_total: Some(retained),
            scanned_keys: Some(0),
            pending_observed: None,
            final_observed: None,
            examined: None,
            limit: 0,
            unavailable_reason: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn observed(pending: u64, finalized: u64, examined: u64, more: bool) -> Self {
        Self {
            state: if more {
                PaymentBacklogState::Truncated
            } else {
                PaymentBacklogState::Complete
            },
            observation: "key_census",
            pending_total: (!more).then_some(pending),
            final_total: (!more).then_some(finalized),
            retained_total: (!more).then_some(examined),
            scanned_keys: Some(examined),
            pending_observed: Some(pending),
            final_observed: Some(finalized),
            examined: Some(examined),
            limit: PAYMENT_BACKLOG_LIMIT,
            unavailable_reason: None,
        }
    }
    pub(crate) fn unavailable(reason: PaymentBacklogUnavailable) -> Self {
        Self {
            state: PaymentBacklogState::Unavailable,
            observation: "durable_aggregate",
            pending_total: None,
            final_total: None,
            retained_total: None,
            scanned_keys: Some(0),
            pending_observed: None,
            final_observed: None,
            examined: None,
            limit: PAYMENT_BACKLOG_LIMIT,
            unavailable_reason: Some(reason),
        }
    }
    fn not_applicable() -> Self {
        Self {
            state: PaymentBacklogState::NotApplicable,
            examined: Some(0),
            ..Self::unavailable(PaymentBacklogUnavailable::BftControlNoCecFastPath)
        }
    }
    #[cfg(test)]
    fn from_census(result: Result<Self, StoreError>) -> Self {
        result.unwrap_or_else(|error| {
            Self::unavailable(match error {
                StoreError::Storage(_) => PaymentBacklogUnavailable::StorageFailure,
                _ => PaymentBacklogUnavailable::StoreIntegrityFailure,
            })
        })
    }
}
/// Head, durable writer status and retained-payment totals share one writer lock.
/// Verification counters are a separate live observation captured once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterHealthSnapshot {
    pub head: CommittedHead,
    pub status: WriterStatus,
    pub payment_backlog: PaymentBacklogSnapshot,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    Payment,
    ReserveVote,
    PublishVote,
    RecoverVote,
    ReservationCertificate,
    Receipt,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCheckpointPage {
    pub entries: Vec<(Id, Vec<u8>)>,
    /// Continue with this ID even when entries is empty. None means exhausted.
    pub next: Option<Id>,
}
/// Full retained availability data, selected only after a publication signature
/// and its outbox record have completed synchronous persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationArtifact {
    pub tx: Id,
    pub payment: Vec<u8>,
    pub reservation_certificate: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPublicationPage {
    pub entries: Vec<PublicationArtifact>,
    /// Last examined vote, including skipped finalized/applied transactions.
    /// None ends this pass; it never authorizes deletion of retained history.
    pub next: Option<Id>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReportArtifact {
    pub report: Report,
    pub candidates: Vec<Candidate>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryWorkArtifact {
    pub seal_id: Id,
    pub payment: Vec<u8>,
    pub scope: Vec<Id>,
    pub first_height: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRecoveryWorkPage {
    pub entries: Vec<RecoveryWorkArtifact>,
    /// Last examined ID; terminal records also advance the cursor.
    pub next: Option<Id>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapWorkArtifact {
    pub seal_id: Id,
    pub lock_id: Id,
    pub lock: Vec<u8>,
    pub scope: Vec<Id>,
    pub first_height: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSwapWorkPage {
    pub entries: Vec<SwapWorkArtifact>,
    pub next: Option<Id>,
}
#[derive(Clone)]
struct RetainedCandidate {
    facts: PaymentFacts,
    candidate: Candidate,
}
#[derive(Clone)]
struct State {
    ledger: Arc<Ledger>,
    local: LocalState,
    signer: u32,
    initialization: Arc<Vec<u8>>,
    intents: OrdSet<(Phase, Id)>,
    votes: OrdMap<(Phase, Id), PendingVote>,
    outbox: OrdMap<u64, PendingVote>,
    staged: OrdMap<u64, Arc<PreparedCheckpoint>>,
    checkpoints: OrdMap<u64, Arc<CheckpointRecord>>,
    // Derived during the authenticated event replay, never persisted separately.
    unsigned_intents: OrdSet<(Phase, Id)>,
    pending_outbox: OrdSet<u64>,
    pending_intent_count: usize,
    #[cfg(test)]
    reference_records: bool,
    integrity_halt: bool,
    ordinary_candidates: OrdMap<Id, RetainedCandidate>,
    report_intents: OrdMap<Id, Report>,
    reports: OrdMap<Id, Report>,
    recovery_credits: OrdMap<Id, u64>,
    financial: FinancialState,
}
struct Inner {
    store: Store,
    guard: Guard,
    publications: PublicationIndex,
    key: SigningKey,
    state: State,
    metrics: Arc<PerformanceMetrics>,
    failed: bool,
    resources: WriterResourceLimits,
    #[cfg(test)]
    fault: Option<crate::tests::Fault>,
    #[cfg(test)]
    record_oracle: bool,
}
/// A cloneable committed ledger is the only snapshot exposed; neither the raw
/// database nor mutable local reservation state can escape the serialized writer.
pub struct DurableWriter {
    inner: Mutex<Inner>,
    crypto: Arc<NativeCrypto>,
    metrics: Arc<PerformanceMetrics>,
    resources: WriterResourceLimits,
    // Local proposer opportunity only. No financial meaning, journal entry or
    // authority survives restart; height binding prevents a stale open race.
    nam_s10_optional_height: std::sync::atomic::AtomicU64,
}
struct WriterGuard<'a> {
    // Drop the hold span while the mutex is still held.
    _hold: Span<'a>,
    inner: MutexGuard<'a, Inner>,
}
impl std::ops::Deref for WriterGuard<'_> {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}
impl std::ops::DerefMut for WriterGuard<'_> {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}
/// Reserved only for a durable resource halt, including the complete refused
/// receipt twice (evidence row and authenticated event) plus bounded framing.
fn journal_halt_headroom(ledger: &Ledger) -> Result<u64, StoreError> {
    u64::try_from(ledger.descriptor().limits().max_frame_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_mul(2))
        .and_then(|bytes| bytes.checked_add(4096))
        .ok_or(StoreError::Limit)
}
fn check_journal_configuration(
    ledger: &Ledger,
    resources: WriterResourceLimits,
) -> Result<(), StoreError> {
    if ledger.descriptor().recovery_v2_enabled() {
        recovery_bounds(ledger, resources)?;
    }
    if ledger.descriptor().recovery_enabled()
        && journal_halt_headroom(ledger)? >= resources.max_journal_bytes
    {
        return Err(StoreError::Configuration);
    }
    Ok(())
}
fn report_key(id: Id, signed: bool) -> Vec<u8> {
    let mut key = if signed {
        b"rcv2/report/signed/".to_vec()
    } else {
        b"rcv2/report/intent/".to_vec()
    };
    key.extend(id);
    key
}
fn record_wire_bytes(key: usize, value: usize) -> Result<u64, StoreError> {
    key.checked_add(value)
        .and_then(|n| n.checked_add(9))
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(StoreError::Limit)
}
fn add_bound(total: &mut u64, value: u64) -> Result<(), StoreError> {
    *total = total.checked_add(value).ok_or(StoreError::Limit)?;
    Ok(())
}
#[derive(Clone, Copy, Debug)]
struct RecoveryBounds {
    emergency: u64,
    finish: u64,
    slots: usize,
}
/// Upper bounds follow the actual private codec: 5-byte record header, each
/// record's 9-byte framing plus key/value, and 190-byte guard prepare/commit.
/// Value sums below include every duplicated event/artifact and per-payment
/// index. Floors are checked only after the encoder-derived bounds.
fn recovery_bounds(
    ledger: &Ledger,
    resources: WriterResourceLimits,
) -> Result<RecoveryBounds, StoreError> {
    let limits = ledger.descriptor().limits();
    let b = limits.max_checkpoint_bytes;
    let k = limits.max_checkpoint_transactions;
    // Bound complete current candidates, including every active input/output.
    let p = limits.max_transaction_bytes;
    let c = Certificate::max_size(ledger.descriptor().roster())?;
    let envelope = cec_core::recovery_v2::max_resolve_entry_bytes(ledger.descriptor().roster(), p)?;
    let response = cec_core::recovery_v2::MAX_REPORT_BYTES
        .checked_add(8)
        .and_then(|n| {
            n.checked_add(
                cec_core::protocol::MAX_INPUT_NULLIFIERS
                    .checked_mul(p.checked_add(c)?.checked_add(40)?)?,
            )
        })
        .ok_or(StoreError::Limit)?;
    let stage_event = b
        .checked_add(k.checked_mul(4).ok_or(StoreError::Limit)?)
        .and_then(|n| {
            n.checked_add(if ledger.descriptor().swaps_enabled() {
                226
            } else {
                214
            })
        })
        .ok_or(StoreError::Limit)?;
    let mut stage = 195u64;
    add_bound(&mut stage, record_wire_bytes(8, stage_event)?)?;
    add_bound(&mut stage, record_wire_bytes(14, stage_event)?)?;
    // Activate: checkpoint body/event, all exact payments, RCs, receipts,
    // Seal bodies/decisions, public spend/application/control/seal indexes,
    // commitments, local certified-owner and head/counter records. Their
    // total payload is bounded by the checkpoint bytes in each of eight
    // categories; at most two payments and one control per entry.
    let mut activate = 195u64;
    add_bound(
        &mut activate,
        record_wire_bytes(8, stage_event.checked_add(1).ok_or(StoreError::Limit)?)?,
    )?;
    add_bound(&mut activate, record_wire_bytes(14, 42)?)?;
    add_bound(
        &mut activate,
        u64::try_from(b)
            .map_err(|_| StoreError::Limit)?
            .checked_mul(8)
            .ok_or(StoreError::Limit)?,
    )?;
    // RecoverySelected reuses committed R bytes omitted from Resolve. Charge
    // one exact native body per entry independently of current proposal bytes.
    add_bound(
        &mut activate,
        u64::try_from(k.checked_mul(p).ok_or(StoreError::Limit)?).map_err(|_| StoreError::Limit)?,
    )?;
    add_bound(
        &mut activate,
        u64::try_from(k)
            .map_err(|_| StoreError::Limit)?
            .checked_mul(2048)
            .ok_or(StoreError::Limit)?,
    )?;
    if ledger.descriptor().swaps_enabled() {
        // Fund and terminal records repeat the retained frozen lock even when
        // the current control is small. Charge them independently of its bytes.
        add_bound(
            &mut activate,
            u64::try_from(
                k.checked_mul(
                    cec_crypto::swap::SWAP_LOCK_BYTES
                        .checked_add(512)
                        .ok_or(StoreError::Limit)?,
                )
                .ok_or(StoreError::Limit)?,
            )
            .map_err(|_| StoreError::Limit)?,
        )?;
    }
    add_bound(&mut activate, 65536)?;
    let report_event = 6 + cec_core::recovery_v2::MAX_REPORT_BYTES;
    let report_batch = 195
        + record_wire_bytes(51, cec_core::recovery_v2::MAX_REPORT_BYTES)?
        + record_wire_bytes(14, report_event)?;
    let derived_finish = stage
        .checked_add(activate)
        .and_then(|n| n.checked_add(report_batch.checked_mul(2)?))
        .ok_or(StoreError::Limit)?;
    let floor = u64::try_from(b)
        .map_err(|_| StoreError::Limit)?
        .checked_mul(4)
        .and_then(|n| n.checked_add((response as u64).checked_mul(2)?))
        .and_then(|n| n.checked_add(65536))
        .ok_or(StoreError::Limit)?;
    let mut finish = derived_finish.max(floor);
    if ledger.descriptor().swaps_enabled() {
        // Admission prepays both funding and the later terminal checkpoint.
        finish = finish.checked_mul(2).ok_or(StoreError::Limit)?;
    }
    let halt_event = stage_event.checked_add(7).ok_or(StoreError::Limit)?;
    let mut emergency = 195u64;
    add_bound(&mut emergency, record_wire_bytes(32, halt_event)?)?;
    add_bound(&mut emergency, record_wire_bytes(14, halt_event)?)?;
    add_bound(&mut emergency, 4096)?;
    emergency = emergency.max(journal_halt_headroom(ledger)?);
    let queue_slots = b.checked_mul(2).ok_or(StoreError::Limit)? / envelope;
    let usable = resources
        .max_journal_bytes
        .checked_sub(emergency)
        .ok_or(StoreError::Configuration)?;
    let slots = k
        .min(queue_slots)
        .min(resources.max_pending_votes)
        .min(usize::try_from(usable / finish).map_err(|_| StoreError::Configuration)?);
    if slots == 0 {
        return Err(StoreError::Configuration);
    }
    Ok(RecoveryBounds {
        emergency,
        finish,
        slots,
    })
}
fn facts(p: &CheckedPayment) -> PaymentFacts {
    let authority = cec_ledger::authority_claim(p);
    PaymentFacts {
        authority,
        tx: *p.tx_id(),
        nullifiers: p.nullifiers().to_vec(),
        output_count: u8::try_from(p.commitments().len()).expect("verified output bound"),
    }
}
fn keyed_variant(tx: Id, bytes: &[u8]) -> Vec<u8> {
    let mut k = tx.to_vec();
    k.extend(codec::digest(b"CEC-PRIVATE-VARIANT-1", &[bytes]));
    k
}
fn evidence_record(event: &Event) -> Result<Record, StoreError> {
    let value = event.encode()?;
    Ok(Record::new(
        "evidence",
        codec::digest(b"CEC-PRIVATE-EVIDENCE-1", &[&value]),
        value,
    ))
}
// Recover uses the existing meta family, avoiding a legacy database-layout
// migration. Its key cannot collide with fixed metadata or journal event keys.
fn recovery_vote_key(tx: Id) -> Vec<u8> {
    let mut key = b"recovery_vote/".to_vec();
    key.extend(tx);
    key
}
fn automatic_checkpoint_receipt(raw: &[u8]) -> Result<bool, StoreError> {
    if cec_core::conditional::FeeGroup::is_group(raw) {
        return Ok(cec_core::conditional::FeeGroup::decode(raw)?
            .publish
            .is_some());
    }
    Ok(true)
}

fn vote_location(phase: Phase, tx: Id) -> (&'static str, Vec<u8>) {
    match phase {
        Phase::Reserve => ("reserve_votes", tx.to_vec()),
        Phase::Publish => ("publish_votes", tx.to_vec()),
        Phase::Recover => ("meta", recovery_vote_key(tx)),
        Phase::ConditionalPublish => {
            let mut key = b"nam/conditional-vote/".to_vec();
            key.extend(tx);
            ("meta", key)
        }
    }
}
pub(crate) fn historical_roster(
    ledger: &Ledger,
    tag: Option<AuthorityTag>,
) -> Result<Roster, StoreError> {
    match (ledger.staking().is_some(), tag) {
        (false, None) => Ok(ledger.descriptor().roster().clone()),
        (true, Some(tag)) => {
            if tag.effective_height > ledger.height().checked_add(1).ok_or(StoreError::Limit)? {
                return Err(StoreError::Configuration);
            }
            let roster = ledger.cec_roster_at(tag.effective_height)?;
            if roster.authority_tag() != Some(tag) {
                return Err(StoreError::Configuration);
            }
            Ok(roster)
        }
        _ => Err(StoreError::Configuration),
    }
}
pub(crate) fn certificate_roster(ledger: &Ledger, raw: &[u8]) -> Result<Roster, StoreError> {
    historical_roster(ledger, Certificate::authority_tag_from_bytes(raw)?)
}
pub(crate) fn decode_receipt<'a>(
    ledger: &Ledger,
    raw: &'a [u8],
) -> Result<Receipt<'a>, StoreError> {
    let current = ledger.cec_roster_at(ledger.height().checked_add(1).ok_or(StoreError::Limit)?)?;
    Ok(Receipt::decode_selected_resolved(
        raw,
        &ledger.context(),
        &current,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
        |tag| historical_roster(ledger, Some(tag)).map_err(|_| cec_core::Error::InvalidCertificate),
    )?)
}
fn intent_value(state: &State, phase: Phase, tx: Id) -> Result<Vec<u8>, StoreError> {
    let mut b = vec![1, 0];
    b.extend(state.signer.to_le_bytes());
    b.extend(
        state
            .intent_roster(phase, tx)?
            .statement(&state.ledger.context(), phase, tx),
    );
    Ok(b)
}
fn vote_value(state: &State, v: &Vote) -> Result<Vec<u8>, StoreError> {
    let mut b = vec![1, 1];
    b.extend(
        state
            .intent_roster(v.phase, v.tx)?
            .statement(&state.ledger.context(), v.phase, v.tx),
    );
    b.extend(v.encode());
    Ok(b)
}
fn outbox_value(v: &PendingVote) -> Vec<u8> {
    let mut b = vec![1, u8::from(v.delivered)];
    b.extend(v.vote.encode());
    b
}
fn counter_records(s: &State) -> Vec<Record> {
    let mut records = vec![
        Record::new(
            "meta",
            b"reserve_count",
            s.local.reserve_count().to_le_bytes(),
        ),
        Record::new("meta", b"reserve_budget", s.local.budget().to_le_bytes()),
        Record::new(
            "meta",
            b"obligated_leaves",
            s.local.obligated_leaves().to_le_bytes(),
        ),
        Record::new(
            "meta",
            b"signing_halted",
            [u8::from(s.local.halted() || s.integrity_halt)],
        ),
    ];
    if s.ledger.descriptor().recovery_enabled() {
        records.push(Record::new(
            "meta",
            b"recovery_count",
            s.local.recovery_count().to_le_bytes(),
        ));
    }
    records
}
#[cfg(test)]
fn ledger_records_reference(
    s: &State,
    previous: Option<&Ledger>,
) -> Result<Vec<Record>, StoreError> {
    ledger_records_reference_counted(s, previous, None)
}
#[cfg(test)]
fn ledger_records_reference_counted(
    s: &State,
    previous: Option<&Ledger>,
    metrics: Option<&PerformanceMetrics>,
) -> Result<Vec<Record>, StoreError> {
    let l = &s.ledger;
    let mut out = ledger_head_records(l);
    out.push(Record::new(
        "tree_state",
        b"nam/live-registry",
        l.registry()
            .encode()
            .map_err(cec_ledger::LedgerError::Nam)?,
    ));
    if let Some(staking) = l.staking() {
        out.push(Record::new(
            "tree_state",
            b"dpos/live-staking",
            staking.encode().map_err(cec_ledger::LedgerError::Staking)?,
        ));
    }
    for (block, holding) in l.fee_holdings() {
        if previous.is_none_or(|p| p.fee_holding(block).is_none()) {
            out.push(fee_holding_record(holding));
        }
    }
    for (i, c) in l
        .commitments()
        .iter()
        .enumerate()
        .skip(previous.map_or(0, |p| p.commitments().len()))
    {
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        out.push(Record::new("commitments", (i as u64).to_be_bytes(), *c));
    }
    for (nf, tx) in l.spends() {
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        if previous.is_some_and(|p| p.spends().contains_key(nf)) {
            continue;
        }
        out.push(Record::new("checkpoint_spends", *nf, *tx));
    }
    for (tx, (h, i)) in l.applied() {
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        if previous.is_some_and(|p| p.applied().contains_key(tx)) {
            continue;
        }
        let mut v = h.to_le_bytes().to_vec();
        v.extend(i.to_le_bytes());
        out.push(Record::new("checkpoint_tx", *tx, v));
    }
    for (i, root) in l
        .accepted_roots()
        .iter()
        .enumerate()
        .skip(previous.map_or(0, |p| p.accepted_roots().len()))
    {
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        let mut versioned = vec![1];
        versioned.extend(root);
        versioned.extend(l.tree_size().to_le_bytes());
        out.push(Record::new(
            "tree_state",
            (i as u64).to_be_bytes(),
            versioned,
        ));
    }
    for (nf, tx) in s.local.certified_owner() {
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        if !l.spends().contains_key(nf) || previous.is_some_and(|p| p.spends().contains_key(nf)) {
            continue;
        }
        out.push(Record::new("certified_owner", *nf, *tx));
    }
    if l.descriptor().recovery_v2_enabled() {
        for (nf, id) in l.sealed_nullifiers() {
            if previous.is_none_or(|p| !p.sealed_nullifiers().contains_key(nf)) {
                out.push(sealed_record(*nf, *id));
            }
        }
        for (id, seal) in l.recovery_seals() {
            let record = seal_record(seal)?;
            if previous
                .and_then(|p| p.recovery_seal(id))
                .map(seal_record)
                .transpose()?
                .as_ref()
                != Some(&record)
            {
                out.push(record);
            }
        }
        for (id, (height, index)) in l.recovery_controls() {
            if previous.is_none_or(|p| !p.recovery_controls().contains_key(id)) {
                out.push(control_record(*id, *height, *index));
            }
        }
        out.push(Record::new(
            "meta",
            b"rcv2/ordinary-outcomes",
            l.ordinary_outcome_count().to_le_bytes(),
        ));
    }
    if l.descriptor().swaps_enabled() {
        for (id, swap) in l.swap_records() {
            let record = swap_record(swap)?;
            if previous
                .and_then(|p| p.swap_records().get(id))
                .map(swap_record)
                .transpose()?
                .as_ref()
                != Some(&record)
            {
                out.push(record);
            }
        }
        out.push(Record::new(
            "meta",
            b"swap/v1/reserved-leaves",
            l.reserved_swap_leaves().to_le_bytes(),
        ));
    }
    if let Some(metrics) = metrics {
        metrics.add(Counter::LedgerRecordsEmitted, out.len() as u64);
    }
    Ok(out)
}
fn seal_record(seal: &cec_ledger::SealRecord) -> Result<Record, StoreError> {
    let mut value = vec![2];
    if !seal.resolve_applied() {
        codec::bytes(&mut value, seal.payment())?;
    }
    value.extend(seal.recovery_id());
    value.push(u8::try_from(seal.scope().len()).map_err(|_| StoreError::Limit)?);
    for nf in seal.scope() {
        value.extend(nf);
    }
    value.extend(seal.first_height().to_le_bytes());
    value.push(u8::from(seal.resolve_applied()));
    value.push(seal.disposition().map_or(0, |d| d as u8));
    value.extend(
        u32::try_from(seal.selected().len())
            .map_err(|_| StoreError::Limit)?
            .to_le_bytes(),
    );
    for id in seal.selected() {
        value.extend(id);
    }
    let mut key = if seal.resolve_applied() {
        b"rcv2/decision/".to_vec()
    } else {
        b"rcv2/seal/".to_vec()
    };
    key.extend(seal.seal_id());
    Ok(Record::new("meta", key, value))
}
fn sealed_record(nf: Id, seal: Id) -> Record {
    let mut key = b"rcv2/sealed/".to_vec();
    key.extend(nf);
    Record::new("meta", key, seal)
}
fn control_record(id: Id, height: u64, index: u32) -> Record {
    let mut key = b"rcv2/control/".to_vec();
    key.extend(id);
    let mut value = height.to_le_bytes().to_vec();
    value.extend(index.to_le_bytes());
    Record::new("meta", key, value)
}
fn swap_record(record: &cec_ledger::SwapRecord) -> Result<Record, StoreError> {
    let mut key = b"swap/v1/record/".to_vec();
    key.extend(record.seal_id);
    Ok(Record::new("meta", key, record.encode()?))
}
fn ledger_head_records(l: &Ledger) -> Vec<Record> {
    let mut head = vec![4];
    head.extend(l.height().to_le_bytes());
    head.extend(l.state_hash());
    head.extend(l.root());
    head.extend(l.tree_size().to_le_bytes());
    head.extend(l.history());
    head.extend(l.issued().to_le_bytes());
    head.extend(l.genesis_rights_digest());
    head.extend(l.registry().digest().expect("validated current registry"));
    head.extend(l.collected_fees().to_le_bytes());
    head.extend(l.fee_digest());
    vec![
        Record::new("tree_state", b"head", head),
        Record::new("meta", b"committed_height", l.height().to_le_bytes()),
        Record::new("meta", b"committed_hash", l.state_hash()),
        Record::new("meta", b"genesis_rights_digest", l.genesis_rights_digest()),
        Record::new("meta", b"collected_fees", l.collected_fees().to_le_bytes()),
        Record::new("meta", b"fee_holdings_digest", l.fee_digest()),
    ]
}
fn fee_holding_record(holding: &cec_ledger::FeeHolding) -> Record {
    let mut key = b"nam/fee-holding/".to_vec();
    key.extend(holding.block);
    let mut value = vec![1];
    value.extend(holding.height.to_le_bytes());
    value.extend(holding.amount.to_le_bytes());
    Record::new("tree_state", key, value)
}

fn root_record(index: usize, root: Id, tree_size: u64) -> Record {
    let mut value = vec![1];
    value.extend(root);
    value.extend(tree_size.to_le_bytes());
    Record::new("tree_state", (index as u64).to_be_bytes(), value)
}
fn applied_record(tx: Id, height: u64, index: u32) -> Record {
    let mut value = height.to_le_bytes().to_vec();
    value.extend(index.to_le_bytes());
    Record::new("checkpoint_tx", tx, value)
}
fn ledger_records(
    s: &State,
    delta: Option<&CheckpointDelta>,
    _previous: Option<&Ledger>,
    metrics: Option<&PerformanceMetrics>,
) -> Result<Vec<Record>, StoreError> {
    #[cfg(test)]
    if s.reference_records {
        return ledger_records_reference(s, _previous);
    }
    let l = &s.ledger;
    let mut out = ledger_head_records(l);
    out.push(Record::new(
        "tree_state",
        b"nam/live-registry",
        l.registry()
            .encode()
            .map_err(cec_ledger::LedgerError::Nam)?,
    ));
    if let Some(staking) = l.staking() {
        out.push(Record::new(
            "tree_state",
            b"dpos/live-staking",
            staking.encode().map_err(cec_ledger::LedgerError::Staking)?,
        ));
    }
    if delta.is_some() {
        let block = l.block_context().engine_hash.ok_or(StoreError::Integrity)?;
        let holding = l.fee_holding(&block).ok_or(StoreError::Integrity)?;
        out.push(fee_holding_record(holding));
    } else {
        for holding in l.fee_holdings().values() {
            out.push(fee_holding_record(holding));
        }
    }
    if let Some(delta) = delta {
        for (offset, commitment) in delta.commitments().iter().enumerate() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            let position = delta
                .first_commitment_position()
                .checked_add(offset as u64)
                .ok_or(StoreError::Limit)?;
            out.push(Record::new(
                "commitments",
                position.to_be_bytes(),
                *commitment,
            ));
        }
        for (nf, tx) in delta.spends() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(Record::new("checkpoint_spends", *nf, *tx));
        }
        for (tx, (height, index)) in delta.applied() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(applied_record(*tx, *height, *index));
        }
        if let Some(metrics) = metrics {
            metrics.increment(Counter::LedgerKeysVisited);
        }
        out.push(root_record(
            delta.root_history_index(),
            delta.root(),
            l.tree_size(),
        ));
        for (nf, _) in delta.spends() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            // This effective owner may reindex after its whole old atomic
            // payment is committed-invalidated. Original certificates, bytes
            // and votes remain retained in the authenticated event history.
            if let Some(owner) = s.local.certified_owner().get(nf) {
                out.push(Record::new("certified_owner", *nf, *owner));
            }
        }
    } else {
        // Initial population is an explicit bulk export, not a per-block path.
        for (position, commitment) in l.commitments().iter().enumerate() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(Record::new(
                "commitments",
                (position as u64).to_be_bytes(),
                *commitment,
            ));
        }
        for (nf, tx) in l.spends() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(Record::new("checkpoint_spends", *nf, *tx));
        }
        for (tx, (height, index)) in l.applied() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(applied_record(*tx, *height, *index));
        }
        for (index, root) in l.accepted_roots().iter().enumerate() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            out.push(root_record(index, *root, l.tree_size()));
        }
        for (nf, owner) in s.local.certified_owner() {
            if let Some(metrics) = metrics {
                metrics.increment(Counter::LedgerKeysVisited);
            }
            if l.spends().contains_key(nf) {
                out.push(Record::new("certified_owner", *nf, *owner));
            }
        }
    }
    if l.descriptor().recovery_v2_enabled() {
        if let Some(delta) = delta {
            for (nf, id) in delta.sealed_nullifiers() {
                out.push(sealed_record(*nf, *id));
            }
            for seal in delta.recovery_seals() {
                out.push(seal_record(seal)?);
            }
            for (id, (height, index)) in delta.recovery_controls() {
                out.push(control_record(*id, *height, *index));
            }
        }
        out.push(Record::new(
            "meta",
            b"rcv2/ordinary-outcomes",
            l.ordinary_outcome_count().to_le_bytes(),
        ));
    }
    if l.descriptor().swaps_enabled() {
        if let Some(delta) = delta {
            for swap in delta.swap_records() {
                out.push(swap_record(swap)?);
            }
        } else {
            for swap in l.swap_records().values() {
                out.push(swap_record(swap)?);
            }
        }
        out.push(Record::new(
            "meta",
            b"swap/v1/reserved-leaves",
            l.reserved_swap_leaves().to_le_bytes(),
        ));
    }
    if let Some(metrics) = metrics {
        metrics.add(Counter::LedgerRecordsEmitted, out.len() as u64);
    }
    Ok(out)
}
#[cfg(test)]
fn assert_record_equivalence(records: &[Record], reference: &[Record], seq: u64, previous: Id) {
    assert!(records == reference, "ordered durable records differ");
    let actual_bytes = codec::encode_records(records).unwrap();
    let reference_bytes = codec::encode_records(reference).unwrap();
    assert!(
        actual_bytes == reference_bytes,
        "durable record bytes differ"
    );
    assert_eq!(
        codec::digest(
            b"CEC-GUARD-EVENT-1",
            &[&seq.to_le_bytes(), &previous, &actual_bytes]
        ),
        codec::digest(
            b"CEC-GUARD-EVENT-1",
            &[&seq.to_le_bytes(), &previous, &reference_bytes]
        ),
        "guard digest inputs differ",
    );
}
fn initialization(genesis: &Ledger, signer: u32, nonce: Id) -> Result<Vec<u8>, StoreError> {
    let mut b = vec![3];
    b.extend(signer.to_le_bytes());
    b.extend(nonce);
    b.extend(genesis.genesis_hash());
    codec::bytes(&mut b, genesis.descriptor().bytes())?;
    codec::bytes(&mut b, genesis.descriptor().nam_genesis().bytes())?;
    Ok(b)
}

impl State {
    fn new(genesis: Ledger, key: Id, nonce: Id) -> Result<Self, StoreError> {
        if genesis.height() != 0 {
            return Err(StoreError::Configuration);
        }
        let signer = genesis
            .descriptor()
            .roster()
            .keys()
            .position(|x| x == key)
            .ok_or(StoreError::Configuration)? as u32;
        let initialization = initialization(&genesis, signer, nonce)?;
        let initial_roster = genesis.cec_roster_at(1)?;
        let mut local = LocalState::new(genesis.context(), genesis.tree_size(), &initial_roster)?;
        if genesis.descriptor().financial_handover_enabled() {
            local.enable_handover()?;
        }
        if genesis.descriptor().recovery_enabled() {
            local.enable_recovery(MAX_RECOVERY_INTENTS)?;
        } else if genesis.descriptor().recovery_v2_enabled() {
            local.enable_recovery_v2()?;
        }
        let financial = FinancialState::new(&genesis)?;
        Ok(Self {
            ledger: Arc::new(genesis),
            local,
            signer,
            initialization: Arc::new(initialization),
            intents: OrdSet::new(),
            votes: OrdMap::new(),
            outbox: OrdMap::new(),
            staged: OrdMap::new(),
            checkpoints: OrdMap::new(),
            unsigned_intents: OrdSet::new(),
            pending_outbox: OrdSet::new(),
            pending_intent_count: 0,
            #[cfg(test)]
            reference_records: false,
            integrity_halt: false,
            ordinary_candidates: OrdMap::new(),
            report_intents: OrdMap::new(),
            reports: OrdMap::new(),
            recovery_credits: OrdMap::new(),
            financial,
        })
    }
    fn recovery_enabled(&self) -> bool {
        self.ledger.descriptor().recovery_enabled()
            || self.ledger.descriptor().recovery_v2_enabled()
    }
    fn vote_permitted(&self, phase: Phase, tx: Id) -> bool {
        !self.integrity_halt && !self.local.halted() && self.local.signing_permitted(phase, tx)
    }
    fn intent_roster(&self, phase: Phase, tx: Id) -> Result<Roster, StoreError> {
        historical_roster(&self.ledger, self.local.signing_authority(phase, tx)?)
    }
    fn current_intent(&self, phase: Phase, tx: Id) -> bool {
        self.local
            .signing_authority(phase, tx)
            .is_ok_and(|tag| tag == self.local.authority_tag())
    }
    fn retain_candidate(&mut self, payment: &CheckedPayment, rc: &[u8]) -> Result<(), StoreError> {
        if !self.ledger.descriptor().recovery_v2_enabled()
            || payment.kind() != PaymentKind::Ordinary
        {
            return Ok(());
        }
        let tx = *payment.tx_id();
        if let Some(old) = self.ordinary_candidates.get(&tx) {
            if old.candidate.payment != payment.bytes() || old.facts != facts(payment) {
                return Err(StoreError::Integrity);
            }
            return Ok(());
        }
        let roster = certificate_roster(&self.ledger, rc)?;
        let reserve = Certificate::decode(rc, &roster)?;
        let verified = reserve.verify(&self.ledger.context(), &roster)?;
        if verified.phase() != Phase::Reserve || verified.tx_id() != tx {
            return Err(StoreError::Integrity);
        }
        self.ordinary_candidates.insert(
            tx,
            RetainedCandidate {
                facts: facts(payment),
                candidate: Candidate {
                    id: tx,
                    payment: payment.bytes().to_vec(),
                    reserve,
                },
            },
        );
        Ok(())
    }
    /// A common committed prefix prevents honest nodes from pinning disjoint
    /// work solely because collectors chose different request orders. Heights
    /// are monotonic and all same-block Seals apply atomically before reports.
    fn report_scope(&self, seal_id: &Id) -> Result<(Vec<Id>, u64, bool), StoreError> {
        if let Some(seal) = self.ledger.recovery_seal(seal_id) {
            return Ok((
                seal.scope().to_vec(),
                seal.first_height(),
                seal.resolve_applied(),
            ));
        }
        if self.ledger.descriptor().swaps_enabled() {
            if let Some(swap) = self.ledger.swap_records().get(seal_id) {
                return Ok((
                    swap.scope.to_vec(),
                    swap.first_height,
                    swap.status != cec_ledger::SwapStatus::Sealed,
                ));
            }
        }
        Err(StoreError::NotFound)
    }
    fn report_admission_permitted(&self, seal_id: Id, slots: usize) -> bool {
        // Includes every unresolved Seal, even when R is invalid or all scope
        // inputs are consumed: only its first committed Resolve retires work.
        // Fresh v2 descriptors have no imported private scheduler history.
        let mut window = std::collections::BTreeSet::new();
        for (id, seal) in self.ledger.recovery_seals() {
            if seal.resolve_applied() {
                continue;
            }
            window.insert((seal.first_height(), *id));
            if window.len() > slots {
                window.pop_last();
            }
        }
        if self.ledger.descriptor().swaps_enabled() {
            for (id, swap) in self.ledger.swap_records() {
                if swap.status == cec_ledger::SwapStatus::Sealed {
                    window.insert((swap.first_height, *id));
                    if window.len() > slots {
                        window.pop_last();
                    }
                }
            }
        }
        window.iter().any(|(_, id)| *id == seal_id)
    }
    fn report_candidates(&self, scope: &[Id]) -> Result<Vec<Candidate>, StoreError> {
        let mut candidates = Vec::new();
        let mut live_inputs = std::collections::BTreeSet::new();
        for retained in self.ordinary_candidates.values() {
            let p = &retained.facts;
            if !p.nullifiers.iter().any(|nf| scope.contains(nf))
                || self.ledger.applied().contains_key(&p.tx)
                || p.nullifiers
                    .iter()
                    .any(|nf| self.ledger.spends().contains_key(nf))
            {
                continue;
            }
            if p.nullifiers.iter().any(|nf| !live_inputs.insert(*nf))
                || candidates.len() >= scope.len()
            {
                return Err(StoreError::Core(cec_core::Error::SafetyHalt));
            }
            candidates.push(retained.candidate.clone());
        }
        Ok(candidates)
    }
    fn add_intent(&mut self, key: (Phase, Id)) -> Result<(), StoreError> {
        if !self.intents.contains(&key) {
            self.pending_intent_count = self
                .pending_intent_count
                .checked_add(1)
                .ok_or(StoreError::Limit)?;
            self.intents.insert(key);
            self.unsigned_intents.insert(key);
        }
        Ok(())
    }
    /// Only pending indexes are traversed: they are bounded by admission limits.
    /// Immutable intents, signatures and journal bytes remain untouched.
    fn retire_obsolete_pending(&mut self) {
        let unsigned = self
            .unsigned_intents
            .iter()
            .filter(|(phase, tx)| !self.local.signing_permitted(*phase, *tx))
            .copied()
            .collect::<Vec<_>>();
        let outbox = self
            .pending_outbox
            .iter()
            .filter(|id| {
                self.outbox
                    .get(id)
                    .is_none_or(|vote| !self.local.signing_permitted(vote.vote.phase, vote.vote.tx))
            })
            .copied()
            .collect::<Vec<_>>();
        for key in unsigned {
            self.unsigned_intents.remove(&key);
        }
        for id in outbox {
            self.pending_outbox.remove(&id);
        }
        self.pending_intent_count = self.unsigned_intents.len() + self.pending_outbox.len();
    }
    #[cfg(test)]
    fn assert_derived_indexes(&self) {
        let expected_unsigned = self
            .intents
            .iter()
            .filter(|key| {
                !self.votes.contains_key(key) && self.local.signing_permitted(key.0, key.1)
            })
            .copied()
            .collect::<OrdSet<_>>();
        let expected_pending = self
            .outbox
            .iter()
            .filter(|(_, vote)| {
                !vote.delivered && self.local.signing_permitted(vote.vote.phase, vote.vote.tx)
            })
            .map(|(id, _)| *id)
            .collect::<OrdSet<_>>();
        let expected_count = self
            .intents
            .iter()
            .filter(|key| {
                self.votes.get(key).is_none_or(|vote| !vote.delivered)
                    && self.local.signing_permitted(key.0, key.1)
            })
            .count();
        assert_eq!(self.unsigned_intents, expected_unsigned);
        assert_eq!(self.pending_outbox, expected_pending);
        assert_eq!(self.pending_intent_count, expected_count);
    }
    fn require_fast_path(&self) -> Result<(), StoreError> {
        if (!self.ledger.descriptor().network_admission_allowed()
            && !self.ledger.descriptor().financial_handover_enabled())
            || self.ledger.descriptor().mode() != Mode::Cec
        {
            return Err(StoreError::FastPathDisabled);
        }
        if self.integrity_halt || self.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        Ok(())
    }
    fn apply(
        &mut self,
        crypto: &NativeCrypto,
        event: &Event,
        seq: u64,
        validated: Option<&Validated>,
        metrics: Option<&PerformanceMetrics>,
    ) -> Result<(codec::CheckedRecords, Option<Outcome>), StoreError> {
        let replay_validation;
        let checked = if let Some(v) = validated {
            Some(v)
        } else if matches!(
            event,
            Event::Reserve(_)
                | Event::Recover(_)
                | Event::Publish { .. }
                | Event::Receipt(_)
                | Event::Stage { .. }
                | Event::Continue { .. }
                | Event::ConditionalPublish { .. }
                | Event::FeeGroup(_)
        ) {
            replay_validation = Validated::new(&self.ledger, crypto, event)?;
            Some(&replay_validation)
        } else {
            None
        };
        if let Some(v) = checked {
            v.check_current(&self.ledger, event)?;
        }

        self.retain_financial_dependencies(event, checked)?;
        let mut records = Vec::new();
        let mut outcome = None;
        let mut swap_activation_credit = None;
        match event {
            Event::Initialize(b) => {
                if seq != 1 || b != self.initialization.as_ref() {
                    return Err(StoreError::Integrity);
                }
                records.push(Record::new("meta", b"initialization", b.clone()));
                // Initial entitlement, backing and vesting counter bytes are
                // installed in this same guarded batch. They have no runtime
                // mutator in I1; every later head still commits their digest.
                records.push(Record::new(
                    "tree_state",
                    b"nam/genesis-rights",
                    self.ledger.genesis_rights_bytes().to_vec(),
                ));
                records.extend([
                    Record::new(
                        "meta",
                        b"schema",
                        if self.ledger.descriptor().financial_handover_enabled() {
                            b"CEC-STORE-DPOS-P4-1".as_slice()
                        } else if self.ledger.staking().is_some() {
                            b"CEC-STORE-DPOS-P2-1".as_slice()
                        } else {
                            b"CEC-STORE-NAM-4".as_slice()
                        },
                    ),
                    Record::new("meta", b"network", self.ledger.context().network),
                    Record::new("meta", b"config", self.ledger.context().config),
                    Record::new("meta", b"profile", self.ledger.context().profile),
                    Record::new("meta", b"genesis", self.ledger.genesis_hash()),
                    Record::new("meta", b"signer", self.signer.to_le_bytes()),
                ]);
                records.extend(ledger_records(self, None, None, metrics)?);
                records.extend(counter_records(self));
            }
            Event::Reserve(raw) => {
                self.require_fast_path()?;
                let payment = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *payment.tx_id();
                let result = if self.p8_completion(payment)? {
                    self.local.reserve_completion(&facts(payment))?
                } else {
                    self.local.reserve(&facts(payment))?
                };
                if matches!(result, Outcome::NewIntent | Outcome::ExistingIntent) {
                    self.add_intent((Phase::Reserve, tx))?;
                    records.push(Record::new("tx", tx, raw.clone()));
                    for nf in payment.nullifiers() {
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
                    if !self.votes.contains_key(&(Phase::Reserve, tx)) {
                        records.push(Record::new(
                            "reserve_votes",
                            tx,
                            intent_value(self, Phase::Reserve, tx)?,
                        ));
                    }
                    records.extend(counter_records(self));
                }
                outcome = Some(result);
            }
            Event::Recover(raw) => {
                self.require_fast_path()?;
                let payment = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *payment.tx_id();
                let result = self.local.recover(&facts(payment))?;
                if matches!(result, Outcome::NewIntent | Outcome::ExistingIntent) {
                    self.add_intent((Phase::Recover, tx))?;
                    records.push(Record::new("tx", tx, raw.clone()));
                    if !self.votes.contains_key(&(Phase::Recover, tx)) {
                        records.push(Record::new(
                            "meta",
                            recovery_vote_key(tx),
                            intent_value(self, Phase::Recover, tx)?,
                        ));
                    }
                    records.extend(counter_records(self));
                }
                outcome = Some(result);
                self.retire_obsolete_pending();
            }
            Event::Publish { payment, rc } => {
                self.require_fast_path()?;
                let p = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *p.tx_id();
                let cert = checked
                    .and_then(|v| v.reserve.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let result = if self.p8_completion(p)? {
                    self.local.publish_completion(&facts(p), cert)?
                } else {
                    self.local.publish(&facts(p), cert)?
                };
                records.push(Record::new("tx", tx, payment.clone()));
                records.push(Record::new("rc", keyed_variant(tx, rc), rc.clone()));
                if result == Outcome::SafetyHalt {
                    records.push(evidence_record(event)?);
                } else if matches!(result, Outcome::NewIntent | Outcome::ExistingIntent) {
                    self.retain_candidate(p, rc)?;
                    self.add_intent((Phase::Publish, tx))?;
                    for nf in p.nullifiers() {
                        records.push(Record::new("certified_owner", *nf, tx));
                    }
                    if !self.votes.contains_key(&(Phase::Publish, tx)) {
                        records.push(Record::new(
                            "publish_votes",
                            tx,
                            intent_value(self, Phase::Publish, tx)?,
                        ));
                    }
                }
                records.extend(counter_records(self));
                outcome = Some(result);
            }
            Event::FeeGroup(raw) => {
                let group = cec_core::conditional::FeeGroup::decode(raw)?;
                let v = checked
                    .and_then(|v| v.group.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let target = v.0.payments().first().ok_or(StoreError::Integrity)?;
                let roster = certificate_roster(&self.ledger, &group.reserve)?;
                let reserve = Certificate::decode(&group.reserve, &roster)?
                    .verify(&self.ledger.context(), &roster)?;
                self.local.learn_reserve(&facts(target), &reserve)?;
                for (addition, payment) in group.additions.iter().zip(v.0.payments().iter().skip(1))
                {
                    let roster = certificate_roster(&self.ledger, &addition.certificate)?;
                    let certificate = Certificate::decode(&addition.certificate, &roster)?
                        .verify(&self.ledger.context(), &roster)?;
                    self.local.learn_conditional(
                        &facts(target),
                        &facts(payment),
                        addition.binding,
                        &reserve,
                        &certificate,
                    )?;
                }
                let mut key = b"nam/fee-group/".to_vec();
                key.extend(target.tx_id());
                records.push(Record::new("meta", key, raw.clone()));
                for addition in &group.additions {
                    let mut key = b"nam/fee-contribution/".to_vec();
                    key.extend(addition.binding.contribution);
                    records.push(Record::new("meta", key, raw.clone()));
                    records.push(Record::new(
                        "receipts",
                        keyed_variant(addition.binding.contribution, raw),
                        raw.clone(),
                    ));
                }
                for payment in v.0.payments() {
                    records.push(Record::new(
                        "tx",
                        *payment.tx_id(),
                        payment.bytes().to_vec(),
                    ));
                }
                records.push(Record::new(
                    "receipts",
                    keyed_variant(*target.tx_id(), raw),
                    raw.clone(),
                ));
                records.extend(counter_records(self));
            }
            Event::ConditionalPublish { .. } => {
                outcome = self.apply_conditional(event, checked, &mut records)?;
            }
            Event::Receipt(raw) => {
                if self.ledger.descriptor().mode() != Mode::Cec {
                    return Err(StoreError::FastPathDisabled);
                }
                let p = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let reserve = checked
                    .and_then(|v| v.reserve.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *p.tx_id();
                records.push(Record::new("tx", tx, p.bytes().to_vec()));
                let rc = reserve.certificate().encode()?;
                self.retain_candidate(p, &rc)?;
                records.push(Record::new("rc", keyed_variant(tx, &rc), rc));
                records.push(Record::new("receipts", keyed_variant(tx, raw), raw.clone()));
                // Learning availability/certification is not a request to emit a
                // local publication signature. A later publish call writes its intent.
                if !self.local.halted() && !self.integrity_halt {
                    let result = if self.recovery_enabled()
                        || self.ledger.descriptor().financial_handover_enabled()
                    {
                        let final_cert = checked
                            .and_then(|v| v.final_certificate.as_ref())
                            .ok_or(StoreError::Integrity)?;
                        if p.kind() == PaymentKind::Recovery {
                            self.local.learn_recovery(&facts(p), final_cert)?
                        } else {
                            self.local.learn_final(&facts(p), final_cert)?
                        }
                    } else {
                        self.local.publish(&facts(p), reserve)?
                    };
                    if result == Outcome::SafetyHalt {
                        records.push(evidence_record(event)?);
                    } else {
                        for nf in p.nullifiers() {
                            if let Some(owner) = self.local.certified_owner().get(nf) {
                                records.push(Record::new("certified_owner", *nf, *owner));
                            }
                        }
                    }
                    outcome = Some(result);
                } else {
                    records.push(evidence_record(event)?);
                    outcome = Some(Outcome::SafetyHalt);
                }
                records.extend(counter_records(self));
            }
            Event::Signed(raw) => {
                // Replay validates this event at its original historical position.
                // A later recovery/checkpoint only suppresses current delivery.
                self.require_fast_path()?;
                let vote = Vote::decode(raw)?;
                if vote.signer != self.signer
                    || !self.intents.contains(&(vote.phase, vote.tx))
                    || self.votes.contains_key(&(vote.phase, vote.tx))
                    || !self.local.signing_permitted(vote.phase, vote.tx)
                {
                    return Err(StoreError::Integrity);
                }
                self.intent_roster(vote.phase, vote.tx)?
                    .verify_vote(&self.ledger.context(), &vote)?;
                let pending = PendingVote {
                    id: seq,
                    vote: vote.clone(),
                    delivered: false,
                };
                let (cf, key) = vote_location(vote.phase, vote.tx);
                records.push(Record::new(cf, key, vote_value(self, &vote)?));
                records.push(Record::new(
                    "outbox",
                    seq.to_be_bytes(),
                    outbox_value(&pending),
                ));
                self.votes.insert((vote.phase, vote.tx), pending.clone());
                self.outbox.insert(seq, pending);
                self.unsigned_intents.remove(&(vote.phase, vote.tx));
                self.pending_outbox.insert(seq);
            }
            Event::ReportIntent(raw) | Event::ReportSigned(raw) => {
                self.require_fast_path()?;
                if !self.ledger.descriptor().recovery_v2_enabled() {
                    return Err(StoreError::Configuration);
                }
                let report = Report::decode(raw, &self.ledger.context())?;
                let (scope, height, resolved) = self.report_scope(&report.seal_id)?;
                if report.signer != self.signer
                    || report.seal_height != height
                    || report.scope != scope
                {
                    return Err(StoreError::Integrity);
                }
                if matches!(event, Event::ReportIntent(_)) {
                    if resolved
                        || report.signature != [0; 64]
                        || self.report_intents.contains_key(&report.seal_id)
                    {
                        return Err(StoreError::Integrity);
                    }
                    let candidates = self.report_candidates(&report.scope)?;
                    if report.candidates != candidates.iter().map(|c| c.id).collect::<Vec<_>>() {
                        return Err(StoreError::HistoryUnavailable);
                    }
                    let bounds = recovery_bounds(&self.ledger, WriterResourceLimits::default())?;
                    self.recovery_credits.insert(report.seal_id, bounds.finish);
                    self.report_intents.insert(report.seal_id, report.clone());
                } else {
                    let intent = self
                        .report_intents
                        .get(&report.seal_id)
                        .ok_or(StoreError::HistoryUnavailable)?;
                    if intent.statement()? != report.statement()?
                        || self.reports.contains_key(&report.seal_id)
                    {
                        return Err(StoreError::Integrity);
                    }
                    report.verify(&self.ledger.context(), self.ledger.descriptor().roster())?;
                    self.reports.insert(report.seal_id, report.clone());
                }
                records.push(Record::new(
                    "meta",
                    report_key(report.seal_id, matches!(event, Event::ReportSigned(_))),
                    raw.clone(),
                ));
            }
            Event::ResourceRefusal(id) => {
                if !self.ledger.descriptor().recovery_v2_enabled() {
                    return Err(StoreError::Configuration);
                }
                records.push(Record::new(
                    "meta",
                    b"recovery_resource_refusal",
                    id.to_vec(),
                ));
            }
            Event::Delivered(id) => {
                let v = self.outbox.get_mut(id).ok_or(StoreError::NotFound)?;
                if !v.delivered && self.pending_outbox.contains(id) {
                    self.pending_intent_count = self
                        .pending_intent_count
                        .checked_sub(1)
                        .ok_or(StoreError::Integrity)?;
                    self.pending_outbox.remove(id);
                }
                v.delivered = true;
                if let Some(tag) = self.financial.outbox.get(id) {
                    self.financial
                        .votes
                        .insert((v.vote.phase, v.vote.tx, *tag), v.clone());
                } else {
                    self.votes.insert((v.vote.phase, v.vote.tx), v.clone());
                }
                records.push(Record::new("outbox", id.to_be_bytes(), outbox_value(v)));
            }
            Event::Stage {
                height,
                time,
                input_hash,
                previous_hash,
                state_hash,
                root,
                history,
                tree_size,
                engine_block_hash,
                native_input,
                validator_update,
                entries,
            } => {
                if self.checkpoints.contains_key(height) {
                    return Err(StoreError::ReplayMismatch);
                }
                let prepared = checked
                    .and_then(|v| v.prepared.as_ref())
                    .ok_or(StoreError::Integrity)?
                    .clone();
                if prepared.block_context()
                    != (BlockContext {
                        engine_hash: Some(*engine_block_hash),
                        height: *height,
                        time: *time,
                    })
                    || prepared.input_hash() != *input_hash
                    || prepared.previous_hash() != *previous_hash
                    || prepared.state_hash() != *state_hash
                    || prepared.root() != *root
                    || prepared.history() != *history
                    || prepared.tree_size() != *tree_size
                    || (self.ledger.staking().is_some() && !prepared.native_authenticated())
                    || prepared.native_block_input()?.as_ref() != native_input.as_ref()
                    || prepared.validator_update() != *validator_update
                {
                    return Err(StoreError::Integrity);
                }
                self.checkpoints.insert(
                    *height,
                    Arc::new(CheckpointRecord {
                        height: *height,
                        time: *time,
                        input_hash: *input_hash,
                        previous_hash: *previous_hash,
                        state_hash: *state_hash,
                        root: *root,
                        history: *history,
                        tree_size: *tree_size,
                        engine_block_hash: *engine_block_hash,
                        native_input: native_input.clone(),
                        validator_update: validator_update.clone(),
                        entries: entries.clone(),
                        committed: false,
                    }),
                );
                for swap in prepared.delta().swap_records() {
                    if swap.status == cec_ledger::SwapStatus::Active
                        && !self.recovery_credits.contains_key(&swap.seal_id)
                    {
                        let bounds =
                            recovery_bounds(&self.ledger, WriterResourceLimits::default())?;
                        self.recovery_credits.insert(swap.seal_id, bounds.finish);
                    }
                }
                self.staged.insert(*height, Arc::new(prepared));
                records.push(Record::new(
                    "prepared",
                    height.to_be_bytes(),
                    event.encode()?,
                ));
            }
            Event::Activate { height, input_hash } => {
                let prepared = self.staged.get(height).ok_or(StoreError::NotFound)?.clone();
                if prepared.input_hash() != *input_hash {
                    return Err(StoreError::ReplayMismatch);
                }
                let previous = self.ledger.clone();
                Arc::make_mut(&mut self.ledger).activate(&prepared)?;
                if self.ledger.staking().is_some() {
                    let next = self.ledger.cec_roster_at(
                        self.ledger
                            .height()
                            .checked_add(1)
                            .ok_or(StoreError::Limit)?,
                    )?;
                    self.local.transition_authority(&next)?;
                }
                if self.ledger.descriptor().recovery_v2_enabled() {
                    for seal in prepared.delta().recovery_seals() {
                        self.local.apply_committed_seal(seal.scope())?;
                    }
                    for swap in prepared.delta().swap_records() {
                        self.local.apply_committed_seal(&swap.scope)?;
                        if swap.status == cec_ledger::SwapStatus::Active
                            && previous
                                .swap_records()
                                .get(&swap.seal_id)
                                .is_none_or(|old| old.status != cec_ledger::SwapStatus::Active)
                        {
                            self.local
                                .apply_committed_swap_lock(swap.lock_id, &swap.scope)?;
                            if swap_activation_credit.is_none() {
                                swap_activation_credit = Some(swap.seal_id);
                            }
                        }
                    }
                    let finished = self
                        .recovery_credits
                        .keys()
                        .filter(|id| {
                            self.report_scope(id).is_ok_and(|(_, _, resolved)| resolved)
                                && self
                                    .ledger
                                    .swap_records()
                                    .get(*id)
                                    .is_none_or(|r| r.status != cec_ledger::SwapStatus::Active)
                        })
                        .copied()
                        .collect::<Vec<_>>();
                    for id in finished {
                        self.recovery_credits.remove(&id);
                    }
                }
                let checkpoint_facts = prepared.payments().iter().map(facts).collect::<Vec<_>>();
                let recovery_ids = prepared
                    .payments()
                    .iter()
                    .filter(|p| p.kind() == PaymentKind::Recovery)
                    .map(|p| *p.tx_id())
                    .collect::<Vec<_>>();
                if self.recovery_enabled() {
                    self.local
                        .checkpoint_with_recovery(&checkpoint_facts, &recovery_ids)?;
                } else {
                    self.local.checkpoint(&checkpoint_facts)?;
                }
                let record = self
                    .checkpoints
                    .get_mut(height)
                    .ok_or(StoreError::Integrity)?;
                let record = Arc::make_mut(record);
                record.committed = true;
                let mut encoded = stage_event(record).encode()?;
                encoded.push(1);
                records.push(Record::new(
                    "checkpoint_blocks",
                    height.to_be_bytes(),
                    encoded,
                ));
                for p in prepared.payments() {
                    records.push(Record::new("tx", *p.tx_id(), p.bytes().to_vec()));
                }
                if self.ledger.descriptor().mode() == Mode::Cec {
                    for entry in prepared.entries() {
                        let limits = self.ledger.descriptor().limits();
                        let mut outer = Reader::new(entry, limits.max_checkpoint_bytes)?;
                        let receipt = outer.bytes(limits.max_frame_bytes)?;
                        outer.finish()?;
                        if (self.ledger.descriptor().recovery_v2_enabled()
                            && receipt.starts_with(cec_core::recovery_v2::ENTRY_PREFIX))
                            || (self.ledger.descriptor().swaps_enabled()
                                && receipt.starts_with(cec_core::swap::ENTRY_PREFIX))
                        {
                            continue;
                        }
                        if cec_core::conditional::FeeGroup::is_group(receipt) {
                            let group = cec_core::conditional::FeeGroup::decode(receipt)?;
                            let target = cec_nam::operation::Candidate::decode(&group.target)
                                .map_err(|_| StoreError::Integrity)?
                                .identity()
                                .map_err(|_| StoreError::Integrity)?;
                            records.push(Record::new(
                                "rc",
                                keyed_variant(target, &group.reserve),
                                group.reserve,
                            ));
                            let mut key = b"nam/fee-group/".to_vec();
                            key.extend(target);
                            records.push(Record::new("meta", key, receipt));
                            for addition in &group.additions {
                                let mut key = b"nam/fee-contribution/".to_vec();
                                key.extend(addition.binding.contribution);
                                records.push(Record::new("meta", key, receipt));
                                records.push(Record::new(
                                    "receipts",
                                    keyed_variant(addition.binding.contribution, receipt),
                                    receipt,
                                ));
                            }
                            records.push(Record::new(
                                "receipts",
                                keyed_variant(target, receipt),
                                receipt,
                            ));
                            continue;
                        }
                        let decoded = decode_receipt(&self.ledger, receipt)?;
                        let tx = decoded.reserve.tx_id();
                        let rc = decoded.reserve.certificate().encode()?;
                        records.push(Record::new("rc", keyed_variant(tx, &rc), rc));
                        records.push(Record::new("receipts", keyed_variant(tx, receipt), receipt));
                    }
                }
                let ledger_delta_records =
                    ledger_records(self, Some(prepared.delta()), Some(&previous), metrics)?;
                #[cfg(test)]
                assert_record_equivalence(
                    &ledger_delta_records,
                    &ledger_records_reference(self, Some(&previous))?,
                    seq,
                    [0; 32],
                );
                records.extend(ledger_delta_records);
                records.extend(counter_records(self));
                if self.local.halted() {
                    records.push(evidence_record(event)?);
                }
                self.staged.remove(height);
                // Keep exact prepared bytes in the immutable durable records;
                // release the superseded in-memory full-state token.
            }
            Event::FinancialSeal(_)
            | Event::FinancialReport(_)
            | Event::FinancialInstall(_)
            | Event::FinancialAck(_)
            | Event::FinancialRelease(_)
            | Event::Continue { .. }
            | Event::ContinuationSigned { .. } => {
                outcome = self.apply_financial(crypto, event, seq, checked, &mut records)?;
            }
            Event::Halt { .. } => {
                self.integrity_halt = true;
                records.extend(counter_records(self));
                records.push(evidence_record(event)?);
            }
        }
        if matches!(
            event,
            Event::Publish { .. } | Event::Receipt(_) | Event::Activate { .. } | Event::Halt { .. }
        ) {
            self.retire_obsolete_pending();
        }
        records.push(Record::new("meta", codec::event_key(seq), event.encode()?));
        // Bound the complete atomic batch before touching the guard or database.
        let records = codec::CheckedRecords::new(records)?;
        self.account_financial_credit(event, &records)?;
        if self.ledger.descriptor().recovery_v2_enabled() {
            let finishing = match event {
                Event::ReportIntent(raw) | Event::ReportSigned(raw) => {
                    Some(Report::decode(raw, &self.ledger.context())?.seal_id)
                }
                Event::Stage { .. } => checked.and_then(|v| v.prepared.as_ref()).and_then(|p| {
                    p.delta()
                        .recovery_seals()
                        .iter()
                        .filter(|seal| seal.resolve_applied())
                        .map(|seal| seal.seal_id())
                        .find(|id| self.recovery_credits.contains_key(id))
                        .or_else(|| {
                            p.delta()
                                .swap_records()
                                .iter()
                                .filter(|r| r.status != cec_ledger::SwapStatus::Sealed)
                                .map(|r| r.seal_id)
                                .find(|id| self.recovery_credits.contains_key(id))
                        })
                }),
                Event::Activate { .. } => swap_activation_credit,
                _ => None,
            };
            if let Some(id) = finishing {
                let credit = self
                    .recovery_credits
                    .get(&id)
                    .copied()
                    .ok_or(StoreError::Integrity)?;
                self.recovery_credits.insert(
                    id,
                    credit
                        .checked_sub(
                            records
                                .encoded_len()
                                .checked_add(190)
                                .ok_or(StoreError::Limit)?,
                        )
                        .ok_or(StoreError::Busy)?,
                );
            }
        }
        Ok((records, outcome))
    }
}
fn stage_event(p: &CheckpointRecord) -> Event {
    Event::Stage {
        height: p.height,
        time: p.time,
        input_hash: p.input_hash,
        previous_hash: p.previous_hash,
        state_hash: p.state_hash,
        root: p.root,
        history: p.history,
        tree_size: p.tree_size,
        engine_block_hash: p.engine_block_hash,
        native_input: p.native_input.clone(),
        validator_update: p.validator_update.clone(),
        entries: p.entries.clone(),
    }
}
fn record_for(
    prepared: &PreparedCheckpoint,
    engine_block_hash: Id,
) -> Result<CheckpointRecord, StoreError> {
    Ok(CheckpointRecord {
        height: prepared.height(),
        time: prepared.block_context().time,
        input_hash: prepared.input_hash(),
        previous_hash: prepared.previous_hash(),
        state_hash: prepared.state_hash(),
        root: prepared.root(),
        history: prepared.history(),
        tree_size: prepared.tree_size(),
        engine_block_hash,
        native_input: prepared.native_block_input()?,
        validator_update: prepared.validator_update(),
        entries: prepared.entries().to_vec(),
        committed: false,
    })
}
fn normalized_paths(config: &WriterConfig) -> Result<(PathBuf, PathBuf), StoreError> {
    check_private(&config.identity, true)?;
    let identity = config.identity.canonicalize()?;
    let database = if config.database.exists() {
        config.database.canonicalize()?
    } else {
        let parent = config
            .database
            .parent()
            .ok_or(StoreError::Layout)?
            .canonicalize()?;
        parent.join(config.database.file_name().ok_or(StoreError::Layout)?)
    };
    if identity == database || identity.starts_with(&database) || database.starts_with(&identity) {
        return Err(StoreError::Configuration);
    }
    check_private(database.parent().ok_or(StoreError::Layout)?, true)?;
    Ok((database, identity))
}
fn marker(seq: u64, hash: Id) -> Vec<u8> {
    let mut b = vec![1];
    b.extend(seq.to_le_bytes());
    b.extend(hash);
    b
}
fn batch_event(batch: &PreparedBatch) -> Result<Event, StoreError> {
    let key = codec::event_key(batch.seq);
    let mut matches = batch
        .records
        .records()
        .iter()
        .filter(|r| r.family().ok() == Some("meta") && r.key == key);
    let raw = matches.next().ok_or(StoreError::Integrity)?;
    if matches.next().is_some() {
        return Err(StoreError::Integrity);
    }
    Event::decode(&raw.value)
}
fn check_initialization(
    guard: &Guard,
    state: &State,
    crypto: &NativeCrypto,
) -> Result<(), StoreError> {
    // A complete first prepare is required even when its commit was interrupted.
    // The exact descriptor, genesis artifacts, signer and guard nonce are bound
    // before torn-tail repair, RocksDB open/create or pending-batch recovery.
    let first = guard
        .batches
        .first()
        .or(guard.pending.as_ref())
        .ok_or(StoreError::HistoryUnavailable)?;
    if first.seq != 1
        || !matches!(batch_event(first)?, Event::Initialize(ref bytes) if bytes == state.initialization.as_ref())
    {
        return Err(StoreError::HistoryUnavailable);
    }
    let (expected, _) = state.clone().apply(
        crypto,
        &Event::Initialize(state.initialization.as_ref().clone()),
        1,
        None,
        None,
    )?;
    if first.records.records() != expected.records() {
        return Err(StoreError::Integrity);
    }
    Ok(())
}
fn expected_image(batches: &[PreparedBatch]) -> Result<crate::DatabaseImage, StoreError> {
    let mut expected = BTreeMap::new();
    for b in batches {
        for r in b.records.records() {
            r.family()?;
            expected.insert((r.family, r.key.clone()), r.value.clone());
        }
    }
    if let Some(last) = batches.last() {
        expected.insert((0, b"continuity".to_vec()), marker(last.seq, last.hash));
    }
    Ok(expected)
}
fn compare_database(store: &Store, batches: &[PreparedBatch]) -> Result<(), StoreError> {
    if store.image()? != expected_image(batches)? {
        return Err(StoreError::HistoryUnavailable);
    }
    Ok(())
}
fn recover(store: &mut Store, guard: &mut Guard) -> Result<(), StoreError> {
    if let Some(pending) = guard.pending.clone() {
        let db_marker = store.get("meta", b"continuity")?;
        let old = if guard.committed_seq == 0 {
            None
        } else {
            Some(marker(guard.committed_seq, guard.committed_hash))
        };
        if db_marker == old {
            compare_database(store, &guard.batches)?;
            store.write_records(pending.records.records(), pending.seq, pending.hash)?;
        } else if db_marker == Some(marker(pending.seq, pending.hash)) {
            let mut expected = guard.batches.clone();
            expected.push(pending.clone());
            compare_database(store, &expected)?;
        } else {
            return Err(StoreError::HistoryUnavailable);
        }
        guard.commit()?;
    }
    if guard.committed_seq == 0 {
        return Err(StoreError::HistoryUnavailable);
    }
    compare_database(store, &guard.batches)
}
impl Inner {
    /// Recognize only a completed, exact publication already present in the
    /// authenticated journal and synchronous database. Callers must first plan
    /// the current transition; old signatures never override current policy.
    fn completed_publication(&mut self, event: &Event, tx: Id) -> Result<bool, StoreError> {
        let Event::Publish { payment, rc } = event else {
            return Err(StoreError::Integrity);
        };
        let Some(vote) = self.state.votes.get(&(Phase::Publish, tx)) else {
            // An unsigned durable intent still takes the ordinary persistence
            // and signing path, including all crash/recovery boundaries.
            return Ok(false);
        };
        let result = (|| {
            if self.failed || self.guard.pending.is_some() {
                return Err(StoreError::SigningHalted);
            }
            if !self.state.intents.contains(&(Phase::Publish, tx))
                || self.state.unsigned_intents.contains(&(Phase::Publish, tx))
                || vote.vote.phase != Phase::Publish
                || vote.vote.tx != tx
                || vote.vote.signer != self.state.signer
                || self.state.outbox.get(&vote.id) != Some(vote)
            {
                return Err(StoreError::Integrity);
            }
            if self.store.get("meta", b"continuity")?
                != Some(marker(self.guard.committed_seq, self.guard.committed_hash))
                || self.store.get("tx", &tx)? != Some(payment.clone())
                || self.store.get("publish_votes", &tx)?
                    != Some(vote_value(&self.state, &vote.vote)?)
                || self.store.get("outbox", &vote.id.to_be_bytes())? != Some(outbox_value(vote))
            {
                return Err(StoreError::HistoryUnavailable);
            }
            // A different certificate may already have been learned through a
            // receipt. That does not establish this exact Publish request.
            let encoded = event.encode()?;
            let prior = self.publications.lookup(&self.guard.batches, &encoded)?;
            let Some(seq) = prior else { return Ok(false) };
            if self.store.get("meta", &codec::event_key(seq))? != Some(encoded)
                || self.store.get("rc", &keyed_variant(tx, rc))? != Some(rc.clone())
            {
                return Err(StoreError::HistoryUnavailable);
            }
            Ok(true)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn check_new_intent(&self) -> Result<(), StoreError> {
        let pending = self.state.pending_intent_count;
        if self.guard.len()? >= self.resources.max_journal_bytes
            || pending >= self.resources.max_pending_votes
        {
            return Err(StoreError::Busy);
        }
        Ok(())
    }
    #[cfg(test)]
    fn hit(&mut self, point: crate::tests::Point) -> Result<(), StoreError> {
        if let Some(fault) = &mut self.fault
            && fault.point == point
        {
            fault.seen += 1;
            if fault.seen == fault.occurrence {
                match fault.action {
                    crate::tests::Action::Exit => {
                        // Only the child test target reaches this branch.
                        // SIGKILL skips Rust and RocksDB destructors entirely.
                        let _ = std::process::Command::new("/bin/kill")
                            .args(["-KILL", &std::process::id().to_string()])
                            .status();
                        panic!("test-only self SIGKILL failed");
                    }
                    crate::tests::Action::Error => {
                        self.failed = true;
                        return Err(std::io::Error::from_raw_os_error(28).into());
                    }
                }
            }
        }
        Ok(())
    }
    fn persist(
        &mut self,
        crypto: &NativeCrypto,
        event: Event,
        validated: Option<&Validated>,
    ) -> Result<Option<Outcome>, StoreError> {
        if self.failed {
            return Err(StoreError::SigningHalted);
        }
        let metrics = Arc::clone(&self.metrics);
        metrics.increment(Counter::PersistStateCloneCalls);
        let mut next = self.state.clone();
        let seq = self
            .guard
            .committed_seq
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let (records, outcome) = {
            let _span = metrics.span(Timing::RecordGeneration);
            next.apply(crypto, &event, seq, validated, Some(&metrics))?
        };
        #[cfg(test)]
        if self.record_oracle {
            let mut reference = self.state.clone();
            reference.reference_records = true;
            let (reference_records, reference_outcome) =
                reference.apply(crypto, &event, seq, validated, None)?;
            assert_eq!(outcome, reference_outcome);
            assert_record_equivalence(
                records.records(),
                reference_records.records(),
                seq,
                self.guard.committed_hash,
            );
            next.assert_derived_indexes();
            reference.assert_derived_indexes();
        }
        self.check_financial_capacity(&next, &records, &event)?;
        // Native workers may complete in any order. Resource admission is
        // rechecked under the same writer lock as all input conflicts.
        if next.intents.len() > self.state.intents.len() {
            self.check_new_intent()?;
        }

        if self.state.ledger.descriptor().recovery_v2_enabled() {
            let bounds = recovery_bounds(&self.state.ledger, self.resources)?;
            let is_halt = matches!(event, Event::Halt { .. });
            let credits = next.recovery_credits.values().try_fold(0u64, |n, credit| {
                n.checked_add(*credit).ok_or(StoreError::Limit)
            })?;
            if next.recovery_credits.len() > bounds.slots
                || self
                    .guard
                    .projected_len(&records)?
                    .checked_add(credits)
                    .and_then(|n| n.checked_add(if is_halt { 0 } else { bounds.emergency }))
                    .is_none_or(|n| n > self.resources.max_journal_bytes)
            {
                if !is_halt && !matches!(event, Event::ResourceRefusal(_)) {
                    let id = codec::digest(b"CEC-RCV2-RESOURCE-REFUSAL-v1", &[&event.encode()?]);
                    // A refusal is persisted only with spare unreserved bytes.
                    // It cannot consume admitted completion or emergency credit.
                    self.persist(crypto, Event::ResourceRefusal(id), None)?;
                }
                return Err(StoreError::Busy);
            }
        }
        if self.state.ledger.descriptor().recovery_enabled() {
            let reserve = journal_halt_headroom(&self.state.ledger)?;
            let is_halt = matches!(event, Event::Halt { .. });
            let limit = if is_halt {
                self.resources.max_journal_bytes
            } else {
                self.resources
                    .max_journal_bytes
                    .checked_sub(reserve)
                    .ok_or(StoreError::Configuration)?
            };
            if self.guard.projected_len(&records)? > limit {
                if !is_halt && !matches!(event, Event::Initialize(_)) {
                    let evidence = if matches!(event, Event::Receipt(_)) {
                        // The exact authenticated receipt remains available after
                        // restart, even when its ordinary records cannot fit.
                        event.encode()?
                    } else {
                        codec::digest(b"CEC-JOURNAL-QUOTA-REFUSAL-1", &[&event.encode()?]).to_vec()
                    };
                    let halt = Event::Halt {
                        reason: 2,
                        evidence,
                    };
                    // Ordinary admission retained this bounded emergency room.
                    // Failure to persist the halt still halts this process.
                    if let Err(error) = self.persist(crypto, halt, None) {
                        self.failed = true;
                        return Err(error);
                    }
                }
                self.failed = true;
                return Err(StoreError::Busy);
            }
        }
        let result = (|| {
            #[cfg(test)]
            self.hit(crate::tests::Point::BeforePrepare)?;
            let batch = {
                let _span = metrics.span(Timing::GuardPrepare);
                self.guard.prepare(&records)?
            };
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterPrepare)?;
            {
                let _span = metrics.span(Timing::DatabaseWrite);
                self.store
                    .write_records(batch.records.records(), batch.seq, batch.hash)?;
            }
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterDatabase)?;
            {
                let _span = metrics.span(Timing::GuardCommit);
                self.guard.commit()?;
            }
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterCommit)?;
            Ok::<(), StoreError>(())
        })();
        if let Err(e) = result {
            self.failed = true;
            return Err(e);
        }
        // The durable closure (including AfterCommit) completed successfully.
        // Failed live writers never gain eligible metadata; reopen rebuilds it.
        let indexed = self
            .guard
            .batches
            .len()
            .checked_sub(1)
            .ok_or(StoreError::Integrity)
            .and_then(|index| {
                self.publications
                    .insert(index, &self.guard.batches[index], &event)
            });
        if let Err(error) = indexed {
            self.failed = true;
            return Err(error);
        }
        metrics.add(
            Counter::DurableRecordsEmitted,
            records.records().len() as u64,
        );
        self.state = next;
        if self.state.ledger.descriptor().recovery_enabled()
            && !matches!(event, Event::Halt { .. })
            && self
                .guard
                .len()?
                .checked_add(journal_halt_headroom(&self.state.ledger)?)
                .is_none_or(|length| length >= self.resources.max_journal_bytes)
        {
            // Exact normal-boundary success must also seal a durable halt.
            // A volatile flag alone could forget a later evidence observation
            // when restarting with a larger local resource limit.
            let evidence =
                codec::digest(b"CEC-JOURNAL-QUOTA-BOUNDARY-1", &[&event.encode()?]).to_vec();
            if let Err(error) = self.persist(
                crypto,
                Event::Halt {
                    reason: 2,
                    evidence,
                },
                None,
            ) {
                self.failed = true;
                return Err(error);
            }
            self.failed = true;
        }
        Ok(outcome)
    }
    fn sign(
        &mut self,
        crypto: &NativeCrypto,
        phase: Phase,
        tx: Id,
    ) -> Result<VoteOutcome, StoreError> {
        if (!self.state.ledger.descriptor().network_admission_allowed()
            && !self.state.ledger.descriptor().financial_handover_enabled())
            || phase == Phase::Recover
        {
            return Err(StoreError::FastPathDisabled);
        }
        if self.failed || self.state.integrity_halt || self.state.local.halted() {
            return Ok(VoteOutcome::SafetyHalt);
        }
        if !self.state.local.signing_permitted(phase, tx) {
            return Err(StoreError::Core(cec_core::Error::CertifiedConflict));
        }
        if !self.state.current_intent(phase, tx)
            || self
                .state
                .intent_roster(phase, tx)?
                .power(self.state.signer)
                == 0
        {
            return Err(StoreError::Configuration);
        }
        if let Some(old) = self.state.votes.get(&(phase, tx)).cloned() {
            #[cfg(test)]
            self.hit(crate::tests::Point::BeforeReturn)?;
            return Ok(VoteOutcome::Vote(old));
        }
        if !self.state.intents.contains(&(phase, tx)) {
            return Err(StoreError::Integrity);
        }
        let (family, key) = vote_location(phase, tx);
        let approved = match self.store.get(family, &key) {
            Ok(Some(value)) => value,
            Ok(None) => {
                self.failed = true;
                return Err(StoreError::HistoryUnavailable);
            }
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        if approved != intent_value(&self.state, phase, tx)? {
            self.failed = true;
            return Err(StoreError::Integrity);
        }
        // Sign the exact bytes read from the durable approved intent. The
        // comparison also binds their context, phase, tx and local signer.
        let statement = &approved[6..];
        #[cfg(test)]
        self.hit(crate::tests::Point::BeforeSign)?;
        let vote = Vote {
            phase,
            tx,
            signer: self.state.signer,
            signature: self.key.sign(statement).to_bytes(),
        };
        #[cfg(test)]
        self.hit(crate::tests::Point::AfterSign)?;
        self.persist(crypto, Event::Signed(vote.encode()), None)?;
        if self.failed || self.state.integrity_halt || self.state.local.halted() {
            return Ok(VoteOutcome::SafetyHalt);
        }
        #[cfg(test)]
        self.hit(crate::tests::Point::BeforeReturn)?;
        Ok(VoteOutcome::Vote(
            self.state
                .votes
                .get(&(phase, tx))
                .ok_or(StoreError::Integrity)?
                .clone(),
        ))
    }
    fn replay_halt(&mut self, crypto: &NativeCrypto, evidence: Vec<u8>) -> Result<(), StoreError> {
        self.persist(
            crypto,
            Event::Halt {
                reason: 1,
                evidence,
            },
            None,
        )?;
        Err(StoreError::ReplayMismatch)
    }
}
impl DurableWriter {
    #[cfg(test)]
    pub(crate) fn publication_index_snapshot(&self) -> Vec<(Id, Vec<(usize, usize, u64)>)> {
        self.inner.lock().unwrap().publications.snapshot()
    }
    #[cfg(test)]
    pub(crate) fn publication_retry_evidence(&self) -> serde_json::Value {
        let g = self.inner.lock().unwrap();
        let mut publications = 0u64;
        let mut signatures = 0u64;
        for batch in &g.guard.batches {
            match batch_event(batch).unwrap() {
                Event::Publish { .. } => publications += 1,
                Event::Signed(_) => signatures += 1,
                _ => {}
            }
        }
        serde_json::json!({
            "sequence": g.guard.committed_seq,
            "guard_bytes": g.guard.len().unwrap(),
            "publication_events": publications,
            "signed_events": signatures,
            // Every committed batch traverses one WAL-enabled synchronous DB
            // write, one synced guard prepare and one synced guard commit.
            "committed_sync_batches": g.guard.batches.len(),
            "writer_metrics": g.metrics.as_json(),
        })
    }
    #[cfg(test)]
    pub(crate) fn evidence_image_hash(&self) -> Result<Id, StoreError> {
        let rows = self.lock()?.store.image()?;
        let records = rows
            .into_iter()
            .map(|((family, key), value)| Record { family, key, value })
            .collect::<Vec<_>>();
        Ok(codec::digest(
            b"CEC-P2-TEST-DB-IMAGE",
            &[&codec::encode_records(&records)?],
        ))
    }
    #[cfg(test)]
    pub(crate) fn deferred_reserve(&self, raw: &[u8]) -> Result<Validated, StoreError> {
        self.check_request_size(raw.len(), 0)?;
        self.prevalidate(&Event::Reserve(raw.to_vec()))
    }
    #[cfg(test)]
    pub(crate) fn complete_deferred_reserve(
        &self,
        validated: Validated,
    ) -> Result<VoteOutcome, StoreError> {
        self.finish_reserve(validated)
    }
    #[cfg(test)]
    pub(crate) fn enable_record_oracle(&self) {
        self.inner.lock().unwrap().record_oracle = true;
    }
    #[cfg(test)]
    pub(crate) fn inject(&self, fault: crate::tests::Fault) {
        self.inner.lock().unwrap().fault = Some(fault);
    }
    #[cfg(test)]
    pub(crate) fn set_exact_signed_journal_boundary(&mut self, phase: Phase, tx: Id) {
        let mut g = self.inner.lock().unwrap();
        assert!(
            g.state.intents.contains(&(phase, tx)) && !g.state.votes.contains_key(&(phase, tx))
        );
        let (family, key) = vote_location(phase, tx);
        let approved = g.store.get(family, &key).unwrap().unwrap();
        assert_eq!(approved, intent_value(&g.state, phase, tx).unwrap());
        // The test computes a size only after a real durable unsigned intent;
        // no signature or mutable signing state escapes this helper.
        let vote = Vote {
            phase,
            tx,
            signer: g.state.signer,
            signature: g.key.sign(&approved[6..]).to_bytes(),
        };
        let event = Event::Signed(vote.encode());
        let mut planned = g.state.clone();
        let (records, _) = planned
            .apply(&self.crypto, &event, g.guard.committed_seq + 1, None, None)
            .unwrap();
        g.resources.max_journal_bytes = g
            .guard
            .projected_len(&records)
            .unwrap()
            .checked_add(journal_halt_headroom(&g.state.ledger).unwrap())
            .unwrap();
        g.resources.check().unwrap();
        self.resources = g.resources;
    }
    /// Pre-NAM runtime consumer boundary; S06-S09 must select current genesis.
    pub fn create(
        _config: WriterConfig,
        _identity: ProvisionedIdentity,
        _genesis: Ledger,
        _profile: ProfileArtifacts<'_>,
    ) -> Result<Self, StoreError> {
        Err(StoreError::Configuration)
    }
    pub fn create_with_limits(
        _config: WriterConfig,
        _identity: ProvisionedIdentity,
        _genesis: Ledger,
        _profile: ProfileArtifacts<'_>,
        _resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        Err(StoreError::Configuration)
    }
    /// The supplied ledger already owns authenticated direct NAM genesis and
    /// pinned verification artifacts; no predecessor cryptographic profile enters.
    pub fn create_nam(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        genesis: Ledger,
    ) -> Result<Self, StoreError> {
        Self::create_nam_with_limits(config, identity, genesis, WriterResourceLimits::default())
    }
    pub fn create_nam_with_limits(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        genesis: Ledger,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        resources.check()?;
        check_journal_configuration(&genesis, resources)?;
        let metrics = Arc::new(PerformanceMetrics::from_env());
        let (database, directory) = normalized_paths(&config)?;
        if database.exists() || directory != identity.directory.canonicalize()? {
            return Err(StoreError::Exists);
        }
        let mut checked_crypto = NativeCrypto::new();
        checked_crypto
            .configure_verification(resources.proof_workers, resources.queued_verifications)?;
        let crypto = Arc::new(checked_crypto);
        let key = load_key(&directory)?;
        let (mut guard, state) =
            Guard::open_checked(&directory.join("cec-continuity.bin"), |guard| {
                guard.require_pristine()?;
                if key.verifying_key().to_bytes() != identity.public_key()
                    || guard.public_key != identity.public_key()
                {
                    return Err(StoreError::Integrity);
                }
                State::new(genesis, guard.public_key, guard.nonce)
            })?;
        let mut initialized = state.clone();
        let (records, _) = initialized.apply(
            &crypto,
            &Event::Initialize(state.initialization.as_ref().clone()),
            1,
            None,
            None,
        )?;
        #[cfg(test)]
        {
            // Compare the complete initial batch before the real durable
            // prepare, with its actual sequence and continuity predecessor.
            let mut reference = state.clone();
            reference.reference_records = true;
            let (reference_records, _) = reference.apply(
                &crypto,
                &Event::Initialize(state.initialization.as_ref().clone()),
                1,
                None,
                None,
            )?;
            assert_record_equivalence(
                records.records(),
                reference_records.records(),
                1,
                guard.committed_hash,
            );
            initialized.assert_derived_indexes();
            reference.assert_derived_indexes();
        }
        if initialized.ledger.descriptor().recovery_enabled()
            && guard.projected_len(&records)?
                > resources
                    .max_journal_bytes
                    .checked_sub(journal_halt_headroom(&initialized.ledger)?)
                    .ok_or(StoreError::Configuration)?
        {
            return Err(StoreError::Busy);
        }
        if initialized.ledger.descriptor().recovery_v2_enabled() {
            let bounds = recovery_bounds(&initialized.ledger, resources)?;
            if guard
                .projected_len(&records)?
                .checked_add(bounds.emergency)
                .and_then(|n| n.checked_add(bounds.finish))
                .is_none_or(|n| n > resources.max_journal_bytes)
            {
                return Err(StoreError::Busy);
            }
        }
        if initialized.ledger.descriptor().financial_handover_enabled()
            && guard
                .projected_len(&records)?
                .checked_add(initialized.financial.credit)
                .is_none_or(|n| n > resources.max_journal_bytes)
        {
            return Err(StoreError::Busy);
        }
        // Bind the key before creating a database. Recovery may finish only this
        // exact interrupted initialization; it cannot reset an already-used key.
        let batch = guard.prepare(&records)?;
        let mut store = Store::create(&database)?;
        store.write_records(batch.records.records(), batch.seq, batch.hash)?;
        guard.commit()?;
        Ok(Self {
            inner: Mutex::new(Inner {
                store,
                guard,
                publications: PublicationIndex::default(),
                key,
                state: initialized,
                metrics: Arc::clone(&metrics),
                failed: false,
                resources,
                #[cfg(test)]
                fault: None,
                #[cfg(test)]
                record_oracle: false,
            }),
            crypto,
            metrics,
            resources,
            nam_s10_optional_height: std::sync::atomic::AtomicU64::new(0),
        })
    }
    pub fn open(
        _config: WriterConfig,
        _genesis: Ledger,
        _profile: ProfileArtifacts<'_>,
    ) -> Result<Self, StoreError> {
        Err(StoreError::Configuration)
    }
    pub fn open_with_limits(
        _config: WriterConfig,
        _genesis: Ledger,
        _profile: ProfileArtifacts<'_>,
        _resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        Err(StoreError::Configuration)
    }
    pub fn open_nam(config: WriterConfig, genesis: Ledger) -> Result<Self, StoreError> {
        Self::open_nam_with_limits(config, genesis, WriterResourceLimits::default())
    }
    pub fn open_nam_with_limits(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        resources.check()?;
        check_journal_configuration(&genesis, resources)?;
        let metrics = Arc::new(PerformanceMetrics::from_env());
        let (database, directory) = normalized_paths(&config)?;
        let mut checked_crypto = NativeCrypto::new();
        checked_crypto
            .configure_verification(resources.proof_workers, resources.queued_verifications)?;
        let crypto = Arc::new(checked_crypto);
        let key = load_key(&directory)?;
        let (mut guard, mut state) =
            Guard::open_checked(&directory.join("cec-continuity.bin"), |guard| {
                if key.verifying_key().to_bytes() != guard.public_key {
                    return Err(StoreError::Integrity);
                }
                let state = State::new(genesis, guard.public_key, guard.nonce)?;
                check_initialization(guard, &state, &crypto)?;
                Ok(state)
            })?;
        let mut store = if database.exists() {
            Store::open_existing(&database)?
        } else {
            if guard.committed_seq != 0 {
                return Err(StoreError::HistoryUnavailable);
            }
            let pending = guard
                .pending
                .as_ref()
                .ok_or(StoreError::HistoryUnavailable)?;
            if !matches!(batch_event(pending)?,Event::Initialize(ref b) if b==state.initialization.as_ref())
            {
                return Err(StoreError::HistoryUnavailable);
            }
            Store::create(&database)?
        };
        recover(&mut store, &mut guard)?;
        let mut publications = PublicationIndex::default();
        for (index, batch) in guard.batches.iter().enumerate() {
            let event = batch_event(batch)?;
            let (records, _) = state.apply(&crypto, &event, batch.seq, None, None)?;
            if records.records() != batch.records.records() {
                return Err(StoreError::Integrity);
            }
            publications.insert(index, batch, &event)?;
        }
        if state.ledger.descriptor().recovery_enabled()
            && guard
                .len()?
                .checked_add(journal_halt_headroom(&state.ledger)?)
                .is_none_or(|length| length >= resources.max_journal_bytes)
        {
            // Refuse before exposing a writer that could authenticate receipt
            // evidence without enough reserved space to retain its halt.
            return Err(StoreError::SigningHalted);
        }
        if state.ledger.descriptor().recovery_v2_enabled() {
            let bounds = recovery_bounds(&state.ledger, resources)?;
            let credits = state
                .recovery_credits
                .values()
                .try_fold(0u64, |n, credit| {
                    n.checked_add(*credit).ok_or(StoreError::Limit)
                })?;
            if state.recovery_credits.len() > bounds.slots
                || guard
                    .len()?
                    .checked_add(credits)
                    .and_then(|n| n.checked_add(bounds.emergency))
                    .is_none_or(|n| n > resources.max_journal_bytes)
            {
                return Err(StoreError::Busy);
            }
        }
        if state.ledger.descriptor().financial_handover_enabled()
            && guard
                .len()?
                .checked_add(state.financial.credit)
                .is_none_or(|n| n > resources.max_journal_bytes)
        {
            return Err(StoreError::Busy);
        }
        Ok(Self {
            inner: Mutex::new(Inner {
                store,
                guard,
                publications,
                key,
                state,
                metrics: Arc::clone(&metrics),
                failed: false,
                resources,
                #[cfg(test)]
                fault: None,
                #[cfg(test)]
                record_oracle: false,
            }),
            crypto,
            metrics,
            resources,
            nam_s10_optional_height: std::sync::atomic::AtomicU64::new(0),
        })
    }
    fn lock(&self) -> Result<WriterGuard<'_>, StoreError> {
        let wait = self.metrics.span(Timing::LockWait);
        let inner = self.inner.lock().map_err(|_| StoreError::SigningHalted)?;
        drop(wait);
        Ok(WriterGuard {
            _hold: self.metrics.span(Timing::LockHold),
            inner,
        })
    }
    pub fn performance_metrics(&self) -> serde_json::Value {
        self.metrics.as_json()
    }
    pub fn snapshot(&self) -> Result<Ledger, StoreError> {
        self.metrics.increment(Counter::SnapshotCalls);
        Ok(self.lock()?.state.ledger.as_ref().clone())
    }
    pub fn nam_s10_fee_window(&self) -> Result<u64, StoreError> {
        let g = self.lock()?;
        if !g.state.ledger.descriptor().nam_s10_local() {
            return Err(StoreError::FastPathDisabled);
        }
        let next = g
            .state
            .ledger
            .height()
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let selected = self
            .nam_s10_optional_height
            .load(std::sync::atomic::Ordering::Acquire);
        Ok(if selected == next { selected } else { 0 })
    }
    /// Explicit owner-controlled OPTIONAL proposal opportunity. Mandatory
    /// completion and consensus validity never consult this local gate.
    pub fn set_nam_s10_fee_window(&self, height: Option<u64>) -> Result<(), StoreError> {
        let g = self.lock()?;
        if !g.state.ledger.descriptor().nam_s10_local() {
            return Err(StoreError::FastPathDisabled);
        }
        if height.is_some_and(|h| g.state.ledger.height().checked_add(1) != Some(h)) {
            return Err(StoreError::Configuration);
        }
        self.nam_s10_optional_height
            .store(height.unwrap_or(0), std::sync::atomic::Ordering::Release);
        Ok(())
    }
    /// Closing H cannot erase a concurrently authorized H+1 opportunity.
    pub fn close_nam_s10_fee_window(&self, height: u64) -> Result<(), StoreError> {
        if !self.lock()?.state.ledger.descriptor().nam_s10_local() {
            return Err(StoreError::FastPathDisabled);
        }
        let _ = self.nam_s10_optional_height.compare_exchange(
            height,
            0,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
        Ok(())
    }
    pub fn crypto(&self) -> Arc<NativeCrypto> {
        Arc::clone(&self.crypto)
    }
    pub fn signer_index(&self) -> Result<u32, StoreError> {
        Ok(self.lock()?.state.signer)
    }
    pub fn public_key(&self) -> Result<Id, StoreError> {
        Ok(self.lock()?.guard.public_key)
    }
    /// Explicit full-history export. Live membership checks use the committed
    /// ledger index instead of materializing this vector.
    pub fn accepted_roots(&self) -> Result<Vec<Id>, StoreError> {
        Ok(self.lock()?.state.ledger.accepted_roots().to_vec())
    }
    /// One coherent committed-state observation for bounded operational
    /// synchronization. Copies at most32 membership bits, not the complete
    /// ledger/root history; no local reserve or staged checkpoint is consulted.
    pub fn committed_anchor_membership(
        &self,
        roots: &[Id],
    ) -> Result<(CommittedHead, Vec<bool>), StoreError> {
        if roots.len() > 32 {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        let ledger = &g.state.ledger;
        Ok((
            CommittedHead {
                height: ledger.height(),
                state_hash: ledger.state_hash(),
                root: ledger.root(),
                tree_size: ledger.tree_size(),
                history: ledger.history(),
            },
            roots
                .iter()
                .map(|root| ledger.accepted_roots().contains(root))
                .collect(),
        ))
    }
    pub fn committed_head(&self) -> Result<CommittedHead, StoreError> {
        let g = self.lock()?;
        let l = &g.state.ledger;
        Ok(CommittedHead {
            height: l.height(),
            state_hash: l.state_hash(),
            root: l.root(),
            tree_size: l.tree_size(),
            history: l.history(),
        })
    }
    pub fn status(&self) -> Result<WriterStatus, StoreError> {
        let g = self.lock()?;
        self.status_locked(&g)
    }
    fn status_locked(&self, g: &Inner) -> Result<WriterStatus, StoreError> {
        let stats = self.crypto.verification_stats();
        let (active_verifications, queued_verifications) = (stats.active, stats.queued);
        Ok(WriterStatus {
            reserve_count: g.state.local.reserve_count(),
            recovery_count: if g.state.ledger.descriptor().recovery_v2_enabled() {
                u64::try_from(g.state.ledger.recovery_controls().len())
                    .map_err(|_| StoreError::Limit)?
            } else {
                g.state.local.recovery_count()
            },
            recovery_budget: if g.state.ledger.descriptor().recovery_enabled() {
                MAX_RECOVERY_INTENTS
            } else if g.state.ledger.descriptor().recovery_v2_enabled() {
                recovery_bounds(&g.state.ledger, g.resources)?.slots as u64
            } else {
                0
            },
            reserve_budget: g.state.local.budget(),
            signing_halted: g.failed || g.state.integrity_halt || g.state.local.halted(),
            durable_sequence: g.guard.committed_seq,
            resources: self.resources,
            active_verifications,
            queued_verifications,
        })
    }
    /// Read-only O(1) local counters. Reconciliation errors affect availability,
    /// never signing authority, persistence, or the node's readiness decision.
    pub fn health_snapshot(&self) -> Result<WriterHealthSnapshot, StoreError> {
        let g = self.lock()?;
        let status = self.status_locked(&g)?;
        let ledger = &g.state.ledger;
        let payment_backlog = if status.signing_halted {
            PaymentBacklogSnapshot::unavailable(PaymentBacklogUnavailable::SigningHalted)
        } else if ledger.descriptor().mode() != Mode::Cec {
            PaymentBacklogSnapshot::not_applicable()
        } else {
            g.store.aggregate_payment_backlog()
        };
        Ok(WriterHealthSnapshot {
            head: CommittedHead {
                height: ledger.height(),
                state_hash: ledger.state_hash(),
                root: ledger.root(),
                tree_size: ledger.tree_size(),
                history: ledger.history(),
            },
            status,
            payment_backlog,
        })
    }
    /// Read-only, bounded storage accounting under the ordinary writer lock.
    /// Background RocksDB work continues, so the bracket is not an atomic
    /// cross-counter snapshot. This never flushes, compacts or resets counters.
    pub fn storage_metrics(&self) -> Result<StorageMetricsSnapshot, StoreError> {
        self.lock()?.store.storage_metrics()
    }
    /// Offline evaluation does not authorize reservation, signing or relaying.
    fn require_network_admission(&self) -> Result<(), StoreError> {
        let g = self.lock()?;
        if !g.state.ledger.descriptor().network_admission_allowed()
            && !g.state.ledger.descriptor().financial_handover_enabled()
        {
            return Err(StoreError::FastPathDisabled);
        }
        Ok(())
    }
    fn prevalidate(&self, event: &Event) -> Result<Validated, StoreError> {
        let snapshot = self.snapshot()?;
        Validated::admission(&snapshot, &self.crypto, event)
    }
    fn check_request_size(&self, payment: usize, extra: usize) -> Result<(), StoreError> {
        let g = self.lock()?;
        let limits = g.state.ledger.descriptor().limits();
        if payment > limits.max_transaction_bytes || extra > limits.max_frame_bytes {
            return Err(StoreError::Limit);
        }
        Ok(())
    }
    pub fn reserve(&self, payment: &[u8]) -> Result<VoteOutcome, StoreError> {
        self.require_network_admission()?;
        self.check_request_size(payment.len(), 0)?;
        {
            let g = self.lock()?;
            let tx = g.state.ledger.descriptor().payment_id(payment)?;
            if !g.state.intents.contains(&(Phase::Reserve, tx)) {
                g.check_new_intent()?;
            }
        }
        let event = Event::Reserve(payment.to_vec());
        let validated = self.prevalidate(&event)?;
        self.finish_reserve(validated)
    }
    fn finish_reserve(&self, validated: Validated) -> Result<VoteOutcome, StoreError> {
        let event = validated.event.clone();
        if !matches!(event, Event::Reserve(_)) {
            return Err(StoreError::Integrity);
        }
        let p = validated.payment.as_ref().ok_or(StoreError::Integrity)?;
        let tx = *p.tx_id();
        let mut g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        g.state.require_fast_path()?;
        let mut planned = g.state.local.clone();
        let outcome = planned.reserve(&facts(p))?;
        if outcome == Outcome::AlreadyCheckpointed {
            return Ok(VoteOutcome::AlreadyCheckpointed);
        }
        if !g.state.intents.contains(&(Phase::Reserve, tx)) {
            g.persist(&self.crypto, event, Some(&validated))?;
        }
        g.sign(&self.crypto, Phase::Reserve, tx)
    }
    pub fn publish(&self, payment: &[u8], rc: &[u8]) -> Result<VoteOutcome, StoreError> {
        self.require_network_admission()?;
        self.check_request_size(payment.len(), rc.len())?;
        let event = Event::Publish {
            payment: payment.to_vec(),
            rc: rc.to_vec(),
        };
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        validated.check_current(&g.state.ledger, &event)?;
        g.state.require_fast_path()?;
        let payment = validated.payment.as_ref().ok_or(StoreError::Integrity)?;
        let reserve = validated.reserve.as_ref().ok_or(StoreError::Integrity)?;
        let tx = *payment.tx_id();
        let mut planned = g.state.local.clone();
        let planned_outcome = planned.publish(&facts(payment), reserve)?;
        if planned_outcome == Outcome::ExistingIntent
            && planned == g.state.local
            && g.completed_publication(&event, tx)?
        {
            // Retain sign's recovery fences, current delivered flag and return
            // boundary. No new intent, signature, outbox or event is generated.
            return g.sign(&self.crypto, Phase::Publish, tx);
        }
        let result = g
            .persist(&self.crypto, event, Some(&validated))?
            .ok_or(StoreError::Integrity)?;
        match result {
            Outcome::SafetyHalt => Ok(VoteOutcome::SafetyHalt),
            Outcome::AlreadyCheckpointed => Ok(VoteOutcome::AlreadyCheckpointed),
            Outcome::NewIntent | Outcome::ExistingIntent => g.sign(
                &self.crypto,
                Phase::Publish,
                *validated
                    .payment
                    .as_ref()
                    .ok_or(StoreError::Integrity)?
                    .tx_id(),
            ),
        }
    }
    pub fn learn_fee_group(&self, raw: &[u8]) -> Result<(), StoreError> {
        self.require_network_admission()?;
        let event = Event::FeeGroup(raw.to_vec());
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        let target = validated
            .group
            .as_ref()
            .and_then(|(entry, _)| entry.payments().first())
            .ok_or(StoreError::Integrity)?;
        let mut key = b"nam/fee-group/".to_vec();
        key.extend(target.tx_id());
        if g.store.get("meta", &key)?.as_deref() == Some(raw) {
            return Ok(());
        }
        g.persist(&self.crypto, event, Some(&validated))?;
        Ok(())
    }
    /// Independently funded conditional offer. Every dependency, slot and input
    /// guard is durably approved before the existing signer emits its vote.
    pub fn conditional_publish(
        &self,
        target: &[u8],
        payment: &[u8],
        reserve: &[u8],
        binding: cec_core::conditional::ConditionalBinding,
    ) -> Result<VoteOutcome, StoreError> {
        let statement = binding.statement_id()?;
        let authority = {
            let g = self.lock()?;
            match g
                .state
                .local
                .signing_authority(Phase::ConditionalPublish, statement)
            {
                Ok(Some(original)) if Some(original) != g.state.local.authority_tag() => {
                    g.state.local.authority_tag()
                }
                _ => None,
            }
        };
        self.conditional_publish_selected(target, payment, reserve, binding, authority)
    }
    pub fn continue_conditional_publish(
        &self,
        target: &[u8],
        payment: &[u8],
        reserve: &[u8],
        binding: cec_core::conditional::ConditionalBinding,
    ) -> Result<VoteOutcome, StoreError> {
        let authority = self
            .lock()?
            .state
            .local
            .authority_tag()
            .ok_or(StoreError::Configuration)?;
        self.conditional_publish_selected(target, payment, reserve, binding, Some(authority))
    }
    fn conditional_publish_selected(
        &self,
        target: &[u8],
        payment: &[u8],
        reserve: &[u8],
        binding: cec_core::conditional::ConditionalBinding,
        authority: Option<AuthorityTag>,
    ) -> Result<VoteOutcome, StoreError> {
        self.require_network_admission()?;
        self.check_request_size(target.len(), reserve.len())?;
        self.check_request_size(payment.len(), reserve.len())?;
        let event = Event::ConditionalPublish {
            target: target.to_vec(),
            payment: payment.to_vec(),
            rc: reserve.to_vec(),
            binding,
            authority,
        };
        let validated = self.prevalidate(&event)?;
        let statement = binding.statement_id()?;
        let mut g = self.lock()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        validated.check_current(&g.state.ledger, &event)?;
        let known = match authority {
            None => g
                .state
                .intents
                .contains(&(Phase::ConditionalPublish, statement)),
            Some(tag) => g.state.financial.continuations.contains(&(
                Phase::ConditionalPublish,
                statement,
                tag,
            )),
        };
        if !known {
            g.check_new_intent()?;
            let outcome = g
                .persist(&self.crypto, event, Some(&validated))?
                .ok_or(StoreError::Integrity)?;
            if outcome == Outcome::AlreadyCheckpointed {
                return Ok(VoteOutcome::AlreadyCheckpointed);
            }
            if outcome == Outcome::SafetyHalt {
                return Ok(VoteOutcome::SafetyHalt);
            }
        }
        match authority {
            None => g.sign(&self.crypto, Phase::ConditionalPublish, statement),
            Some(tag) => {
                g.sign_continuation(&self.crypto, Phase::ConditionalPublish, statement, tag)
            }
        }
    }
    /// Genuine owner-authorized recovery: durable atomic fences and exact
    /// unsigned intent precede signing, using the ordinary continuity guard.
    pub fn recover(&self, payment: &[u8]) -> Result<VoteOutcome, StoreError> {
        self.require_network_admission()?;
        self.check_request_size(payment.len(), 0)?;
        let event = Event::Recover(payment.to_vec());
        let validated = self.prevalidate(&event)?;
        let tx = *validated
            .payment
            .as_ref()
            .ok_or(StoreError::Integrity)?
            .tx_id();
        let mut g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        g.state.require_fast_path()?;
        let mut planned = g.state.local.clone();
        let result = planned.recover(&facts(
            validated.payment.as_ref().ok_or(StoreError::Integrity)?,
        ))?;
        if result == Outcome::AlreadyCheckpointed {
            return Ok(VoteOutcome::AlreadyCheckpointed);
        }
        // Completed exact retries retain the same signature without appending
        // another journal record. An unsigned retry follows the full boundary.
        if !g.state.votes.contains_key(&(Phase::Recover, tx)) {
            g.persist(&self.crypto, event, Some(&validated))?;
        }
        match result {
            Outcome::SafetyHalt => Ok(VoteOutcome::SafetyHalt),
            Outcome::AlreadyCheckpointed => Ok(VoteOutcome::AlreadyCheckpointed),
            Outcome::NewIntent | Outcome::ExistingIntent => {
                g.sign(&self.crypto, Phase::Recover, tx)
            }
        }
    }
    pub fn learn_receipt(&self, receipt: &[u8]) -> Result<(), StoreError> {
        {
            let g = self.lock()?;
            if g.state.recovery_enabled()
                && (g.failed || g.state.integrity_halt || g.state.local.halted())
            {
                return Err(StoreError::SigningHalted);
            }
        }
        self.check_request_size(0, receipt.len())?;
        let event = Event::Receipt(receipt.to_vec());
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        if g.state.recovery_enabled() {
            let tx = *validated
                .payment
                .as_ref()
                .ok_or(StoreError::Integrity)?
                .tx_id();
            if g.store
                .get("receipts", &keyed_variant(tx, receipt))?
                .is_some()
            {
                return Ok(());
            }
        }
        g.persist(&self.crypto, event, Some(&validated))?;
        Ok(())
    }
    pub fn pending_votes(&self) -> Result<Vec<PendingVote>, StoreError> {
        let g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        let mut votes = g
            .state
            .pending_outbox
            .iter()
            .filter_map(|id| {
                g.state
                    .outbox
                    .get(id)
                    .filter(|v| {
                        g.state.current_intent(v.vote.phase, v.vote.tx)
                            && g.state.vote_permitted(v.vote.phase, v.vote.tx)
                    })
                    .cloned()
            })
            .collect::<Vec<_>>();
        votes.extend(g.state.financial_pending_votes());
        Ok(votes)
    }
    /// Recover durable unsigned intents after a crash. Each returned vote has
    /// itself passed the complete WAL+sync+external-commit path.
    pub fn resume_pending_votes(&self) -> Result<Vec<PendingVote>, StoreError> {
        self.require_network_admission()?;
        let mut g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        let todo = g.state.unsigned_intents.iter().copied().collect::<Vec<_>>();
        for (phase, tx) in todo {
            if g.state.current_intent(phase, tx) {
                g.sign(&self.crypto, phase, tx)?;
            }
        }
        let continuation = g
            .state
            .financial
            .continuations
            .iter()
            .filter(|key| {
                !g.state.financial.votes.contains_key(key)
                    && g.state.local.continuation_permitted(key.0, key.1, key.2)
            })
            .copied()
            .collect::<Vec<_>>();
        for (phase, tx, tag) in continuation {
            g.sign_continuation(&self.crypto, phase, tx, tag)?;
        }
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        let mut votes = g
            .state
            .pending_outbox
            .iter()
            .filter_map(|id| {
                g.state
                    .outbox
                    .get(id)
                    .filter(|v| {
                        g.state.current_intent(v.vote.phase, v.vote.tx)
                            && g.state.vote_permitted(v.vote.phase, v.vote.tx)
                    })
                    .cloned()
            })
            .collect::<Vec<_>>();
        votes.extend(g.state.financial_pending_votes());
        Ok(votes)
    }
    pub fn mark_delivered(&self, id: u64) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        if g.state
            .outbox
            .get(&id)
            .ok_or(StoreError::NotFound)?
            .delivered
        {
            return Ok(());
        }
        g.persist(&self.crypto, Event::Delivered(id), None)?;
        Ok(())
    }
    pub fn stage_checkpoint(
        &self,
        prepared: PreparedCheckpoint,
        engine_block_hash: Id,
    ) -> Result<CheckpointRecord, StoreError> {
        if engine_block_hash == [0; 32]
            || prepared.block_context().engine_hash != Some(engine_block_hash)
        {
            return Err(StoreError::Configuration);
        }
        self.metrics.increment(Counter::StageCalls);
        if prepared.staking().is_some() && !prepared.native_authenticated() {
            return Err(StoreError::Configuration);
        }
        let proposed = record_for(&prepared, engine_block_hash)?;
        let mut g = self.lock()?;
        if let Some(old) = g.state.checkpoints.get(&proposed.height).cloned() {
            let mut compare = old.as_ref().clone();
            compare.committed = false;
            if compare == proposed {
                return Ok(old.as_ref().clone());
            }
            g.replay_halt(&self.crypto, stage_event(&proposed).encode()?)?;
            unreachable!();
        }
        if prepared.context() != g.state.ledger.context()
            || prepared.previous_hash() != g.state.ledger.state_hash()
        {
            return Err(StoreError::Configuration);
        }
        let event = stage_event(&proposed);
        let validated = Validated::checkpoint(event.clone(), prepared);
        g.persist(&self.crypto, event, Some(&validated))?;
        Ok(proposed)
    }
    pub fn prepare_checkpoint(
        &self,
        height: u64,
        entries: &[Vec<u8>],
        engine_block_hash: Id,
    ) -> Result<CheckpointRecord, StoreError> {
        self.prepare_checkpoint_with_context(
            BlockContext {
                engine_hash: None,
                height,
                time: None,
            },
            entries,
            engine_block_hash,
        )
    }
    /// The timestamp is supplied only by the consensus execution boundary.
    /// Repeated finalization must match time, entries and native block identity.
    pub fn prepare_checkpoint_with_context(
        &self,
        context: BlockContext,
        entries: &[Vec<u8>],
        engine_block_hash: Id,
    ) -> Result<CheckpointRecord, StoreError> {
        self.prepare_checkpoint_selected(context, entries, engine_block_hash, None)
    }
    /// Complete authenticated native context is required for every DPoS block,
    /// including empty blocks and exact repeated FinalizeBlock callbacks.
    pub fn prepare_checkpoint_with_native_context(
        &self,
        context: BlockContext,
        entries: &[Vec<u8>],
        engine_block_hash: Id,
        native_input: &cec_ledger::NativeBlockInput,
    ) -> Result<CheckpointRecord, StoreError> {
        self.prepare_checkpoint_selected(context, entries, engine_block_hash, Some(native_input))
    }
    fn prepare_checkpoint_selected(
        &self,
        mut context: BlockContext,
        entries: &[Vec<u8>],
        engine_block_hash: Id,
        native_input: Option<&cec_ledger::NativeBlockInput>,
    ) -> Result<CheckpointRecord, StoreError> {
        if engine_block_hash == [0; 32]
            || context
                .engine_hash
                .is_some_and(|hash| hash != engine_block_hash)
        {
            return Err(StoreError::Configuration);
        }
        context.engine_hash = Some(engine_block_hash);
        let snapshot = self.snapshot()?;
        if snapshot.staking().is_some() != native_input.is_some() {
            return Err(StoreError::Configuration);
        }
        if !snapshot.descriptor().swaps_enabled() && snapshot.staking().is_none() {
            context.time = None;
        } else {
            context.time.ok_or(StoreError::Configuration)?.validate()?;
        }
        let height = context.height;
        if let Some(old) = self.checkpoint_record(height)? {
            if old.time == context.time
                && old.entries == entries
                && old.engine_block_hash == engine_block_hash
                && old.native_input.as_ref() == native_input
            {
                return Ok(old);
            }
            let mut evidence = height.to_le_bytes().to_vec();
            evidence.extend(engine_block_hash);
            if let Some(time) = context.time {
                evidence.extend(time.seconds.to_le_bytes());
                evidence.extend(time.nanos.to_le_bytes());
            }
            if let Some(input) = native_input {
                codec::bytes(&mut evidence, &input.encode()?)?;
            }
            for e in entries {
                codec::bytes(&mut evidence, e)?;
            }
            self.lock()?.replay_halt(&self.crypto, evidence)?;
            unreachable!();
        }
        let prepared = match native_input {
            Some(input) => {
                snapshot.prepare_with_native_context(&self.crypto, context, entries, input)?
            }
            None => snapshot.prepare_with_context(&self.crypto, context, entries)?,
        };
        self.stage_checkpoint(prepared, engine_block_hash)
    }
    pub fn commit_checkpoint(
        &self,
        height: u64,
        input_hash: Id,
    ) -> Result<CommittedHead, StoreError> {
        self.metrics.increment(Counter::CommitCalls);
        let mut g = self.lock()?;
        let old = g
            .state
            .checkpoints
            .get(&height)
            .ok_or(StoreError::NotFound)?
            .clone();
        if old.input_hash != input_hash {
            let mut b = height.to_le_bytes().to_vec();
            b.extend(input_hash);
            g.replay_halt(&self.crypto, b)?;
            unreachable!();
        }
        if !old.committed {
            g.persist(&self.crypto, Event::Activate { height, input_hash }, None)?;
        }
        #[cfg(test)]
        g.hit(crate::tests::Point::BeforeCheckpointReturn)?;
        Ok(CommittedHead {
            height: old.height,
            state_hash: old.state_hash,
            root: old.root,
            tree_size: old.tree_size,
            history: old.history,
        })
    }
    pub fn checkpoint_record(&self, height: u64) -> Result<Option<CheckpointRecord>, StoreError> {
        Ok(self
            .lock()?
            .state
            .checkpoints
            .get(&height)
            .map(|record| record.as_ref().clone()))
    }
    /// Bounded read of immutable persisted artifacts; no mutable handle escapes.
    pub fn artifact(&self, family: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        if !matches!(
            family,
            "fee_group"
                | "fee_contribution"
                | "tx"
                | "reserve_history"
                | "reserve_votes"
                | "rc"
                | "publish_votes"
                | "receipts"
                | "evidence"
                | "checkpoint_spends"
                | "checkpoint_tx"
                | "commitments"
                | "checkpoint_blocks"
        ) || key.len() > 128
        {
            return Err(StoreError::Configuration);
        }
        let g = self.lock()?;
        if matches!(family, "fee_group" | "fee_contribution") {
            if key.len() != 32 {
                return Err(StoreError::Configuration);
            }
            let mut selected = if family == "fee_group" {
                b"nam/fee-group/".to_vec()
            } else {
                b"nam/fee-contribution/".to_vec()
            };
            selected.extend(key);
            return g.store.get("meta", &selected);
        }
        if !g.state.ledger.descriptor().network_admission_allowed()
            && matches!(
                family,
                "reserve_history" | "reserve_votes" | "publish_votes" | "evidence"
            )
        {
            return Err(StoreError::FastPathDisabled);
        }
        if g.failed && matches!(family, "reserve_votes" | "publish_votes") {
            return Err(StoreError::SigningHalted);
        }
        if matches!(family, "reserve_votes" | "publish_votes") {
            let tx: Id = key.try_into().map_err(|_| StoreError::Configuration)?;
            let phase = if family == "reserve_votes" {
                Phase::Reserve
            } else {
                Phase::Publish
            };
            if (g.state.ledger.descriptor().recovery_v2_enabled()
                || g.state.ledger.descriptor().financial_handover_enabled())
                && (!g.state.vote_permitted(phase, tx) || !g.state.current_intent(phase, tx))
            {
                return Err(StoreError::SigningHalted);
            }
        }
        g.store.get(family, key)
    }
    /// Retrieve at most 64 retained variants by transaction identity. Votes are
    /// returned only after their complete signature/outbox durable transition.
    pub fn artifacts(
        &self,
        kind: ArtifactKind,
        tx: Id,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        if limit == 0 || limit > 64 {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if !g.state.ledger.descriptor().network_admission_allowed()
            && matches!(
                kind,
                ArtifactKind::ReserveVote | ArtifactKind::PublishVote | ArtifactKind::RecoverVote
            )
        {
            return Err(StoreError::FastPathDisabled);
        }
        if kind == ArtifactKind::RecoverVote {
            return Err(StoreError::FastPathDisabled);
        }
        if g.failed
            && matches!(
                kind,
                ArtifactKind::ReserveVote | ArtifactKind::PublishVote | ArtifactKind::RecoverVote
            )
        {
            return Err(StoreError::SigningHalted);
        }
        match kind {
            ArtifactKind::Payment => Ok(g.store.get("tx", &tx)?.into_iter().collect()),
            ArtifactKind::ReserveVote | ArtifactKind::PublishVote | ArtifactKind::RecoverVote => {
                let phase = if kind == ArtifactKind::ReserveVote {
                    Phase::Reserve
                } else if kind == ArtifactKind::PublishVote {
                    Phase::Publish
                } else {
                    Phase::Recover
                };
                if (g.state.ledger.descriptor().recovery_v2_enabled()
                    || g.state.ledger.descriptor().financial_handover_enabled())
                    && (!g.state.vote_permitted(phase, tx) || !g.state.current_intent(phase, tx))
                {
                    return Err(StoreError::SigningHalted);
                }
                Ok(g.state
                    .votes
                    .get(&(phase, tx))
                    .map(|v| v.vote.encode())
                    .into_iter()
                    .collect())
            }
            ArtifactKind::ReservationCertificate => g.store.variants("rc", &tx, limit),
            ArtifactKind::Receipt => g.store.variants("receipts", &tx, limit),
        }
    }
    /// The committed Seal is applied before this operation. Admission reserves
    /// completion storage before persisting an unsigned complete report intent;
    /// then its independent signed transition is synced before returning bytes.
    /// Exact retries keep the original signed snapshot, including historical
    /// candidates which a later authenticated commit may have invalidated.
    pub fn recovery_report(&self, seal_id: Id) -> Result<RecoveryReportArtifact, StoreError> {
        let mut g = self.lock()?;
        g.state.require_fast_path()?;
        if g.state.ledger.staking().is_some() {
            return Err(StoreError::FastPathDisabled);
        }
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        if !g.state.ledger.descriptor().recovery_v2_enabled() {
            return Err(StoreError::Configuration);
        }
        let (scope, height, resolved) = g.state.report_scope(&seal_id)?;
        // A crash can retain an unsigned intent while other intact validators
        // complete this Seal. Activation retires its execution/storage credit;
        // never sign that obsolete intent after the committed decision. Exact
        // already-signed snapshots remain immutable historical retry evidence.
        if resolved && !g.state.reports.contains_key(&seal_id) {
            return Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed));
        }
        if !g.state.report_intents.contains_key(&seal_id) {
            if resolved {
                return Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed));
            }
            let slots = recovery_bounds(&g.state.ledger, g.resources)?.slots;
            if !g.state.report_admission_permitted(seal_id, slots) {
                g.persist(&self.crypto, Event::ResourceRefusal(seal_id), None)?;
                return Err(StoreError::Busy);
            }
            let candidates = match g.state.report_candidates(&scope) {
                Ok(candidates) => candidates,
                Err(error) => {
                    g.persist(
                        &self.crypto,
                        Event::Halt {
                            reason: 3,
                            evidence: seal_id.to_vec(),
                        },
                        None,
                    )?;
                    return Err(error);
                }
            };
            let report = Report {
                context: g.state.ledger.context(),
                seal_id,
                seal_height: height,
                scope,
                signer: g.state.signer,
                candidates: candidates.iter().map(|c| c.id).collect(),
                signature: [0; 64],
            };
            g.persist(&self.crypto, Event::ReportIntent(report.encode()?), None)?;
        }
        if !g.state.reports.contains_key(&seal_id) {
            let expected = g
                .state
                .report_intents
                .get(&seal_id)
                .ok_or(StoreError::HistoryUnavailable)?
                .clone();
            let approved = (|| {
                let raw = g
                    .store
                    .get("meta", &report_key(seal_id, false))?
                    .ok_or(StoreError::HistoryUnavailable)?;
                let report = Report::decode(&raw, &g.state.ledger.context())
                    .map_err(|_| StoreError::HistoryUnavailable)?;
                if report != expected {
                    return Err(StoreError::HistoryUnavailable);
                }
                Ok(report)
            })();
            let mut report = match approved {
                Ok(report) => report,
                Err(error) => {
                    // Fixed evidence identifies the affected public work without
                    // copying unrestricted private bytes into diagnostics.
                    if g.persist(
                        &self.crypto,
                        Event::Halt {
                            reason: 4,
                            evidence: seal_id.to_vec(),
                        },
                        None,
                    )
                    .is_err()
                    {
                        g.failed = true;
                    }
                    return Err(error);
                }
            };
            #[cfg(test)]
            g.hit(crate::tests::Point::BeforeSign)?;
            report.signature = g.key.sign(&report.statement()?).to_bytes();
            #[cfg(test)]
            g.hit(crate::tests::Point::AfterSign)?;
            g.persist(&self.crypto, Event::ReportSigned(report.encode()?), None)?;
        }
        let report = g
            .state
            .reports
            .get(&seal_id)
            .ok_or(StoreError::HistoryUnavailable)?
            .clone();
        let candidates = report
            .candidates
            .iter()
            .map(|id| {
                g.state
                    .ordinary_candidates
                    .get(id)
                    .map(|c| c.candidate.clone())
                    .ok_or(StoreError::HistoryUnavailable)
            })
            .collect::<Result<Vec<_>, _>>()?;
        #[cfg(test)]
        g.hit(crate::tests::Point::BeforeReturn)?;
        Ok(RecoveryReportArtifact { report, candidates })
    }
    /// Typed swap report entry point; shares the durable intent/signature path
    /// with recovery reports while requiring an actual committed swap seal.
    pub fn swap_report(&self, seal_id: Id) -> Result<RecoveryReportArtifact, StoreError> {
        {
            let g = self.lock()?;
            if !g.state.ledger.descriptor().swaps_enabled()
                || !g.state.ledger.swap_records().contains_key(&seal_id)
            {
                return Err(StoreError::Configuration);
            }
        }
        self.recovery_report(seal_id)
    }
    /// Bounded committed swap funding discovery. Terminal and already funded
    /// records advance the cursor; neither are returned as unresolved seals.
    pub fn pending_swap_work(
        &self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<PendingSwapWorkPage, StoreError> {
        use std::ops::Bound::{Excluded, Unbounded};
        if !(1..=64).contains(&limit) {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if !g.state.ledger.descriptor().swaps_enabled() {
            return Err(StoreError::Configuration);
        }
        let mut swaps = g
            .state
            .ledger
            .swap_records()
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .peekable();
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let mut last = after;
        for _ in 0..limit {
            let Some((id, swap)) = swaps.next() else {
                return Ok(PendingSwapWorkPage {
                    entries,
                    next: None,
                });
            };
            if swap.status != cec_ledger::SwapStatus::Sealed {
                last = Some(*id);
                continue;
            }
            let size = swap.lock.len().checked_add(144).ok_or(StoreError::Limit)?;
            let total = bytes.checked_add(size).ok_or(StoreError::Limit)?;
            if total > g.state.ledger.descriptor().limits().max_checkpoint_bytes {
                if entries.is_empty() {
                    return Err(StoreError::Limit);
                }
                return Ok(PendingSwapWorkPage {
                    entries,
                    next: last,
                });
            }
            bytes = total;
            entries.push(SwapWorkArtifact {
                seal_id: *id,
                lock_id: swap.lock_id,
                lock: swap.lock.clone(),
                scope: swap.scope.to_vec(),
                first_height: swap.first_height,
            });
            last = Some(*id);
        }
        Ok(PendingSwapWorkPage {
            entries,
            next: if swaps.peek().is_some() { last } else { None },
        })
    }
    /// Fair public-work discovery is independent of private report admission.
    /// Full scheduler slots never remove or hide a valid committed Seal.
    pub fn pending_recovery_work(
        &self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<PendingRecoveryWorkPage, StoreError> {
        use std::ops::Bound::{Excluded, Unbounded};
        if !(1..=64).contains(&limit) {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if !g.state.ledger.descriptor().recovery_v2_enabled() {
            return Err(StoreError::Configuration);
        }
        let mut seals = g
            .state
            .ledger
            .recovery_seals()
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .peekable();
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let mut last = after;
        for _ in 0..limit {
            let Some((id, seal)) = seals.next() else {
                return Ok(PendingRecoveryWorkPage {
                    entries,
                    next: None,
                });
            };
            if seal.resolve_applied() {
                last = Some(*id);
                continue;
            }
            let size = seal
                .payment()
                .len()
                .checked_add(112)
                .ok_or(StoreError::Limit)?;
            let total = bytes.checked_add(size).ok_or(StoreError::Limit)?;
            if total > g.state.ledger.descriptor().limits().max_checkpoint_bytes {
                if entries.is_empty() {
                    return Err(StoreError::Limit);
                }
                return Ok(PendingRecoveryWorkPage {
                    entries,
                    next: last,
                });
            }
            bytes = total;
            entries.push(RecoveryWorkArtifact {
                seal_id: *id,
                payment: seal.payment().to_vec(),
                scope: seal.scope().to_vec(),
                first_height: seal.first_height(),
            });
            last = Some(*id);
        }
        Ok(PendingRecoveryWorkPage {
            entries,
            next: if seals.peek().is_some() { last } else { None },
        })
    }
    /// At most 64 distinct IDs and 16 MiB per page; exact receipt variants are
    /// framed as ABCI entries. Applied IDs advance the cursor without output.
    pub fn pending_checkpoint_entries(
        &self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<PendingCheckpointPage, StoreError> {
        self.require_network_admission()?;
        if !(1..=64).contains(&limit) {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        if g.state.ledger.descriptor().mode() != Mode::Cec {
            return Err(StoreError::FastPathDisabled);
        }
        let (rows, next) = g.store.receipt_page(after, limit)?;
        let mut entries = Vec::new();
        for (tx, receipt) in rows {
            // Reserve-only groups are optional availability, not a Publish
            // completion obligation. Only an explicit owner SubmitFeeGroup
            // may queue them; mere certification/retention must not defeat a
            // deliberate late-contribution transport boundary.
            if !automatic_checkpoint_receipt(&receipt)? {
                continue;
            }
            if !g.state.ledger.applied().contains_key(&tx) {
                let mut entry = Vec::new();
                cec_core::wire::put_bytes(&mut entry, &receipt)?;
                entries.push((tx, entry));
            }
        }
        Ok(PendingCheckpointPage { entries, next })
    }

    /// Bounded availability scan independent of final-receipt construction.
    /// Examines at most `limit` durable publication votes (1..=64); returns at
    /// most 16 MiB of framed T/RC payload. Finalized/applied entries advance the
    /// cursor without output. This method neither signs nor marks delivery.
    pub fn pending_publications(
        &self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<PendingPublicationPage, StoreError> {
        use std::ops::Bound::{Excluded, Included};
        self.require_network_admission()?;
        if !(1..=64).contains(&limit) {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        if g.state.ledger.descriptor().mode() != Mode::Cec {
            return Err(StoreError::FastPathDisabled);
        }
        let lower = after.map_or(Included((Phase::Publish, [0; 32])), |id| {
            Excluded((Phase::Publish, id))
        });
        let mut votes = g
            .state
            .votes
            .range((lower, Included((Phase::Publish, [255; 32]))))
            .peekable();
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let mut last = after;
        for _ in 0..limit {
            let Some(((_, tx), _)) = votes.next() else {
                return Ok(PendingPublicationPage {
                    entries,
                    next: None,
                });
            };
            if g.state.ledger.applied().contains_key(tx)
                || !g.state.current_intent(Phase::Publish, *tx)
                || !g.state.local.signing_permitted(Phase::Publish, *tx)
                || !g.store.variants("receipts", tx, 1)?.is_empty()
            {
                last = Some(*tx);
                continue;
            }
            let payment = g.store.get("tx", tx)?.ok_or(StoreError::Integrity)?;
            let rc = g
                .store
                .variants("rc", tx, 1)?
                .pop()
                .ok_or(StoreError::Integrity)?;
            let size = payment
                .len()
                .checked_add(rc.len())
                .and_then(|n| n.checked_add(8))
                .ok_or(StoreError::Limit)?;
            let next_bytes = bytes.checked_add(size).ok_or(StoreError::Limit)?;
            if next_bytes > 16 * 1024 * 1024 {
                if entries.is_empty() {
                    return Err(StoreError::Limit);
                }
                return Ok(PendingPublicationPage {
                    entries,
                    next: last,
                });
            }
            bytes = next_bytes;
            entries.push(PublicationArtifact {
                tx: *tx,
                payment,
                reservation_certificate: rc,
            });
            last = Some(*tx);
        }
        Ok(PendingPublicationPage {
            entries,
            next: if votes.peek().is_some() { last } else { None },
        })
    }
}

#[cfg(test)]
#[path = "backlog_tests.rs"]
mod backlog_tests;

#[cfg(test)]
mod record_scaling_tests {
    use super::*;
    use std::{fs, path::Path, time::Instant};

    fn public_fixture(root: &Path, name: &str, maximum: u64) -> Vec<u8> {
        let path = root.join(name);
        let metadata = fs::symlink_metadata(&path).expect("public record fixture is required");
        assert!(
            metadata.is_file() && metadata.len() <= maximum,
            "public record fixture bounds"
        );
        let bytes = fs::read(path).expect("read public record fixture");
        assert!(
            bytes.len() as u64 <= maximum,
            "public record fixture bounds"
        );
        bytes
    }
    fn synthetic_facts(index: u64) -> PaymentFacts {
        let index = index.to_le_bytes();
        PaymentFacts {
            authority: None,
            tx: codec::digest(b"CEC-P1-SYNTHETIC-PRIVATE-TX", &[&index]),
            output_count: 2,
            nullifiers: vec![
                codec::digest(b"CEC-P1-SYNTHETIC-PRIVATE-NF-0", &[&index]),
                codec::digest(b"CEC-P1-SYNTHETIC-PRIVATE-NF-1", &[&index]),
            ],
        }
    }
    fn measured_records(
        state: &State,
        previous: &Ledger,
        prepared: &PreparedCheckpoint,
        label: &str,
        history: u64,
    ) {
        const REPETITIONS: u64 = 16;
        let reference_metrics = PerformanceMetrics::enabled_for_test();
        let candidate_metrics = PerformanceMetrics::enabled_for_test();
        let mut reference_ns = 0u128;
        let mut candidate_ns = 0u128;
        let mut emitted = None;
        for repetition in 0..REPETITIONS {
            // Alternate order to avoid always granting one path the first pass.
            let reference_call = || {
                let started = Instant::now();
                let records = ledger_records_reference_counted(
                    state,
                    Some(previous),
                    Some(&reference_metrics),
                )
                .unwrap();
                (records, started.elapsed().as_nanos())
            };
            let candidate_call = || {
                let started = Instant::now();
                let records = ledger_records(
                    state,
                    Some(prepared.delta()),
                    Some(previous),
                    Some(&candidate_metrics),
                )
                .unwrap();
                (records, started.elapsed().as_nanos())
            };
            let ((reference, reference_time), (candidate, candidate_time)) = if repetition % 2 == 0
            {
                let reference = reference_call();
                let candidate = candidate_call();
                (reference, candidate)
            } else {
                let candidate = candidate_call();
                let reference = reference_call();
                (reference, candidate)
            };
            reference_ns += reference_time;
            candidate_ns += candidate_time;
            // Full output checks are outside the measured generation brackets.
            assert_record_equivalence(&candidate, &reference, repetition + 1, [0x61; 32]);
            if let Some(previous_emitted) = emitted {
                assert_eq!(candidate.len(), previous_emitted);
            }
            emitted = Some(candidate.len());
        }
        let reference_metrics = reference_metrics.as_json();
        let reference_visits = reference_metrics["counters"]["ledger_keys_visited"]
            .as_u64()
            .unwrap();
        let reference_records = reference_metrics["counters"]["ledger_records_emitted"]
            .as_u64()
            .unwrap();
        let metrics = candidate_metrics.as_json();
        let candidate_visits = metrics["counters"]["ledger_keys_visited"].as_u64().unwrap();
        let candidate_records = metrics["counters"]["ledger_records_emitted"]
            .as_u64()
            .unwrap();
        let records_per_call = emitted.unwrap() as u64;
        assert_eq!(candidate_records, REPETITIONS * records_per_call);
        assert_eq!(reference_records, candidate_records);
        assert_eq!(
            candidate_visits, REPETITIONS,
            "an empty checkpoint visits its one appended root key"
        );
        println!(
            "{}",
            serde_json::json!({
                "schema": "cec-p1-record-generation-component-v1",
                "population": label, "empty_checkpoint_history": history,
                "retained_root_rows": previous.accepted_roots().len(),
                "public_spend_rows": previous.spends().len(),
                "public_applied_rows": previous.applied().len(),
                "local_certified_owner_rows": state.local.certified_owner().len(),
                "repetitions": REPETITIONS,
                "reference_loop_keys_visited": reference_visits,
                "candidate_delta_keys_visited": candidate_visits,
                "records_emitted_per_call": records_per_call,
                "reference_generation_total_ns": reference_ns,
                "candidate_generation_total_ns": candidate_ns,
                "ordered_records_and_codec_and_guard_hash_equal": true,
                "guard_hash_scope": "component ledger records with shared test sequence/previous digest; no continuity journal writes",
                "reference_scope": "original full-scan logical record generator over candidate collection layout",
                "visited_scope": "record-generation loop keys, excluding iterator skip internals and initial population",
                "work_counter_instrumentation": "same opt-in atomic counters in both timed generators",
                "timing_scope": "record generation only; excludes fixture verification, population, codec/hash comparison and database durability",
            })
        );
    }

    #[test]
    #[ignore = "checked public genesis/payment fixture; release component scaling to 65536 empty checkpoints, no DB or proving"]
    fn checked_public_record_generation_scaling() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/ledger-vectors");
        let crypto = NativeCrypto::checked_new().expect("qualified active-profile artifacts");
        let genesis = Ledger::initialize(
            &crypto,
            &public_fixture(&root, "network-descriptor.json", 1024 * 1024),
            &public_fixture(&root, "genesis-metadata.json", 16 * 1024 * 1024),
            &public_fixture(&root, "genesis-bundles.bin", 64 * 1024 * 1024),
        )
        .unwrap();
        let signer = genesis.descriptor().roster().keys().next().unwrap();
        let mut state = State::new(genesis, signer, [0x62; 32]).unwrap();
        let prepared = state
            .ledger
            .prepare(
                &crypto,
                1,
                &[public_fixture(
                    &root,
                    "checkpoint-entry.bin",
                    16 * 1024 * 1024,
                )],
            )
            .unwrap();
        Arc::make_mut(&mut state.ledger)
            .activate(&prepared)
            .unwrap();
        state
            .local
            .checkpoint(&prepared.payments().iter().map(facts).collect::<Vec<_>>())
            .unwrap();
        let public_after_payment = state.ledger.clone();
        let mut synthetic = state.clone();
        let mut populated_private_facts = 0u64;
        let mut empty_height = 0u64;
        for history in [64u64, 4_096, 65_536] {
            while empty_height < history {
                let empty = state
                    .ledger
                    .prepare(&crypto, state.ledger.height() + 1, &[])
                    .unwrap();
                Arc::make_mut(&mut state.ledger).activate(&empty).unwrap();
                empty_height += 1;
            }
            let retained = state.ledger.clone();
            let empty = retained
                .prepare(&crypto, retained.height() + 1, &[])
                .unwrap();
            let mut candidate = state.clone();
            Arc::make_mut(&mut candidate.ledger)
                .activate(&empty)
                .unwrap();
            candidate.local.checkpoint(&[]).unwrap();
            measured_records(
                &candidate,
                &retained,
                &empty,
                "checked_public_payment_and_empty_checkpoint_history",
                history,
            );

            // This is only a collection/model population. These additional facts
            // are not native-proof-checked payments or public chain history, and
            // this State never signs, enters a DurableWriter, or writes a database.
            let additions = (populated_private_facts..history)
                .map(synthetic_facts)
                .collect::<Vec<_>>();
            for payment in &additions {
                assert!(!state.ledger.applied().contains_key(&payment.tx));
                assert!(
                    payment
                        .nullifiers
                        .iter()
                        .all(|nf| !state.ledger.spends().contains_key(nf))
                );
            }
            synthetic.local.checkpoint(&additions).unwrap();
            populated_private_facts = history;
            synthetic.ledger = candidate.ledger.clone();
            measured_records(
                &synthetic,
                &retained,
                &empty,
                "synthetic_private_checkpoint_facts_not_proof_checked_chain_history",
                history,
            );
            assert_eq!(retained.height(), 1 + history);
            assert_eq!(retained.root(), public_after_payment.root());
            assert_eq!(public_after_payment.height(), 1);
        }
    }
}

#[cfg(test)]
#[path = "recovery_v2_tests.rs"]
mod recovery_v2_tests;

#[cfg(test)]
#[path = "swap_durability_tests.rs"]
mod swap_durability_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod authority_signing_tests {
    use super::*;
    use cec_core::{certificate::Certificate, cj};
    use cec_nam::{
        genesis::{self, Genesis, Trust},
        note::FieldBytes,
        operation::{Body, Candidate, Kind},
        proof::Artifacts,
        registry::GenesisConfig,
        supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy},
    };
    use libp2p_identity::Keypair;
    use serde_json::json;
    use std::{fs, os::unix::fs::DirBuilderExt, time::SystemTime};

    #[test]
    #[ignore = "genuine current artifacts, real authority certificates and durable signing/reopen"]
    fn authority_supersession_retires_saved_unsigned_and_signed_votes() {
        let root = std::env::temp_dir().join(format!(
            "cec-s08-authority-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let policy = cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage {
                public_bytes: 1,
                decode_items: 1,
                monetary_proofs: 1,
                auth_signatures: 1,
                state_queries: 1,
                nullifier_writes: 1,
                output_appends: 1,
            },
            max_public_bytes: 1048576,
            max_work: 2000000,
        };
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: issuer.verifying_key().to_bytes(),
        }
        .encode()
        .unwrap();
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let registry = supply::encode_registry(&native, &[]).unwrap();
        let mut one = [0; 32];
        one[0] = 1;
        let allocations = supply::encode_allocations(&[Allocation {
            ordinal: 0,
            asset: [0; 32],
            owner: FieldBytes::new(one).unwrap(),
            amount: supply::GENESIS_CEC as u64,
        }])
        .unwrap();
        let bytes = genesis::build(
            &GenesisConfig {
                bootstrap: &bootstrap,
                registry: &registry,
                allocations: &allocations,
            },
            artifacts.identity(),
            policy.id().unwrap(),
        )
        .unwrap();
        let trust = Trust {
            artifact: genesis::artifact_identity(&bytes),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let genesis = Genesis::authenticate(&bytes, &trust).unwrap();
        let crypto = NativeCrypto::new();
        for signed in [false, true] {
            let config = WriterConfig {
                database: root.join(format!("db-{signed}")),
                identity: root.join(format!("identity-{signed}")),
            };
            let identity = ProvisionedIdentity::provision(&config.identity).unwrap();
            let roster=(0..4u8).map(|i|json!({"cec_public_key_hex":hex::encode(if i==3 {identity.public_key()} else {ed25519_dalek::SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()}),"comet_public_key_hex":hex::encode(ed25519_dalek::SigningKey::from_bytes(&[i+5;32]).verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes([i+21;32]).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
            let descriptor=cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(trust.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":1048576,"max_work":"2000000"}})).unwrap();
            let mut initial = Ledger::initialize_nam(
                &crypto,
                artifacts.clone(),
                &descriptor,
                &bytes,
                &cec_ledger::InitializationTrust {
                    genesis: trust,
                    descriptor: cec_ledger::descriptor_digest(&descriptor),
                },
            )
            .unwrap();
            let nodes=initial.descriptor().members().iter().enumerate().map(|(i,m)| { let port=20000+i*10;json!({"cec_public_key_hex":hex::encode(m.cec_public_key),"comet_public_key_hex":hex::encode(m.comet_public_key),"transport_peer_id":m.transport_peer_id.to_string(),"engine_node_id":hex::encode([i as u8+1;20]),"api_address":format!("127.0.0.1:{}",port),"abci_address":format!("127.0.0.1:{}",port+1),"engine_rpc":format!("127.0.0.1:{}",port+2),"engine_p2p_address":format!("127.0.0.1:{}",port+3),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",port+4),"engine_config_path":root.join(format!("config-{i}")),"engine_config_sha256_hex":hex::encode([i as u8+1;32])}) }).collect::<Vec<_>>();
            let permit=cj::encode(&json!({"schema_version":"cec-nam-local-network-authorization-v1","run_id":"00000000000000000000000000000008","network_id_hex":hex::encode(initial.context().network),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),"engine_genesis_sha256_hex":hex::encode([99;32]),"proof_profile_id_hex":hex::encode(artifacts.identity()),"genesis_artifact_hex":hex::encode(trust.artifact),"resource_policy_id_hex":hex::encode(policy.id().unwrap()),"descriptor_id_hex":hex::encode(cec_ledger::descriptor_digest(&descriptor)),"nodes":nodes})).unwrap();
            initial.authorize_pndr_local(&permit, [99; 32]).unwrap();
            assert!(initial.descriptor().network_admission_allowed());
            let candidate = |new_issuer| {
                let mut c = Candidate {
                    body: Body {
                        context: genesis.context().clone(),
                        root: FieldBytes::new([0; 32]).unwrap(),
                        nullifiers: vec![],
                        outputs: vec![],
                        fee: 0,
                        kind: Kind::Register {
                            asset: [8; 32],
                            precision: 0,
                            policy: SupplyPolicy::LifetimeCap(100),
                            issuer: new_issuer,
                            nonce: 0,
                        },
                    },
                    proof: vec![],
                    signature: None,
                };
                c.signature = Some(issuer.sign(&c.authorization_message().unwrap()).to_bytes());
                c.encode().unwrap()
            };
            let a = candidate(issuer.verifying_key().to_bytes());
            let b = candidate(
                ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                    .verifying_key()
                    .to_bytes(),
            );
            let a_id = Candidate::decode(&a).unwrap().identity().unwrap();
            let b_id = Candidate::decode(&b).unwrap().identity().unwrap();
            let mut writer =
                DurableWriter::create_nam(config.clone(), identity, initial.clone()).unwrap();
            if signed {
                assert!(matches!(writer.reserve(&a).unwrap(), VoteOutcome::Vote(_)));
            } else {
                writer.inject(crate::tests::Fault {
                    point: crate::tests::Point::BeforeSign,
                    action: crate::tests::Action::Error,
                    occurrence: 1,
                    seen: 0,
                });
                assert!(writer.reserve(&a).is_err());
            }
            let saved = writer
                .lock()
                .unwrap()
                .store
                .get("reserve_votes", &a_id)
                .unwrap()
                .unwrap();
            drop(writer);
            writer = DurableWriter::open_nam(config.clone(), initial.clone()).unwrap();
            let votes = (0..3u8)
                .map(|i| Vote {
                    phase: Phase::Reserve,
                    tx: b_id,
                    signer: i as u32,
                    signature: ed25519_dalek::SigningKey::from_bytes(&[i + 1; 32])
                        .sign(&initial.context().statement(Phase::Reserve, b_id))
                        .to_bytes(),
                })
                .collect::<Vec<_>>();
            let rc = Certificate::collect(
                &initial.context(),
                initial.descriptor().roster(),
                Phase::Reserve,
                b_id,
                &votes,
            )
            .unwrap()
            .encode()
            .unwrap();
            assert!(matches!(
                writer.publish(&b, &rc).unwrap(),
                VoteOutcome::Vote(_)
            ));
            assert!(
                writer
                    .pending_votes()
                    .unwrap()
                    .iter()
                    .all(|p| p.vote.tx != a_id)
            );
            drop(writer);
            writer = DurableWriter::open_nam(config, initial.clone()).unwrap();
            let before = writer.status().unwrap().durable_sequence;
            assert!(
                writer
                    .resume_pending_votes()
                    .unwrap()
                    .iter()
                    .all(|p| p.vote.tx != a_id)
            );
            assert_eq!(writer.status().unwrap().durable_sequence, before);
            assert!(writer.reserve(&a).is_err());
            let guard = writer.lock().unwrap();
            assert_eq!(
                guard.store.get("reserve_votes", &a_id).unwrap().unwrap(),
                saved
            );
            assert_eq!(
                guard.state.votes.contains_key(&(Phase::Reserve, a_id)),
                signed
            );
            assert!(
                !guard
                    .state
                    .unsigned_intents
                    .contains(&(Phase::Reserve, a_id))
            );
            assert!(!guard.state.vote_permitted(Phase::Reserve, a_id));
            drop(guard);
            drop(writer);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
#[path = "weighted_history_tests.rs"]
mod weighted_history_tests;

#[cfg(test)]
mod fee_completion_relay_tests {
    use super::*;
    #[test]
    fn reserve_only_groups_never_become_automatic_publication_work() {
        // COMPONENT DATA: only the framing/relay classification is tested.
        // Monetary/certificate eligibility remains the retention trust boundary.
        let mut group = cec_core::conditional::FeeGroup {
            target: vec![1],
            reserve: vec![2],
            publish: None,
            additions: vec![],
        };
        assert!(!automatic_checkpoint_receipt(&group.encode().unwrap()).unwrap());
        group.publish = Some(vec![3]);
        assert!(automatic_checkpoint_receipt(&group.encode().unwrap()).unwrap());
        assert!(automatic_checkpoint_receipt(b"ordinary authenticated receipt").unwrap());
    }
}
