//! Serialized signing authority and exact replay. All native validation precedes
//! intents; intents and computed votes have separate synchronous durable batches.
#[path = "b04_capacity.rs"]
mod b04_capacity;
#[path = "b08_continuity.rs"]
mod b08_continuity;
#[path = "financial_handover.rs"]
mod financial_handover;
#[path = "financial_history.rs"]
mod financial_history;
#[path = "native_admission_history.rs"]
mod native_admission_history;
#[path = "publication_index.rs"]
mod publication_index;
pub use b08_continuity::B08WriterContinuity;
#[cfg(test)]
use financial_handover::check_journal_headroom;
pub use financial_handover::{
    A8FinancialCandidateEvidence, FinancialCandidateStatus, FinancialHandoverStatus,
    ImportedReservation,
};
use financial_handover::{FinancialState, check_selected_journal_headroom};
use financial_history::{BootstrapReceipt, FinancialBootstrap, FinancialHistory};
use native_admission_history::NativeAdmissionHistory;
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
    wire::{Phase, Reader},
};
use cec_crypto::{CheckedPayment, NativeCrypto};
use cec_ledger::{Ledger, PreparedCheckpoint, evidence_verifier::ReplayHistoryVerifier};
use ed25519_dalek::{Signer, SigningKey};
use im::{OrdMap, OrdSet};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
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
    /// Set by the runtime only after it admits the selected A8 executable.
    pub a8_local_financial_facts: bool,
}
impl Default for WriterResourceLimits {
    fn default() -> Self {
        Self {
            proof_workers: 2,
            queued_verifications: 64,
            max_pending_votes: 4096,
            max_journal_bytes: 16 * 1024 * 1024 * 1024,
            a8_local_financial_facts: false,
        }
    }
}
impl WriterResourceLimits {
    pub fn with_a8_local_financial_facts(mut self) -> Self {
        self.a8_local_financial_facts = true;
        self
    }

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
    /// Derived from the verified Stage result; never a second halt journal.
    pub terminal_halt: Option<cec_ledger::staking::TerminalHalt>,
    pub entries: Vec<Vec<u8>>,
    pub committed: bool,
}
/// Explicit public-native framing DATA for fresh V2 enrollment sources.
/// Quorum-restricted financial completions use their separate private stream.
pub const NATIVE_ADMISSION_STREAM_HEADER: &[u8] = b"CEC-PRIVATE-NATIVE-ADMISSION-v1\0";
impl CheckpointRecord {
    /// Encode one already committed nonterminal native record as a source
    /// frame. Decoding it still requires complete genuine genesis validation.
    pub fn encode_native_admission_frame(&self) -> Result<Vec<u8>, StoreError> {
        if !self.committed || self.terminal_halt.is_some() {
            return Err(StoreError::Configuration);
        }
        let bytes = stage_event(self).encode()?;
        let mut frame = u32::try_from(bytes.len())
            .map_err(|_| StoreError::Limit)?
            .to_le_bytes()
            .to_vec();
        frame.extend(bytes);
        Ok(frame)
    }
}
/// Immutable public context of an original descriptor slot. The native key
/// remains the bootstrap key even after the pool rotates to its successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeAuthorityMember {
    pub pool: Id,
    pub operator: Id,
    pub consensus: Id,
    pub financial: Id,
}

/// Committed ledger and native checkpoint facts sampled under one writer lock.
/// The provider independently joins these facts with its native stores and
/// verifies the parent commit before they can authorize a new signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAuthorityProjection {
    pub height: u64,
    pub time: Option<ConsensusTime>,
    pub block_hash: Option<Id>,
    pub previous_app_hash: Option<Id>,
    pub app_hash: Id,
    pub previous: Vec<cec_ledger::staking::Power>,
    pub current: Vec<cec_ledger::staking::Power>,
    pub next: Vec<cec_ledger::staking::Power>,
    pub next_plus_one: Vec<cec_ledger::staking::Power>,
    pub rotation: Option<cec_ledger::staking::RotationReceipt>,
    pub retirement: Option<cec_ledger::staking::RetirementReceipt>,
    pub emergency_removal: Option<cec_ledger::staking::EmergencyRemovalReceipt>,
    pub removal_after_rotation: Option<cec_ledger::staking::RemovalAfterRotationReceipt>,
    pub terminal: bool,
    pub context: cec_nam::dpos::admin::Context,
    pub members: Vec<NativeAuthorityMember>,
    /// B03 immutable live registration encodings, keyed by stable pool.
    pub live_candidates: Vec<(Id, Vec<u8>)>,
    /// Complete accepted candidate bytes with their canonical coordinates.
    pub live_controls: Vec<(Vec<u8>, u64, u32)>,
    /// V2 observation only: exact authenticated current controls root/count.
    /// This does not satisfy the legacy native signer projection contract.
    pub control_summary: Option<(u64, Id)>,
    /// Append-only financial slot order at the projected next height.
    pub financial_mapping: Vec<(Id, Id)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterStatus {
    pub reserve_count: u64,
    pub reserve_budget: u64,
    pub signing_halted: bool,
    pub durable_sequence: u64,
    pub resources: WriterResourceLimits,
    pub active_verifications: usize,
    pub queued_verifications: usize,
}
/// Historical DATA from this writer's complete replayed private journal.
/// Counts include delivered and retired decisions; no signature bytes, current
/// emission permission, signing capability or retry authority are returned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoricalPaymentDuties {
    pub ordinary_intents: u64,
    pub ordinary_unsigned_intents: u64,
    pub ordinary_votes: u64,
    pub financial_continuations: u64,
    pub financial_unsigned_continuations: u64,
    pub financial_votes: u64,
    pub outbox_rows: u64,
    pub pending_outbox_rows: u64,
    pub reservation_history_rows: u64,
    pub authority_reservation_history_rows: u64,
    pub active_reservation_rows: u64,
    pub local_reservation: bool,
    pub financial_dependency: bool,
}
impl HistoricalPaymentDuties {
    pub fn has_duty(&self) -> bool {
        self.ordinary_intents != 0
            || self.ordinary_unsigned_intents != 0
            || self.ordinary_votes != 0
            || self.financial_continuations != 0
            || self.financial_unsigned_continuations != 0
            || self.financial_votes != 0
            || self.outbox_rows != 0
            || self.pending_outbox_rows != 0
            || self.reservation_history_rows != 0
            || self.authority_reservation_history_rows != 0
            || self.active_reservation_rows != 0
            || self.local_reservation
            || self.financial_dependency
    }
}
pub const PAYMENT_BACKLOG_SCHEMA: &str = "cec-local-payment-backlog-v2";
pub const PAYMENT_BACKLOG_SCOPE: &str = "local_retained_cec_payments";
pub const PAYMENT_BACKLOG_LIMIT: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentBacklogState {
    Complete,
    Truncated,
    Unavailable,
}
impl PaymentBacklogState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Truncated => "truncated",
            Self::Unavailable => "unavailable",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentBacklogUnavailable {
    SigningHalted,
    StorageFailure,
    StoreIntegrityFailure,
}
impl PaymentBacklogUnavailable {
    pub const fn code(self) -> &'static str {
        match self {
            Self::SigningHalted => "SIGNING_HALTED",
            Self::StorageFailure => "STORAGE_FAILURE",
            Self::StoreIntegrityFailure => "STORE_INTEGRITY_FAILURE",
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
/// At most one bounded ordinary queue plus an incoming candidate.
pub const WRITER_ADMISSION_LIMIT: usize = 1025;

#[derive(Clone, Copy, Debug)]
pub struct WriterAdmissionCandidate<'a> {
    pub tx: Id,
    pub payment: &'a [u8],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriterAdmissionClass {
    Ordinary,
    Duty,
    CompleteReceipt,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterAdmissionEntry {
    pub class: WriterAdmissionClass,
    pub terminal: bool,
    /// Exact first local variant, only when it is a matching full receipt.
    pub receipt: Option<Vec<u8>>,
    /// Includes retired bindings; these are knowledge, never emission authority.
    pub conditional: Vec<cec_core::conditional::ConditionalBinding>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterAdmissionView {
    pub financial_ready: bool,
    pub signing_halted: bool,
    pub entries: BTreeMap<Id, WriterAdmissionEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    Payment,
    ReserveVote,
    PublishVote,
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
    financial: FinancialState,
    operational_clock: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock>,
    retained_selection: Option<crate::guard::SegmentSelection>,
    enrollment_financial: Option<(BootstrapReceipt, Id)>,
    enrollment_joined: bool,
    // Process-local exact native head + fact scope. Never serialized or used
    // across custody; unchanged immutable points need not be read per callback.
    native_checkpoint_projection: Option<(Id, BTreeMap<Id, PaymentFacts>)>,
    // Complete genesis-validated external native prefix, bound in Init. The
    // checked FD + born offset token is process local and must be rebuilt on open.
    native_admission_source: Option<(NativeAdmissionHistory, BootstrapReceipt)>,
    // Component-only injection: no synthetic r2 activation or signing authority.
    #[cfg(test)]
    emission_clock_probe: Option<(
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    )>,
}
/// Authenticated public bootstrap for one fresh non-genesis financial key.
/// This carries no private voting decisions. Construction verifies every public
/// checkpoint from the original genesis and pins one exact admission cut.
#[derive(Clone)]
pub struct EnrolledWriterAdmission {
    genesis: Ledger,
    checkpoints: Vec<CheckpointRecord>,
    transition: cec_core::handover::Transition,
    key: Id,
    // One immutable verification result, reused only for this exact package.
    verified: Option<Arc<State>>,
    native_verified: Option<Arc<State>>,
    financial_bootstrap: Option<FinancialBootstrap>,
    financial_receipt: Option<BootstrapReceipt>,
    native_bootstrap: Option<NativeAdmissionHistory>,
    native_validation_directory: Option<PathBuf>,
    replay_source: Option<Arc<ReplayHistoryVerifier>>,
}
impl EnrolledWriterAdmission {
    /// Bounded PUBLIC proof package. No secret or private signing decision is encoded.
    pub fn encode_public(&self) -> Result<Vec<u8>, StoreError> {
        // Quorum-restricted completion data has a separate owner-only source;
        // the world-public native admission codec cannot silently omit it.
        if self.financial_bootstrap.is_some() || self.native_bootstrap.is_some() {
            return Err(StoreError::Configuration);
        }
        let mut out = b"CEC-B03-WRITER-ADMISSION-1\0".to_vec();
        out.extend(self.key);
        codec::bytes(
            &mut out,
            &self
                .transition
                .encode_with_capacity(financial_handover::handover_capacity(&self.genesis))?,
        )?;
        out.extend((self.checkpoints.len() as u32).to_le_bytes());
        for checkpoint in &self.checkpoints {
            if checkpoint.terminal_halt.is_some() || !checkpoint.committed {
                return Err(StoreError::Configuration);
            }
            codec::bytes(&mut out, &stage_event(checkpoint).encode()?)?;
        }
        Ok(out)
    }
    /// Decode then cryptographically replay against the caller's original authenticated
    /// genesis. Claimed hashes, rosters and receipts are never trusted by decoding.
    pub fn decode_public(genesis: Ledger, raw: &[u8]) -> Result<Self, StoreError> {
        Self::decode_public_selected(genesis, raw, None)
    }
    pub fn decode_public_with_history_verifier(
        genesis: Ledger,
        raw: &[u8],
        replay: &ReplayHistoryVerifier,
    ) -> Result<Self, StoreError> {
        Self::decode_public_selected(genesis, raw, Some(replay))
    }
    fn decode_public_selected(
        genesis: Ledger,
        raw: &[u8],
        replay: Option<&ReplayHistoryVerifier>,
    ) -> Result<Self, StoreError> {
        let mut reader = Reader::new(raw, codec::MAX_RECORD_BYTES)?;
        const TAG: &[u8] = b"CEC-B03-WRITER-ADMISSION-1\0";
        if reader.take(TAG.len())? != TAG {
            return Err(StoreError::Configuration);
        }
        let key = reader.fixed()?;
        let capacity = financial_handover::handover_capacity(&genesis);
        let transition = cec_core::handover::Transition::decode_with_capacity(
            reader.bytes(capacity.max_transition_bytes())?,
            capacity,
        )?;
        let count = reader.u32()? as usize;
        if !(1..=128).contains(&count) {
            return Err(StoreError::Limit);
        }
        let mut checkpoints = Vec::with_capacity(count);
        for _ in 0..count {
            let event = Event::decode(reader.bytes(codec::MAX_RECORD_BYTES)?)?;
            let Event::Stage {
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
            } = event
            else {
                return Err(StoreError::Configuration);
            };
            checkpoints.push(CheckpointRecord {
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
                terminal_halt: None,
                committed: true,
            });
        }
        reader.finish()?;
        let checked =
            Self::verify_selected(genesis, checkpoints, transition, key, replay, None, None)?;
        if checked.encode_public()? != raw {
            return Err(StoreError::Integrity);
        }
        Ok(checked)
    }
    pub fn verify(
        genesis: Ledger,
        checkpoints: Vec<CheckpointRecord>,
        transition: cec_core::handover::Transition,
        key: Id,
    ) -> Result<Self, StoreError> {
        Self::verify_selected(genesis, checkpoints, transition, key, None, None, None)
    }
    pub fn verify_with_history_verifier(
        genesis: Ledger,
        checkpoints: Vec<CheckpointRecord>,
        transition: cec_core::handover::Transition,
        key: Id,
        replay: &ReplayHistoryVerifier,
    ) -> Result<Self, StoreError> {
        Self::verify_selected(
            genesis,
            checkpoints,
            transition,
            key,
            Some(replay),
            None,
            None,
        )
    }
    /// V2 complete genesis admission with bounded native and financial source
    /// cursors. Native files contain NATIVE-ADMISSION-v1 header and exact Stage
    /// frames. No prefix is truncated and no fixed checkpoint count is raised.
    pub fn verify_with_retained_history_files(
        genesis: Ledger,
        native_history_file: &Path,
        transition: cec_core::handover::Transition,
        key: Id,
        financial_history_file: Option<&Path>,
        replay: Option<&ReplayHistoryVerifier>,
    ) -> Result<Self, StoreError> {
        if !genesis.descriptor().dpos_b10_retained_frontier_local()
            || genesis.descriptor().dpos_b10_live_membership_local()
                && (financial_history_file.is_none() || replay.is_none())
        {
            return Err(StoreError::Configuration);
        }
        let native = NativeAdmissionHistory::open(native_history_file)?;
        let financial = financial_history_file
            .map(FinancialBootstrap::open_private)
            .transpose()?;
        Self::verify_selected(
            genesis,
            Vec::new(),
            transition,
            key,
            replay,
            financial,
            Some(native),
        )
    }

    /// Join the selected pristine native role to the same stable financial
    /// pool in the independently replayed entry snapshot.
    pub fn check_native_entry_role(&self, key: Id, slot: usize) -> Result<(), StoreError> {
        let ledger = &self.verified.as_ref().ok_or(StoreError::Integrity)?.ledger;
        if !ledger.descriptor().dpos_b10_live_membership_local() {
            return Err(StoreError::Configuration);
        }
        let before = ledger.height();
        let entry = before.checked_add(1).ok_or(StoreError::Limit)?;
        let mapping = ledger.financial_mapping_at(entry)?;
        let (pool, financial_key) = mapping.get(slot).ok_or(StoreError::Configuration)?;
        let staking = ledger.staking().ok_or(StoreError::Configuration)?;
        if *financial_key != self.key
            || staking
                .authority_at(before)
                .map_err(cec_ledger::LedgerError::Staking)?
                .iter()
                .any(|p| p.pool == *pool || p.consensus == key)
            || !staking
                .authority_at(entry)
                .map_err(cec_ledger::LedgerError::Staking)?
                .iter()
                .any(|p| p.pool == *pool && p.consensus == key)
        {
            return Err(StoreError::Configuration);
        }
        Ok(())
    }

    fn verify_selected(
        genesis: Ledger,
        checkpoints: Vec<CheckpointRecord>,
        transition: cec_core::handover::Transition,
        key: Id,
        replay: Option<&ReplayHistoryVerifier>,
        financial_bootstrap: Option<FinancialBootstrap>,
        native_bootstrap: Option<NativeAdmissionHistory>,
    ) -> Result<Self, StoreError> {
        if genesis.descriptor().dpos_b10_retained_frontier_local() && native_bootstrap.is_none() {
            return Err(StoreError::Configuration);
        }
        if let Some(replay) = replay {
            genesis.check_replay_history_verifier(replay)?;
        }
        let native_validation_directory = if let Some(source) = &native_bootstrap {
            Some(source.validation_directory()?)
        } else if let Some(source) = &financial_bootstrap {
            Some(source.validation_directory()?)
        } else {
            None
        };
        let mut admission = Self {
            genesis,
            checkpoints,
            transition,
            key,
            verified: None,
            native_verified: None,
            financial_bootstrap,
            financial_receipt: None,
            native_validation_directory,
            native_bootstrap,
            replay_source: replay.map(|source| Arc::new(source.clone())),
        };
        let (verified, native_local, receipt) =
            admission.state_with_history(&NativeCrypto::new(), [0; 32], replay)?;
        if let Some(native_local) = native_local {
            let mut native = verified.clone();
            native.local = native_local;
            native.financial = FinancialState::new(&native.ledger, None)?;
            native.enrollment_financial =
                receipt.map(|receipt| (receipt, verified.local.handover_completed_root()));
            admission.native_verified = Some(Arc::new(native));
        }
        admission.financial_receipt = receipt;
        admission.verified = Some(Arc::new(verified));
        Ok(admission)
    }
    fn state(
        &self,
        crypto: &NativeCrypto,
        nonce: Id,
        custody: &Path,
        resources: WriterResourceLimits,
    ) -> Result<State, StoreError> {
        let cached = if self.financial_bootstrap.is_some() {
            self.native_verified.as_ref()
        } else {
            self.verified.as_ref()
        }
        .ok_or(StoreError::Integrity)?;
        let mut state = if self.genesis.descriptor().dpos_b10_retained_frontier_local() {
            let origin = self
                .genesis
                .descriptor()
                .roster()
                .keys()
                .next()
                .ok_or(StoreError::Configuration)?;
            let mut state = State::new(self.genesis.clone(), origin, nonce, None, resources)?;
            let native_directory = custody.join("native-public-ledger-v2");
            let budget = financial_handover::native_history_genesis_budget(
                &state.ledger,
                &native_directory,
                resources,
            )?;
            Arc::make_mut(&mut state.ledger)
                .enable_native_history(&native_directory, Some(budget))?;
            state.financial = FinancialState::new(&state.ledger, Some((custody, self.key, nonce)))?;
            state.local.enable_retained_handover_intervals()?;
            let mut cursor = self
                .native_bootstrap
                .as_ref()
                .map(|source| source.cursor())
                .transpose()?;
            let mut index = 0u64;
            loop {
                let record = if let Some(cursor) = &mut cursor {
                    cursor.next()?
                } else {
                    self.checkpoints
                        .get(usize::try_from(index).map_err(|_| StoreError::Limit)?)
                        .cloned()
                };
                let Some(record) = record else {
                    break;
                };
                if Some(record.height) != index.checked_add(1) || !record.committed {
                    return Err(StoreError::HistoryUnavailable);
                }
                let sequence = index
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(2))
                    .ok_or(StoreError::Limit)?;
                state.apply_replay(
                    crypto,
                    &stage_event(&record),
                    sequence,
                    None,
                    None,
                    self.replay_source.as_deref(),
                )?;
                state.apply(
                    crypto,
                    &Event::Activate {
                        height: record.height,
                        input_hash: record.input_hash,
                    },
                    sequence.checked_add(1).ok_or(StoreError::Limit)?,
                    None,
                    None,
                )?;
                if state.checkpoints.get(&record.height).map(AsRef::as_ref) != Some(&record) {
                    return Err(StoreError::Integrity);
                }
                index = index.checked_add(1).ok_or(StoreError::Limit)?;
            }
            if let Some(cursor) = &cursor {
                let receipt = cursor.receipt()?;
                let source = self
                    .native_bootstrap
                    .as_ref()
                    .ok_or(StoreError::Integrity)?
                    .clone();
                state.native_admission_source = Some((source, receipt));
            }
            if state.ledger.height() != cached.ledger.height()
                || state.ledger.state_hash() != cached.ledger.state_hash()
                || state.ledger.root() != cached.ledger.root()
                || state.ledger.history() != cached.ledger.history()
            {
                return Err(StoreError::Integrity);
            }
            state.signer = cached.signer;
            state.initialization = Arc::clone(&cached.initialization);
            state.enrollment_financial = cached.enrollment_financial;
            if self.financial_bootstrap.is_none() {
                state.local.admit_handover_target_with_capacity(
                    &self.transition,
                    state.signer,
                    financial_handover::handover_capacity(&state.ledger),
                )?;
            }
            state
        } else {
            cached.as_ref().clone()
        };
        let initialization = Arc::make_mut(&mut state.initialization);
        if !matches!(initialization.first(), Some(6 | 7 | 8)) || initialization.len() < 69 {
            return Err(StoreError::Integrity);
        }
        initialization[37..69].copy_from_slice(&nonce);
        Ok(state)
    }
    fn state_with_history(
        &self,
        crypto: &NativeCrypto,
        nonce: Id,
        replay: Option<&ReplayHistoryVerifier>,
    ) -> Result<(State, Option<LocalState>, Option<BootstrapReceipt>), StoreError> {
        if !self.genesis.descriptor().dpos_authority_continuity()
            || self.genesis.height() != 0
            || (self.native_bootstrap.is_none()
                && (self.checkpoints.is_empty() || self.checkpoints.len() > 128))
            || self
                .genesis
                .descriptor()
                .roster()
                .keys()
                .any(|key| key == self.key)
        {
            return Err(StoreError::Configuration);
        }
        // This is public chain replay only. The temporary origin index never
        // signs, imports private history, or escapes as an admitted writer.
        let origin = self
            .genesis
            .descriptor()
            .roster()
            .keys()
            .next()
            .ok_or(StoreError::Configuration)?;
        let mut state = State::new(
            self.genesis.clone(),
            origin,
            nonce,
            None,
            WriterResourceLimits::default(),
        )?;
        if let Some(directory) = &self.native_validation_directory {
            let budget = financial_handover::native_history_genesis_budget(
                &state.ledger,
                directory,
                WriterResourceLimits::default(),
            )?;
            Arc::make_mut(&mut state.ledger).enable_native_history(directory, Some(budget))?;
        }
        if self.genesis.descriptor().dpos_b10_retained_frontier_local() {
            state.local.enable_retained_handover_intervals()?;
        }
        let mut native_local = self
            .financial_bootstrap
            .as_ref()
            .map(|_| state.local.clone());
        let own_slot = self
            .transition
            .target
            .members
            .iter()
            .position(|(key, _)| *key == self.key)
            .ok_or(StoreError::Configuration)? as u32;
        let mut financial_cursor = self
            .financial_bootstrap
            .as_ref()
            .map(|source| source.cursor())
            .transpose()?;
        let mut next_completion = financial_cursor
            .as_mut()
            .map(|cursor| cursor.next())
            .transpose()?
            .flatten();
        let mut history = Vec::new();
        let mut native_cursor = self
            .native_bootstrap
            .as_ref()
            .map(|source| source.cursor())
            .transpose()?;
        let mut index = 0u64;
        loop {
            let record = if let Some(cursor) = &mut native_cursor {
                cursor.next()?
            } else {
                self.checkpoints
                    .get(usize::try_from(index).map_err(|_| StoreError::Limit)?)
                    .cloned()
            };
            let Some(record) = record else {
                break;
            };
            if !record.committed || Some(record.height) != index.checked_add(1) {
                return Err(StoreError::HistoryUnavailable);
            }
            let stage = stage_event(&record);
            if native_cursor.is_none() {
                let raw = stage.encode()?;
                codec::bytes(&mut history, &raw)?;
            }
            let sequence = index
                .checked_mul(2)
                .and_then(|n| n.checked_add(2))
                .ok_or(StoreError::Limit)?;
            state.apply_replay(crypto, &stage, sequence, None, None, replay)?;
            let checkpoint_facts = native_local
                .as_ref()
                .map(|_| {
                    state
                        .staged
                        .get(&record.height)
                        .ok_or(StoreError::HistoryUnavailable)
                        .map(|p| p.payments().iter().map(facts).collect::<Vec<_>>())
                })
                .transpose()?;
            state.apply(
                crypto,
                &Event::Activate {
                    height: record.height,
                    input_hash: record.input_hash,
                },
                sequence + 1,
                None,
                None,
            )?;
            if state.checkpoints.get(&record.height).map(AsRef::as_ref) != Some(&record) {
                return Err(StoreError::Integrity);
            }
            if let Some(native) = &mut native_local {
                native.transition_authority(
                    &state
                        .ledger
                        .cec_roster_at(record.height.checked_add(1).ok_or(StoreError::Limit)?)?,
                )?;
                native.checkpoint(checkpoint_facts.as_ref().ok_or(StoreError::Integrity)?)?;
            }
            if let Some(completion) = next_completion.as_ref() {
                let boundary = completion
                    .manifest
                    .transition()?
                    .target
                    .tag
                    .effective_height
                    .checked_sub(1)
                    .ok_or(StoreError::Integrity)?;
                if boundary < record.height {
                    return Err(StoreError::HistoryUnavailable);
                }
                if boundary == record.height {
                    state.verify_financial_bootstrap_completion(crypto, completion, own_slot)?;
                    next_completion = financial_cursor
                        .as_mut()
                        .ok_or(StoreError::Integrity)?
                        .next()?;
                }
            }
            index = index.checked_add(1).ok_or(StoreError::Limit)?;
        }
        let native_receipt = native_cursor
            .as_ref()
            .map(|cursor| cursor.receipt())
            .transpose()?;
        if index == 0 {
            return Err(StoreError::HistoryUnavailable);
        }
        if next_completion.is_some() {
            return Err(StoreError::HistoryUnavailable);
        }
        if self.genesis.descriptor().dpos_b10_live_membership_local()
            && self.transition.target.tag.effective_height.checked_sub(1)
                != Some(state.ledger.height())
        {
            return Err(StoreError::Configuration);
        }
        let receipt = financial_cursor
            .as_ref()
            .map(|cursor| cursor.receipt())
            .transpose()?;
        let signer = state.ledger.financial_signer_slot_at(
            self.key,
            state
                .ledger
                .height()
                .checked_add(1)
                .ok_or(StoreError::Limit)?,
        )?;
        let capacity = financial_handover::handover_capacity(&state.ledger);
        if !capacity.stable_slots()
            || self.transition.old.contains_signer(signer)
            || !self.transition.target.contains_signer(signer)
            || self
                .transition
                .target
                .members
                .get(signer as usize)
                .is_none_or(|(key, _)| *key != self.key)
        {
            return Err(StoreError::Configuration);
        }
        state.transition_rosters(&self.transition)?;
        state
            .local
            .admit_handover_target_with_capacity(&self.transition, signer, capacity)?;
        state.signer = signer;
        let mut initialization = vec![if native_receipt.is_some() {
            8
        } else if receipt.is_some() {
            7
        } else {
            6
        }];
        initialization.extend(signer.to_le_bytes());
        initialization.extend(self.key);
        initialization.extend(nonce);
        initialization.extend(state.ledger.genesis_hash());
        codec::bytes(&mut initialization, state.ledger.descriptor().bytes())?;
        codec::bytes(
            &mut initialization,
            state.ledger.descriptor().nam_genesis().bytes(),
        )?;
        initialization.extend(native_receipt.map_or_else(
            || codec::digest(b"CEC-B03-PUBLIC-ADMISSION-HISTORY-1", &[&history]),
            |receipt| receipt.digest,
        ));
        initialization.extend(state.ledger.height().to_le_bytes());
        initialization.extend(state.ledger.state_hash());
        initialization.extend(state.ledger.root());
        initialization.extend(state.ledger.history());
        codec::bytes(
            &mut initialization,
            &self.transition.encode_with_capacity(capacity)?,
        )?;
        if let Some(native) = native_receipt {
            initialization.extend(native.count.to_le_bytes());
            initialization.extend(native.digest);
        }
        if let Some(receipt) = receipt {
            initialization.extend(receipt.count.to_le_bytes());
            initialization.extend(receipt.digest);
            initialization.extend(state.local.handover_completed_root());
        }
        state.initialization = Arc::new(initialization);
        if let Some(native_receipt) = native_receipt {
            state.native_admission_source = Some((
                self.native_bootstrap
                    .as_ref()
                    .ok_or(StoreError::Integrity)?
                    .clone(),
                native_receipt,
            ));
        }
        Ok((state, native_local, receipt))
    }
}
/// Native-owned, process-local B06 authority checked under the original writer
/// lock. Implementations must not call back into this writer or accept saved
/// observation DATA as authority. Nothing serializes or survives a reopen.
pub trait B06FinancialAuthority: Send + Sync {
    fn check(&self, ledger: &Ledger) -> Result<(), StoreError>;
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
    b06_authority: Option<Arc<dyn B06FinancialAuthority>>,
    #[cfg(test)]
    fault: Option<crate::tests::Fault>,
    #[cfg(feature = "local-fault-tests")]
    p7_selection_after_database: bool,
    #[cfg(feature = "local-fault-tests")]
    retained_selection_after_database: bool,
    #[cfg(feature = "local-fault-tests")]
    retained_space_unavailable: bool,
}
/// Resource admission for genuine genesis reconstruction into an owned native
/// DATA directory. This factory grants no history, signing or replay authority.
/// The selected caller must still validate the complete native prefix itself.
pub fn native_history_reconstruction_budget(
    genesis: &Ledger,
    directory: &Path,
    resources: WriterResourceLimits,
) -> Result<cec_ledger::page_store::PublicationBudget, StoreError> {
    resources.check()?;
    if genesis.height() != 0 || !genesis.descriptor().dpos_b10_retained_frontier_local() {
        return Err(StoreError::Configuration);
    }
    financial_handover::native_history_genesis_budget(genesis, directory, resources)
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
    _history_critical: cec_ledger::history_work::CriticalSection,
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
/// Emergency room for the current financial handover's durable halt evidence.
fn journal_halt_headroom(ledger: &Ledger) -> Result<u64, StoreError> {
    u64::try_from(ledger.descriptor().limits().max_frame_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_mul(2))
        .and_then(|bytes| bytes.checked_add(4096))
        .ok_or(StoreError::Limit)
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

fn reserve_crosses_completed_handover(
    origin: Option<AuthorityTag>,
    financial: Option<AuthorityTag>,
    current: Option<AuthorityTag>,
) -> bool {
    financial == current
        && matches!((origin, current), (Some(origin), Some(current))
            if origin.effective_height < current.effective_height)
}

#[cfg(test)]
#[test]
fn a7_reserve_continuation_requires_a_historical_origin_and_completed_handover() {
    let old = AuthorityTag {
        effective_height: 22,
        identity: [22; 32],
    };
    let current = AuthorityTag {
        effective_height: 37,
        identity: [37; 32],
    };
    let crossed = AuthorityTag {
        effective_height: 37,
        identity: [42; 32],
    };
    assert!(reserve_crosses_completed_handover(
        Some(old),
        Some(current),
        Some(current)
    ));
    assert!(!reserve_crosses_completed_handover(
        None,
        Some(current),
        Some(current)
    ));
    assert!(!reserve_crosses_completed_handover(
        Some(current),
        Some(current),
        Some(current)
    ));
    assert!(!reserve_crosses_completed_handover(
        Some(old),
        Some(old),
        Some(current)
    ));
    assert!(!reserve_crosses_completed_handover(
        Some(old),
        Some(crossed),
        Some(current)
    ));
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
    let current =
        match ledger.cec_roster_at(ledger.height().checked_add(1).ok_or(StoreError::Limit)?) {
            Ok(roster) => roster,
            Err(cec_ledger::LedgerError::FinancialAuthorityUnavailable)
                if ledger.descriptor().dpos_authority_continuity() =>
            {
                // Already-certified historical obligations remain valid while
                // current financial authority is unavailable. Select only an
                // actual historical roster as parsing budget; each certificate
                // still verifies against its own exact authenticated snapshot.
                let limits = ledger.descriptor().limits();
                let mut reader = Reader::new(raw, limits.max_frame_bytes)?;
                reader.bytes(limits.max_transaction_bytes)?;
                let reserve = certificate_roster(ledger, reader.bytes(limits.max_frame_bytes)?)?;
                let publish = certificate_roster(ledger, reader.bytes(limits.max_frame_bytes)?)?;
                reader.finish()?;
                if Certificate::max_size(&reserve)? >= Certificate::max_size(&publish)? {
                    reserve
                } else {
                    publish
                }
            }
            Err(error) => return Err(error.into()),
        };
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
    if s.ledger.descriptor().dpos_authority_continuity() {
        records.push(Record::new(
            "meta",
            b"financial_authority_suspended",
            [u8::from(s.local.financial_authority_suspended())],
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
    if l.native_history_directory().is_some() {
        return ledger_records_reference_paged(s, previous, metrics);
    }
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

    if let Some(metrics) = metrics {
        metrics.add(Counter::LedgerRecordsEmitted, out.len() as u64);
    }
    Ok(out)
}
#[cfg(test)]
fn ledger_records_reference_paged(
    s: &State,
    previous: Option<&Ledger>,
    metrics: Option<&PerformanceMetrics>,
) -> Result<Vec<Record>, StoreError> {
    let ledger = &s.ledger;
    let mut out = ledger_head_records(ledger);
    out.push(Record::new(
        "tree_state",
        b"nam/live-registry",
        ledger
            .registry()
            .encode()
            .map_err(cec_ledger::LedgerError::Nam)?,
    ));
    if let Some(staking) = ledger.staking() {
        out.push(Record::new(
            "tree_state",
            b"dpos/live-staking",
            staking.encode().map_err(cec_ledger::LedgerError::Staking)?,
        ));
    }
    out.push(Record::new(
        "meta",
        b"native-public-history-selection",
        ledger
            .native_history_binding()?
            .ok_or(StoreError::Integrity)?,
    ));
    if previous.is_some() {
        ledger.visit_public_history(&mut |record| {
            use cec_ledger::PublicHistoryRecord as R;
            let record = match record {
                R::Fee(h)
                    if previous
                        .map(|p| p.fee_holding_checked(&h.block))
                        .transpose()?
                        .flatten()
                        .is_none() =>
                {
                    Some(fee_holding_record(&h))
                }
                R::Commitment(i, cm) if previous.is_none_or(|p| i >= p.tree_size()) => {
                    Some(Record::new("commitments", i.to_be_bytes(), cm))
                }
                R::Spend(nf, tx)
                    if previous
                        .map(|p| p.spend_checked(&nf))
                        .transpose()?
                        .flatten()
                        .is_none() =>
                {
                    Some(Record::new("checkpoint_spends", nf, tx))
                }
                R::Applied(tx, height, index)
                    if previous
                        .map(|p| p.applied_checked(&tx))
                        .transpose()?
                        .flatten()
                        .is_none() =>
                {
                    Some(applied_record(tx, height, index))
                }
                R::Root(i, root) if previous.is_none_or(|p| i >= p.root_count()) => {
                    Some(root_record(
                        usize::try_from(i).map_err(|_| cec_ledger::LedgerError::Arithmetic)?,
                        root,
                        ledger.tree_size(),
                    ))
                }
                _ => None,
            };
            if let Some(record) = record {
                if let Some(metrics) = metrics {
                    metrics.increment(Counter::LedgerKeysVisited);
                }
                out.push(record);
            }
            Ok(())
        })?;
    }
    for (nf, tx) in s.local.certified_owner() {
        if ledger.spend_checked(nf)?.is_some()
            && previous
                .map(|p| p.spend_checked(nf))
                .transpose()?
                .flatten()
                .is_none()
        {
            out.push(Record::new("certified_owner", *nf, *tx));
        }
    }
    if let Some(metrics) = metrics {
        metrics.add(Counter::LedgerRecordsEmitted, out.len() as u64);
    }
    Ok(out)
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
    prepared: Option<&PreparedCheckpoint>,
    _previous: Option<&Ledger>,
    metrics: Option<&PerformanceMetrics>,
) -> Result<Vec<Record>, StoreError> {
    #[cfg(test)]
    if s.reference_records {
        return ledger_records_reference(s, _previous);
    }
    let l = &s.ledger;
    if prepared.is_some_and(|p| {
        p.context() != l.context() || p.state_hash() != l.state_hash() || p.height() != l.height()
    }) {
        return Err(StoreError::Integrity);
    }
    let delta = prepared.map(PreparedCheckpoint::delta);
    let mut out = ledger_head_records(l);
    out.push(Record::new(
        "tree_state",
        b"nam/live-registry",
        l.registry()
            .encode()
            .map_err(cec_ledger::LedgerError::Nam)?,
    ));
    if let Some(staking) = l.staking() {
        let bytes = match prepared {
            Some(prepared) => prepared
                .staking_bytes()
                .ok_or(StoreError::Integrity)?
                .to_vec(),
            None => staking.encode().map_err(cec_ledger::LedgerError::Staking)?,
        };
        out.push(Record::new("tree_state", b"dpos/live-staking", bytes));
    }
    if l.native_history_directory().is_some() {
        out.push(Record::new(
            "meta",
            b"native-public-history-selection",
            l.native_history_binding()?.ok_or(StoreError::Integrity)?,
        ));
    }
    if delta.is_some() {
        let block = l.block_context().engine_hash.ok_or(StoreError::Integrity)?;
        let holding = l
            .fee_holding_checked(&block)?
            .ok_or(StoreError::Integrity)?;
        out.push(fee_holding_record(&holding));
    } else if l.native_history_directory().is_none() {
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
    } else if l.native_history_directory().is_some() {
        // V2 native pages already own the complete genesis-validated public
        // prefix. Duplicating it into one Initialize batch grows resident memory
        // and creates another fixed-size admission ceiling. Exact current root
        // bindings above are rederived from full native replay at every open.
        for (nf, owner) in s.local.certified_owner() {
            if l.spend_checked(nf)?.is_some() {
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
    let mut b = if genesis.descriptor().swaps_enabled() {
        let mut b = vec![5];
        b.extend(
            genesis
                .descriptor()
                .native_genesis_sha()
                .ok_or(StoreError::Configuration)?,
        );
        b
    } else {
        vec![4]
    };
    b.extend(signer.to_le_bytes());
    b.extend(nonce);
    b.extend(genesis.genesis_hash());
    codec::bytes(&mut b, genesis.descriptor().bytes())?;
    codec::bytes(&mut b, genesis.descriptor().nam_genesis().bytes())?;
    Ok(b)
}

/// DATA transition validation shared by replay and the guarded live append.
/// Only its caller binds `checkpoint` to the currently committed private history.
fn checked_operational_effect_lease(
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    previous: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    raw: &[u8],
    selection: Id,
    checkpoint: cec_core::pndr_swaps_s08_extension::OperationalCheckpoint,
) -> Result<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock, StoreError> {
    let next = extension.verify_clock_binding(raw, selection)?;
    next.check_successor_of(previous)?;
    if next.effect_lease().ok_or(StoreError::Integrity)?.checkpoint != checkpoint {
        return Err(StoreError::Integrity);
    }
    Ok(next)
}
fn operational_effect_lease_key(
    clock: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
) -> Result<&'static [u8], StoreError> {
    match clock
        .effect_lease()
        .ok_or(StoreError::Integrity)?
        .run_ordinal
    {
        2 => Ok(b"swaps-s08-operational-effect-lease-2"),
        3 => Ok(b"swaps-s08-operational-effect-lease-3"),
        4 => Ok(b"swaps-s08-operational-effect-lease-4"),
        5 => Ok(b"swaps-s08-operational-effect-lease-5"),
        6 => Ok(b"swaps-s08-operational-effect-lease-6"),
        7 => Ok(b"swaps-s08-operational-effect-lease-7"),
        8 => Ok(b"swaps-s08-operational-effect-lease-8"),
        9 => Ok(b"swaps-s08-operational-effect-lease-9"),
        10 => Ok(b"swaps-s08-operational-effect-lease-10"),
        11 => Ok(b"swaps-s08-operational-effect-lease-11"),
        12 => Ok(b"swaps-s08-operational-effect-lease-12"),
        13 => Ok(b"swaps-s08-operational-effect-lease-13"),
        14 => Ok(b"swaps-s08-operational-effect-lease-14"),
        15 => Ok(b"swaps-s08-operational-effect-lease-15"),
        16 => Ok(b"swaps-s08-operational-effect-lease-16"),
        17 => Ok(b"swaps-s08-operational-effect-lease-17"),
        18 => Ok(b"swaps-s08-operational-effect-lease-18"),
        19 => Ok(b"swaps-s08-operational-effect-lease-19"),
        20 => Ok(b"swaps-s08-operational-effect-lease-20"),
        21 => Ok(b"swaps-s08-operational-effect-lease-21"),
        22 => Ok(b"swaps-s08-operational-effect-lease-22"),
        23 => Ok(b"swaps-s08-operational-effect-lease-23"),
        24 => Ok(b"swaps-s08-operational-effect-lease-24"),
        _ => Err(StoreError::Integrity),
    }
}
impl State {
    /// A verified, durable terminal Stage closes financial signing while H is
    /// completed. Only the activated ledger claims that H has committed.
    pub(super) fn terminal_fenced(&self) -> bool {
        self.ledger
            .staking()
            .is_some_and(|s| s.terminal_halt().is_some())
            || self
                .staged
                .values()
                .any(|p| p.staking().is_some_and(|s| s.terminal_halt().is_some()))
    }
    fn new(
        mut genesis: Ledger,
        key: Id,
        nonce: Id,
        custody: Option<&Path>,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        let selected_local_facts =
            resources.a8_local_financial_facts || genesis.descriptor().dpos_synthetic_candidate();
        if genesis.height() != 0
            || selected_local_facts
                && (!genesis.descriptor().dpos_b10_live_membership_local()
                    || !genesis.descriptor().network_admission_allowed())
        {
            return Err(StoreError::Configuration);
        }
        if genesis.descriptor().dpos_b10_retained_frontier_local() {
            if let Some(custody) = custody {
                let directory = custody.join("native-public-ledger-v2");
                let budget = financial_handover::native_history_genesis_budget(
                    &genesis, &directory, resources,
                )?;
                genesis.enable_native_history(&directory, Some(budget))?;
            }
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
            local.enable_handover_with_capacity(financial_handover::handover_capacity(&genesis))?;
            if genesis.descriptor().dpos_b10_retained_frontier_local()
                && (custody.is_some() || selected_local_facts)
            {
                local.enable_retained_handover_intervals()?;
            }
            if selected_local_facts {
                local.enable_a8_local_financial_facts()?;
            }
            if genesis.descriptor().dpos_synthetic_candidate() {
                local.enable_s01_financial_projection()?;
            }
        }
        let financial =
            FinancialState::new(&genesis, custody.map(|directory| (directory, key, nonce)))?;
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
            financial,
            operational_clock: None,
            retained_selection: None,
            enrollment_financial: None,
            enrollment_joined: false,
            native_checkpoint_projection: None,
            native_admission_source: None,
            #[cfg(test)]
            emission_clock_probe: None,
        })
    }
    fn active_payment_duties(&self, tx: Id) -> Result<HistoricalPaymentDuties, StoreError> {
        let count = |n: usize| u64::try_from(n).map_err(|_| StoreError::Limit);
        let mut result = HistoricalPaymentDuties::default();
        for key @ (_, id) in &self.intents {
            if *id == tx {
                result.ordinary_intents += 1;
                if !self.votes.contains_key(key) {
                    result.ordinary_unsigned_intents += 1;
                }
            }
        }
        for key @ (_, id) in &self.unsigned_intents {
            if *id == tx && (!self.intents.contains(key) || self.votes.contains_key(key)) {
                return Err(StoreError::Integrity);
            }
        }
        for ((phase, id), pending) in &self.votes {
            if *id != tx {
                continue;
            }
            if pending.vote.phase != *phase
                || pending.vote.tx != tx
                || !self.intents.contains(&(*phase, tx))
                || self.outbox.get(&pending.id) != Some(pending)
                || self.financial.outbox.contains_key(&pending.id)
            {
                return Err(StoreError::Integrity);
            }
            result.ordinary_votes += 1;
        }
        for key @ (_, id, _) in &self.financial.continuations {
            if *id == tx {
                result.financial_continuations += 1;
                if !self.financial.votes.contains_key(key) {
                    result.financial_unsigned_continuations += 1;
                }
            }
        }
        for ((phase, id, authority), pending) in &self.financial.votes {
            if *id != tx {
                continue;
            }
            if pending.vote.phase != *phase
                || pending.vote.tx != tx
                || !self
                    .financial
                    .continuations
                    .contains(&(*phase, tx, *authority))
                || self.outbox.get(&pending.id) != Some(pending)
                || self.financial.outbox.get(&pending.id) != Some(authority)
            {
                return Err(StoreError::Integrity);
            }
            result.financial_votes += 1;
        }
        for (id, authority) in &self.financial.outbox {
            let pending = self.outbox.get(id).ok_or(StoreError::Integrity)?;
            if pending.vote.tx == tx
                && self
                    .financial
                    .votes
                    .get(&(pending.vote.phase, tx, *authority))
                    != Some(pending)
            {
                return Err(StoreError::Integrity);
            }
        }
        for (id, pending) in &self.outbox {
            if pending.vote.tx != tx {
                continue;
            }
            if pending.id != *id {
                return Err(StoreError::Integrity);
            }
            let owner = if let Some(authority) = self.financial.outbox.get(id) {
                self.financial
                    .votes
                    .get(&(pending.vote.phase, tx, *authority))
            } else {
                self.votes.get(&(pending.vote.phase, tx))
            };
            if owner != Some(pending) {
                return Err(StoreError::Integrity);
            }
            result.outbox_rows += 1;
            if self.pending_outbox.contains(id) {
                result.pending_outbox_rows += 1;
            }
        }
        for id in &self.pending_outbox {
            let pending = self.outbox.get(id).ok_or(StoreError::Integrity)?;
            if pending.vote.tx == tx && pending.delivered {
                return Err(StoreError::Integrity);
            }
        }
        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            let counts = self.financial.private_counts(tx);
            result.financial_continuations = counts.intents;
            result.financial_unsigned_continuations = counts.unsigned;
            result.financial_votes = counts.votes;
            let ordinary = self
                .outbox
                .iter()
                .filter(|(id, pending)| {
                    pending.vote.tx == tx && !self.financial.outbox.contains_key(id)
                })
                .count();
            result.outbox_rows = counts
                .votes
                .checked_add(count(ordinary)?)
                .ok_or(StoreError::Limit)?;
        }
        result.reservation_history_rows = count(
            self.local
                .reserve_history()
                .values()
                .filter(|id| **id == tx)
                .count(),
        )?;
        result.authority_reservation_history_rows = count(
            self.local
                .authority_reserve_history()
                .values()
                .filter(|id| **id == tx)
                .count(),
        )?;
        result.active_reservation_rows = count(
            self.local
                .active_reservations()
                .values()
                .filter(|id| **id == tx)
                .count(),
        )?;
        result.local_reservation = self.local.has_reservation(&tx);
        result.financial_dependency = self.financial.historical_dependency(tx);
        Ok(result)
    }
    fn vote_permitted(&self, phase: Phase, tx: Id) -> bool {
        !self.integrity_halt
            && !self.local.halted()
            && !self.local.financial_authority_suspended()
            && self.local.signing_permitted(phase, tx)
    }
    fn intent_roster(&self, phase: Phase, tx: Id) -> Result<Roster, StoreError> {
        historical_roster(&self.ledger, self.local.signing_authority(phase, tx)?)
    }
    fn current_intent(&self, phase: Phase, tx: Id) -> bool {
        self.local
            .signing_authority(phase, tx)
            .is_ok_and(|tag| tag == self.local.authority_tag())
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
        if !self.ledger.descriptor().network_admission_allowed()
            && (self.ledger.descriptor().admission_deadlines_enabled()
                || !self.ledger.descriptor().financial_handover_enabled())
        {
            return Err(StoreError::FastPathDisabled);
        }
        if self.integrity_halt || self.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        Ok(())
    }
    fn operational_checkpoint(
        &self,
    ) -> Result<cec_core::pndr_swaps_s08_extension::OperationalCheckpoint, StoreError> {
        let extension = self
            .local
            .operational_extension()
            .ok_or(StoreError::Integrity)?;
        let row = self
            .checkpoints
            .get(&self.ledger.height())
            .ok_or(StoreError::Integrity)?;
        if self
            .ledger
            .operational_extension()
            .is_none_or(|selected| !selected.permits_history(extension))
            || !row.committed
            || row.state_hash != self.ledger.state_hash()
            || self.ledger.block_context().engine_hash != Some(row.engine_block_hash)
        {
            return Err(StoreError::Integrity);
        }
        Ok(cec_core::pndr_swaps_s08_extension::OperationalCheckpoint {
            height: row.height,
            block_hash: row.engine_block_hash,
            state_hash: row.state_hash,
        })
    }
    fn operational_extension_delta(
        &self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<u64, StoreError> {
        let anchor = extension.anchor();
        let checkpoint = self
            .checkpoints
            .get(&anchor.height)
            .ok_or(StoreError::Integrity)?;
        let previous = self.local.operational_extension();
        let successor = extension.is_successor();
        if self
            .ledger
            .operational_extension()
            .is_none_or(|selected| !selected.permits_history(extension))
            || self.ledger.height() != anchor.height
            || self.ledger.state_hash() != anchor.state_hash
            || !checkpoint.committed
            || checkpoint.engine_block_hash != anchor.block_hash
            || checkpoint.previous_hash != anchor.header_app_hash
            || if successor {
                previous.is_none_or(|old| !extension.is_successor_of(old))
                    || self.local.completed_handovers() > extension.max_handovers() as u64
                    || self.operational_clock.as_ref().is_none_or(|old| {
                        hex::encode(old.clock_sha256())
                            != if extension.is_tail_successor() {
                                cec_core::pndr_swaps_s08_extension::TAIL_PREDECESSOR_CLOCK_SHA256
                            } else {
                                cec_core::pndr_swaps_s08_extension::RUN5_PREDECESSOR_CLOCK_SHA256
                            }
                    })
            } else {
                self.local.completed_handovers()
                    != cec_core::pndr_swaps_s08_extension::PRIOR_HANDOVERS as u64
                    || previous.is_some()
            }
            || !self.staged.is_empty()
            || self.financial.pending_transition()?.is_some()
        {
            return Err(StoreError::Integrity);
        }
        let old_remaining = (self.local.installed_transition_allowance() as usize)
            .checked_sub(self.financial.releases.len())
            .ok_or(StoreError::Integrity)?;
        let old = financial_handover::financial_headroom(&self.ledger, old_remaining)?;
        let mut extended = self.ledger.as_ref().clone();
        extended.arm_operational_extension(extension)?;
        let remaining = (extension.max_handovers() as usize)
            .checked_sub(self.financial.releases.len())
            .ok_or(StoreError::Integrity)?;
        financial_handover::financial_headroom(&extended, remaining)?
            .checked_sub(old)
            .filter(|v| *v > 0)
            .ok_or(StoreError::Integrity)
    }
    fn apply(
        &mut self,
        crypto: &NativeCrypto,
        event: &Event,
        seq: u64,
        validated: Option<&Validated>,
        metrics: Option<&PerformanceMetrics>,
    ) -> Result<(codec::CheckedRecords, Option<Outcome>), StoreError> {
        self.apply_replay(crypto, event, seq, validated, metrics, None)
    }
    fn apply_replay(
        &mut self,
        crypto: &NativeCrypto,
        event: &Event,
        seq: u64,
        validated: Option<&Validated>,
        metrics: Option<&PerformanceMetrics>,
        replay: Option<&ReplayHistoryVerifier>,
    ) -> Result<(codec::CheckedRecords, Option<Outcome>), StoreError> {
        let replay_validation;
        let checked = if let Some(v) = validated {
            Some(v)
        } else if matches!(
            event,
            Event::Reserve(_)
                | Event::LearnReservation { .. }
                | Event::Publish { .. }
                | Event::Receipt(_)
                | Event::Stage { .. }
                | Event::Continue { .. }
                | Event::ConditionalPublish { .. }
                | Event::FeeGroup(_)
        ) {
            replay_validation = Validated::replay(&self.ledger, crypto, event, replay)?;
            Some(&replay_validation)
        } else {
            None
        };
        if let Some(v) = checked {
            v.check_current(&self.ledger, event)?;
        }

        self.prime_certificate_authorities(event, checked)?;
        self.prime_native_checkpoint_event(event, checked)?;
        let effect_lease = matches!(event, Event::OperationalEffectLease { .. });
        if !effect_lease {
            self.retain_financial_dependencies(event, checked)?;
        }
        let mut records = Vec::new();
        let mut outcome = None;
        match event {
            Event::RetainedSegment(selection) => {
                let staking = self.ledger.staking().ok_or(StoreError::Configuration)?;
                if !self.ledger.descriptor().dpos_b10_retained_local()
                    || selection.context != self.ledger.context()
                    || selection.genesis != self.ledger.genesis_hash()
                    || selection.height != self.ledger.height()
                    || selection.height % cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS != 0
                    || selection.state != self.ledger.state_hash()
                    || selection.root != self.ledger.root()
                    || Some(selection.public_history) != staking.retained_history_root()
                    || Some(selection.public_generation) != staking.retained_history_generation()
                    || selection.predecessor_seq.checked_add(1) != Some(seq)
                    || selection.generation
                        != self
                            .retained_selection
                            .as_ref()
                            .map_or(Some(1), |s| s.generation.checked_add(1))
                            .ok_or(StoreError::Limit)?
                    || self
                        .retained_selection
                        .as_ref()
                        .is_some_and(|s| s.height >= selection.height)
                {
                    return Err(StoreError::Integrity);
                }
                records.push(Record::new(
                    "meta",
                    b"retained-segment-selection",
                    selection.encode(),
                ));
                if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                    self.local.select_retained_handover_interval(
                        selection.generation,
                        self.local.handover_completed_root(),
                    )?;
                }
                self.retained_selection = Some(selection.clone());
            }
            Event::B04LocalCapacity {
                supplement,
                candidate,
            } => {
                self.apply_b04_local_capacity(crypto, supplement, candidate)?;
                records.push(Record::new(
                    "meta",
                    b"dpos-b04-local-capacity",
                    event.encode()?,
                ));
            }
            Event::OperationalEffectLease {
                permit_identity,
                selection,
                clock,
            } => {
                let extension = self
                    .local
                    .operational_extension()
                    .ok_or(StoreError::Integrity)?;
                if extension.identity() != *permit_identity {
                    return Err(StoreError::Integrity);
                }
                let previous = self
                    .operational_clock
                    .as_ref()
                    .ok_or(StoreError::Integrity)?;
                let next = checked_operational_effect_lease(
                    extension,
                    previous,
                    clock,
                    *selection,
                    self.operational_checkpoint()?,
                )?;
                let key = operational_effect_lease_key(&next)?;
                self.operational_clock = Some(next);
                records.push(Record::new("meta", key, event.encode()?));
            }
            Event::OperationalExtension {
                permit,
                additional_credit,
                selection,
                clock,
            } => {
                let extension =
                    cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(
                        permit,
                    )?;
                let checked_clock = extension.verify_clock_binding(clock, *selection)?;
                if extension.is_successor() {
                    checked_clock.check_successor_of(
                        self.operational_clock
                            .as_ref()
                            .ok_or(StoreError::Integrity)?,
                    )?;
                } else if checked_clock.effect_lease().is_some() {
                    return Err(StoreError::Integrity);
                }
                let delta = self.operational_extension_delta(&extension)?;
                if delta != *additional_credit {
                    return Err(StoreError::Integrity);
                }
                Arc::make_mut(&mut self.ledger).arm_operational_extension(&extension)?;
                self.local
                    .install_operational_extension(extension.clone(), self.ledger.genesis_hash())?;
                self.operational_clock = Some(checked_clock);
                self.financial.credit = self
                    .financial
                    .credit
                    .checked_add(delta)
                    .ok_or(StoreError::Limit)?;
                records.push(Record::new(
                    "meta",
                    if extension.is_tail_successor() {
                        b"swaps-s08-operational-extension-tail".as_slice()
                    } else if extension.is_successor() {
                        b"swaps-s08-operational-extension-run5".as_slice()
                    } else {
                        b"swaps-s08-operational-extension".as_slice()
                    },
                    permit.clone(),
                ));
                records.push(Record::new(
                    "meta",
                    if extension.is_tail_successor() {
                        b"swaps-s08-operational-reservation-tail".as_slice()
                    } else if extension.is_successor() {
                        b"swaps-s08-operational-reservation-run5".as_slice()
                    } else {
                        b"swaps-s08-operational-reservation".as_slice()
                    },
                    delta.to_le_bytes(),
                ));
            }
            Event::Initialize(b) => {
                if seq != 1 || b != self.initialization.as_ref() {
                    return Err(StoreError::Integrity);
                }
                records.push(Record::new("meta", b"initialization", b.clone()));
                if matches!(b.first(), Some(6 | 7 | 8)) {
                    // Admission retains checked PUBLIC checkpoints and one
                    // closed join. It never claims old private signing history.
                    for checkpoint in self.checkpoints.values() {
                        let mut raw = stage_event(checkpoint).encode()?;
                        raw.push(1);
                        records.push(Record::new(
                            "checkpoint_blocks",
                            checkpoint.height.to_be_bytes(),
                            raw,
                        ));
                    }
                }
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
                            b"CEC-STORE-DPOS-P4-2".as_slice()
                        } else if self.ledger.staking().is_some() {
                            b"CEC-STORE-DPOS-P2-2".as_slice()
                        } else {
                            b"CEC-STORE-NAM-5".as_slice()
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
                self.ledger.require_reservation_admission(
                    payment.nam_candidate().ok_or(StoreError::Configuration)?,
                )?;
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
            Event::Publish { payment, rc } => {
                self.require_fast_path()?;
                let p = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *p.tx_id();
                self.ledger.require_reservation_admission(
                    p.nam_candidate().ok_or(StoreError::Configuration)?,
                )?;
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
            Event::LearnReservation { payment, rc } => {
                let p = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let cert = checked
                    .and_then(|v| v.reserve.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *p.tx_id();
                self.ledger.require_reservation_admission(
                    p.nam_candidate().ok_or(StoreError::Configuration)?,
                )?;
                // Native inclusion already owns terminal exclusion. Learning
                // public certificate bytes cannot recreate a signing intent.
                if !self.ledger.applied_checked(&tx)?.is_some() {
                    self.local.learn_reserve(&facts(p), cert)?;
                }
                records.push(Record::new("tx", tx, payment.clone()));
                records.push(Record::new("rc", keyed_variant(tx, rc), rc.clone()));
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
                    let statement_id = addition.binding.statement_id()?;
                    let memberships = self.checked_retained_intents(
                        [
                            reserve.authority_tag().map(|authority| {
                                cec_core::handover::IntentRecord {
                                    phase: Phase::Reserve,
                                    tx: *target.tx_id(),
                                    authority,
                                }
                            }),
                            certificate.authority_tag().map(|authority| {
                                cec_core::handover::IntentRecord {
                                    phase: Phase::ConditionalPublish,
                                    tx: statement_id,
                                    authority,
                                }
                            }),
                        ]
                        .into_iter()
                        .flatten()
                        .collect(),
                    )?;
                    self.local.learn_conditional_with_retained_history(
                        &facts(target),
                        &facts(payment),
                        addition.binding,
                        &reserve,
                        &certificate,
                        memberships.as_ref(),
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
                let p = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let reserve = checked
                    .and_then(|v| v.reserve.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *p.tx_id();
                self.ledger.require_reservation_admission(
                    p.nam_candidate().ok_or(StoreError::Configuration)?,
                )?;
                records.push(Record::new("tx", tx, p.bytes().to_vec()));
                let rc = reserve.certificate().encode()?;
                records.push(Record::new("rc", keyed_variant(tx, &rc), rc));
                records.push(Record::new("receipts", keyed_variant(tx, raw), raw.clone()));
                // Learning availability/certification is not a request to emit a
                // local publication signature. A later publish call writes its intent.
                if !self.local.halted() && !self.integrity_halt {
                    let result = if self.ledger.descriptor().financial_handover_enabled() {
                        let final_cert = checked
                            .and_then(|v| v.final_certificate.as_ref())
                            .ok_or(StoreError::Integrity)?;
                        self.local.learn_final(&facts(p), final_cert)?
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
                self.require_conditional_permission(vote.phase, vote.tx)?;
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
            Event::Delivered(id) => {
                if self.ledger.descriptor().dpos_synthetic_candidate()
                    && let Some(mut vote) = self.financial.history.retired_ordinary_vote(*id)?
                {
                    if vote.delivered {
                        return Err(StoreError::Integrity);
                    }
                    vote.delivered = true;
                    self.financial.history.retain_retired_ordinary_vote(&vote)?;
                    records.push(Record::new("outbox", id.to_be_bytes(), outbox_value(&vote)));
                } else {
                    let archived = if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                        self.financial.history.vote(*id)?
                    } else {
                        None
                    };
                    let authority = self
                        .financial
                        .outbox
                        .get(id)
                        .copied()
                        .or_else(|| archived.as_ref().map(|(tag, _)| *tag));
                    let mut vote = self
                        .outbox
                        .get(id)
                        .cloned()
                        .or_else(|| archived.map(|(_, vote)| vote))
                        .ok_or(StoreError::NotFound)?;
                    if !vote.delivered && self.pending_outbox.remove(id).is_some() {
                        self.pending_intent_count = self
                            .pending_intent_count
                            .checked_sub(1)
                            .ok_or(StoreError::Integrity)?;
                    }
                    let first_delivery = !vote.delivered;
                    vote.delivered = true;
                    if let Some(tag) = authority {
                        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
                            if first_delivery {
                                self.financial.note_first_delivery()?;
                            }
                            self.financial.history.retain_vote(tag, &vote)?;
                        }
                        if Some(tag) == self.local.authority_tag() {
                            self.financial
                                .votes
                                .insert((vote.vote.phase, vote.vote.tx, tag), vote.clone());
                            self.financial.outbox.insert(*id, tag);
                            self.outbox.insert(*id, vote.clone());
                        }
                    } else {
                        self.votes
                            .insert((vote.vote.phase, vote.vote.tx), vote.clone());
                        self.outbox.insert(*id, vote.clone());
                    }
                    records.push(Record::new("outbox", id.to_be_bytes(), outbox_value(&vote)));
                }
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
                        terminal_halt: prepared.staking().and_then(|s| s.terminal_halt()),
                        entries: entries.clone(),
                        committed: false,
                    }),
                );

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
                if self
                    .ledger
                    .staking()
                    .is_some_and(|s| s.terminal_halt().is_none())
                {
                    match self.ledger.cec_roster_at(
                        self.ledger
                            .height()
                            .checked_add(1)
                            .ok_or(StoreError::Limit)?,
                    ) {
                        Ok(next) => self.local.transition_authority(&next)?,
                        Err(cec_ledger::LedgerError::FinancialAuthorityUnavailable)
                            if self.ledger.descriptor().dpos_authority_continuity() =>
                        {
                            // Authenticated native membership may advance
                            // before enrollment or while below financial
                            // quorum. Retain every old intent and cut; no
                            // guessed roster can authorize financial work.
                            self.local.suspend_financial_authority_with_capacity(
                                financial_handover::handover_capacity(&self.ledger),
                            )?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }

                let checkpoint_facts = prepared.payments().iter().map(facts).collect::<Vec<_>>();
                self.local.checkpoint(&checkpoint_facts)?;
                // Canonical application changed the native owners. Refresh the
                // bounded private scope before any pending-signature or duty
                // query can observe the new head.
                self.prime_native_checkpoint_facts(std::iter::empty())?;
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

                for entry in prepared.entries() {
                    let limits = self.ledger.descriptor().limits();
                    let mut outer = Reader::new(entry, limits.max_checkpoint_bytes)?;
                    let receipt = outer.bytes(limits.max_frame_bytes)?;
                    outer.finish()?;

                    if receipt.starts_with(cec_ledger::retained_lifetime::TAG) {
                        let transition =
                            cec_ledger::retained_lifetime::Transition::decode_body(receipt)?;
                        if !self.ledger.descriptor().dpos_b10_retained_local()
                            || self
                                .ledger
                                .staking()
                                .and_then(|s| s.retained_selection())
                                .is_none_or(|selected| {
                                    selected.transition != transition
                                        || Some(selected.selecting_block)
                                            != self.ledger.block_context().engine_hash
                                })
                        {
                            return Err(StoreError::Integrity);
                        }
                        continue;
                    }
                    if receipt.starts_with(cec_ledger::lifetime::TAG) {
                        let transition = cec_ledger::lifetime::Transition::decode_body(receipt)?;
                        if self
                            .ledger
                            .staking()
                            .and_then(|s| s.lifetime_selection())
                            .is_none_or(|selected| {
                                selected.transition != transition
                                    || Some(selected.selecting_block)
                                        != self.ledger.block_context().engine_hash
                            })
                        {
                            return Err(StoreError::Integrity);
                        }
                        continue;
                    }

                    if cec_ledger::admission::is_body(receipt) {
                        let raw = cec_ledger::admission::decode_body(receipt)?;
                        let candidate = cec_nam::operation::Candidate::decode(raw)
                            .map_err(|_| StoreError::Integrity)?;
                        let tx = candidate.identity().map_err(|_| StoreError::Integrity)?;
                        if self
                            .ledger
                            .staking()
                            .ok_or(StoreError::Integrity)?
                            .admission_permission(&tx)
                            .map_err(cec_ledger::LedgerError::Staking)?
                            != Some(*height)
                        {
                            return Err(StoreError::Integrity);
                        }
                        self.ledger.require_reservation_admission(&candidate)?;
                        // Exact candidate and native permission remain in the
                        // authenticated Stage and canonical staking state. A
                        // permission has no financial RC or payment receipt.
                        continue;
                    }

                    if cec_nam::dpos::admin::Retire::is_request(receipt) {
                        let request = cec_nam::dpos::admin::Retire::decode(receipt)
                            .map_err(|_| StoreError::Integrity)?;
                        let staking = self.ledger.staking().ok_or(StoreError::Integrity)?;
                        if !staking.config().retirement()
                            || staking
                                .retirement_receipt()
                                .is_none_or(|r| r.request != request)
                            || request.context
                                != self.ledger.descriptor().retirement_context(staking)
                        {
                            return Err(StoreError::Integrity);
                        }
                        // The exact checked operation is retained in the Stage/
                        // checkpoint event and authenticated staking receipt.
                        // It creates no financial RC or payment-receipt row.
                        continue;
                    }

                    if cec_nam::dpos::admin::EmergencyRemove::is_request(receipt) {
                        let request = cec_nam::dpos::admin::EmergencyRemove::decode(receipt)
                            .map_err(|_| StoreError::Integrity)?;
                        let state = self.ledger.staking().ok_or(StoreError::Integrity)?;
                        if !state.config().emergency_removal()
                            || state
                                .emergency_removal_receipt()
                                .is_none_or(|r| r.request != request)
                            || request.context
                                != self.ledger.descriptor().emergency_removal_context(state)
                        {
                            return Err(StoreError::Integrity);
                        }
                        self.ledger
                            .descriptor()
                            .check_emergency_removal_state(state)?;
                        // Skip financial indexing only after canonical control,
                        // selected context and authenticated receipt match.
                        continue;
                    }

                    if cec_nam::dpos::admin::RemoveAfterRotation::is_request(receipt) {
                        let request = cec_nam::dpos::admin::RemoveAfterRotation::decode(receipt)
                            .map_err(|_| StoreError::Integrity)?;
                        let state = self.ledger.staking().ok_or(StoreError::Integrity)?;
                        if !state.config().rotation_removal()
                            || state
                                .removal_after_rotation_receipt()
                                .is_none_or(|r| r.request != request)
                            || request.context
                                != self.ledger.descriptor().rotation_removal_context(state)
                        {
                            return Err(StoreError::Integrity);
                        }
                        self.ledger
                            .descriptor()
                            .check_rotation_removal_state(state)?;
                        // Skip financial indexing only after canonical control,
                        // selected context and authenticated receipt match.
                        continue;
                    }

                    if cec_nam::dpos::admin::Rotate::is_request(receipt) {
                        let request = cec_nam::dpos::admin::Rotate::decode(receipt)
                            .map_err(|_| StoreError::Integrity)?;
                        let state = self.ledger.staking().ok_or(StoreError::Integrity)?;
                        if !state.config().rotation_history()
                            || state
                                .rotation_receipt()
                                .is_none_or(|r| r.request != request)
                            || request.context != self.ledger.descriptor().retirement_context(state)
                        {
                            return Err(StoreError::Integrity);
                        }
                        self.ledger.descriptor().check_rotation_state(state)?;
                        // Exact control bytes are already in the authenticated
                        // Stage/ledger records; there is no financial RC index.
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

                let ledger_delta_records =
                    ledger_records(self, Some(&prepared), Some(&previous), metrics)?;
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
                self.retain_financial_boundary(*height, &mut records)?;
                if self.ledger.descriptor().dpos_b10_retained_local() {
                    // Evict only resident projections. Every original Stage,
                    // Activate and checkpoint row remains in Guard/DB.
                    while self.checkpoints.len() > 2 {
                        let oldest = *self
                            .checkpoints
                            .keys()
                            .next()
                            .ok_or(StoreError::Integrity)?;
                        self.checkpoints.remove(&oldest);
                    }
                }
                // Keep exact prepared bytes in the immutable durable records;
                // release the superseded in-memory full-state token.
            }
            Event::FinancialSeal(_)
            | Event::FinancialReport(_)
            | Event::FinancialInstall(_)
            | Event::FinancialAck(_)
            | Event::FinancialRelease(_)
            | Event::FinancialObserveCompletion(_)
            | Event::FinancialHistoryImport(_)
            | Event::FinancialJoin(_)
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
        if self.ledger.descriptor().dpos_b10_retained_local()
            && matches!(event, Event::Publish { .. })
        {
            records.push(Record::new(
                "meta",
                retained_publication_key(&event.encode()?),
                seq.to_le_bytes(),
            ));
        }
        if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            self.retire_retained_vote_projection();
            if !records
                .iter()
                .any(|record| record.key == b"retained-financial-index")
            {
                if let Some(root) = self.financial.history.encoded_root() {
                    records.push(Record::new("meta", b"retained-financial-index", root));
                }
            }
        }
        records.push(Record::new("meta", codec::event_key(seq), event.encode()?));
        // Bound the complete atomic batch before touching the guard or database.
        let records = codec::CheckedRecords::new(records)?;
        if !effect_lease {
            self.account_financial_credit(event, &records)?;
        }

        self.local.retain_working_authority_snapshots();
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
        terminal_halt: prepared.staking().and_then(|s| s.terminal_halt()),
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
/// The ordinary node selects this route before opening the private writer.
/// Direct writer users must bind the same selected financial key and slot.
fn check_s01_writer_selection(
    ledger: &Ledger,
    database: &Path,
    identity: &Path,
    key: Id,
) -> Result<(), StoreError> {
    let descriptor = ledger.descriptor();
    if !descriptor.dpos_synthetic_candidate() {
        return Ok(());
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        use cec_core::pndr_dpos_b10_a8_binding::{FINANCIAL_SLOT, role_home};
        use std::os::unix::fs::MetadataExt;
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.network_admission_allowed() && permit.retained_live().is_some()
            })
            .ok_or(StoreError::FastPathDisabled)?;
        let manifest = permit.manifest();
        let root = manifest["run_root"]
            .as_str()
            .ok_or(StoreError::Configuration)?;
        let key = hex::encode(key);
        let slot = manifest["nodes"]
            .as_array()
            .and_then(|nodes| {
                nodes
                    .iter()
                    .take(FINANCIAL_SLOT + 1)
                    .position(|node| node["cec_public_key_hex"] == key.as_str())
            })
            .and_then(role_home)
            .ok_or(StoreError::Configuration)?;
        let writer = Path::new(root).join(slot).join("writer");
        if identity != writer.join("identity")
            || database != writer.join("db")
            || std::fs::metadata(&writer)?.dev() != std::fs::metadata(identity)?.dev()
            || database.exists()
                && std::fs::metadata(database)?.dev() != std::fs::metadata(identity)?.dev()
        {
            return Err(StoreError::Configuration);
        }
        Ok(())
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    {
        let _ = (database, identity, key);
        Err(StoreError::FastPathDisabled)
    }
}

fn marker(seq: u64, hash: Id) -> Vec<u8> {
    let mut b = vec![1];
    b.extend(seq.to_le_bytes());
    b.extend(hash);
    b
}
fn retained_publication_key(encoded: &[u8]) -> Vec<u8> {
    let mut key = b"retained-publish/".to_vec();
    key.extend(codec::digest(b"CEC-COMPLETED-PUBLISH-INDEX-1", &[encoded]));
    key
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
    fn native_payment_data(&self, tx: Id) -> Result<Option<Vec<u8>>, StoreError> {
        let ledger = &self.state.ledger;
        let Some(position) = ledger.applied_checked(&tx)? else {
            return Ok(None);
        };
        let mut left = 0u64;
        let mut right = ledger.payment_count();
        // Canonical native payment coordinates are strictly chronological. The
        // u64 indexed interval needs at most64 authenticated point reads.
        while left < right {
            let middle = left + (right - left) / 2;
            let row = ledger.public_payment(middle)?;
            match (row.height, row.index).cmp(&position) {
                std::cmp::Ordering::Less => {
                    left = middle.checked_add(1).ok_or(StoreError::Limit)?
                }
                std::cmp::Ordering::Greater => right = middle,
                std::cmp::Ordering::Equal => {
                    if row.tx != tx {
                        return Err(StoreError::Integrity);
                    }
                    return Ok(Some(row.payment));
                }
            }
        }
        Err(StoreError::HistoryUnavailable)
    }
    fn payment_data(&self, tx: Id) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(raw) = self.store.get("tx", &tx)? {
            return Ok(Some(raw));
        }
        if self
            .state
            .ledger
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            return self.native_payment_data(tx);
        }
        Ok(None)
    }
    fn native_artifact(&self, family: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let ledger = &self.state.ledger;
        match family {
            "tx" => self.payment_data(key.try_into().map_err(|_| StoreError::Configuration)?),
            "checkpoint_spends" => Ok(ledger
                .spend_checked(&key.try_into().map_err(|_| StoreError::Configuration)?)?
                .map(|id| id.to_vec())),
            "checkpoint_tx" => Ok(ledger
                .applied_checked(&key.try_into().map_err(|_| StoreError::Configuration)?)?
                .map(|(h, i)| [h.to_le_bytes().as_slice(), i.to_le_bytes().as_slice()].concat())),
            "commitments" => {
                let position =
                    u64::from_be_bytes(key.try_into().map_err(|_| StoreError::Configuration)?);
                if position >= ledger.tree_size() {
                    return Ok(None);
                }
                Ok(Some(ledger.commitment_checked(position)?.to_vec()))
            }
            "checkpoint_blocks" => {
                let height =
                    u64::from_be_bytes(key.try_into().map_err(|_| StoreError::Configuration)?);
                self.checkpoint_lookup(height)?
                    .map(|record| {
                        let mut bytes = stage_event(&record).encode()?;
                        bytes.push(u8::from(record.committed));
                        Ok(bytes)
                    })
                    .transpose()
            }
            _ => self.store.get(family, key),
        }
    }
    /// Historical checkpoint DATA comes from the exact DB image matched during
    /// this custody's complete locked audit and its subsequent checked writes.
    fn checkpoint_lookup(&self, height: u64) -> Result<Option<CheckpointRecord>, StoreError> {
        if let Some(record) = self.state.checkpoints.get(&height) {
            return Ok(Some(record.as_ref().clone()));
        }
        if !self.state.ledger.descriptor().dpos_b10_retained_local() {
            return Ok(None);
        }
        let Some(mut raw) = self.store.get("checkpoint_blocks", &height.to_be_bytes())? else {
            if let Some((source, receipt)) = &self.state.native_admission_source {
                if height > 0 && height <= receipt.count {
                    return source.checkpoint(height, *receipt).map(Some);
                }
            }
            return Ok(None);
        };
        if raw.pop() != Some(1) {
            return Err(StoreError::Integrity);
        }
        let Event::Stage {
            height: h,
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
        } = Event::decode(&raw)?
        else {
            return Err(StoreError::Integrity);
        };
        if h != height || h > self.state.ledger.height() {
            return Err(StoreError::Integrity);
        }
        Ok(Some(CheckpointRecord {
            height: h,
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
            committed: true,
            terminal_halt: self
                .state
                .ledger
                .staking()
                .and_then(|s| s.terminal_halt())
                .filter(|h| h.height == height),
        }))
    }
}
impl Inner {
    pub(super) fn retain_reservation(
        &mut self,
        crypto: &NativeCrypto,
        event: Event,
        validated: Validated,
    ) -> Result<(), StoreError> {
        self.state.require_handover()?;
        if self.failed
            || self.state.integrity_halt
            || self.state.local.halted()
            || self.state.terminal_fenced()
        {
            return Err(StoreError::SigningHalted);
        }
        validated.check_current(&self.state.ledger, &event)?;
        let Event::LearnReservation { payment, rc } = &event else {
            return Err(StoreError::Integrity);
        };
        let p = validated.payment.as_ref().ok_or(StoreError::Integrity)?;
        let tx = *p.tx_id();
        if self
            .store
            .get("tx", &tx)?
            .is_some_and(|old| old != *payment)
        {
            return Err(StoreError::Integrity);
        }
        if self.store.get("rc", &keyed_variant(tx, rc))?.as_deref() == Some(rc.as_slice()) {
            return Ok(());
        }
        self.persist(crypto, event, Some(&validated))?;
        Ok(())
    }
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
            let prior = if self.state.ledger.descriptor().dpos_b10_retained_local() {
                self.store
                    .get("meta", &retained_publication_key(&encoded))?
                    .map(|raw| {
                        let bytes: [u8; 8] = raw.try_into().map_err(|_| StoreError::Integrity)?;
                        Ok::<u64, StoreError>(u64::from_le_bytes(bytes))
                    })
                    .transpose()?
            } else {
                self.publications.lookup(&self.guard.batches, &encoded)?
            };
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
        if self.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        let pending = self.state.pending_intent_count;
        if pending >= self.resources.max_pending_votes
            || (!self.state.ledger.descriptor().dpos_synthetic_candidate()
                && self.guard.len()? >= self.resources.max_journal_bytes)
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
    fn check_retained_live_execution(&self, height: u64) -> Result<(), StoreError> {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let execution = self
                .state
                .ledger
                .descriptor()
                .local_pndr_authorization()
                .and_then(|permit| permit.retained_live())
                .ok_or(StoreError::FastPathDisabled)?;
            execution.check_clock()?;
            if execution
                .max_native_height()
                .is_some_and(|maximum| height > maximum)
                || height > cec_core::dpos_s01_candidate::MAX_NATIVE_HEIGHT
            {
                return Err(StoreError::FastPathDisabled);
            }
            let (minimum_bytes, minimum_inodes) = execution.resource_floor();
            let (available_bytes, available_inodes, _) =
                financial_handover::retained_available(self.store.db.path())?;
            if available_bytes < minimum_bytes || available_inodes < minimum_inodes {
                return Err(StoreError::Busy);
            }
            Ok(())
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = height;
            Err(StoreError::FastPathDisabled)
        }
    }
    fn check_b06_financial_authority(&self) -> Result<(), StoreError> {
        let ledger = &self.state.ledger;
        let descriptor = ledger.descriptor();
        #[cfg(feature = "pndr-local-network-candidate")]
        if descriptor.dpos_b10_retained_live_local() {
            self.check_retained_live_execution(
                ledger.height().checked_add(1).ok_or(StoreError::Limit)?,
            )?;
        }
        if descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
            || descriptor.dpos_b10_retained_frontier_local()
            || self.b06_authority.is_some()
        {
            self.b06_authority
                .as_ref()
                .ok_or(StoreError::FastPathDisabled)?
                .check(ledger)?;
        }
        Ok(())
    }
    fn check_operational_clock(&self) -> Result<(), StoreError> {
        #[cfg(test)]
        if let Some((extension, clock)) = &self.state.emission_clock_probe {
            clock.check_live(extension)?;
        }
        if let Some(extension) = self.state.local.operational_extension() {
            self.state
                .operational_clock
                .as_ref()
                .ok_or(StoreError::Configuration)?
                .check_live(extension)?;
        }
        Ok(())
    }
    fn check_effect_event_clock(&self, event: &Event) -> Result<(), StoreError> {
        let descriptor = self.state.ledger.descriptor();
        match event {
            Event::RetainedSegment(selection) if descriptor.dpos_b10_retained_live_local() => {
                self.check_retained_live_execution(selection.height)?;
            }
            Event::Stage { height, .. } if descriptor.dpos_synthetic_candidate() => {
                self.check_retained_live_execution(*height)?;
            }
            _ => {}
        }
        if let Event::OperationalExtension {
            permit,
            selection,
            clock,
            ..
        } = event
        {
            let extension =
                cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(permit)?;
            extension.check_live_clock(clock, *selection)?;
            return Ok(());
        }
        if let Event::OperationalEffectLease {
            permit_identity,
            selection,
            clock,
        } = event
        {
            let extension = self
                .state
                .local
                .operational_extension()
                .ok_or(StoreError::Integrity)?;
            if extension.identity() != *permit_identity {
                return Err(StoreError::Integrity);
            }
            let checked = extension.verify_live_clock(clock, *selection)?;
            if checked.effect_lease().is_none() {
                return Err(StoreError::Integrity);
            }
            Ok(())
        } else {
            self.check_operational_clock()
        }
    }
    fn persist(
        &mut self,
        crypto: &NativeCrypto,
        event: Event,
        validated: Option<&Validated>,
    ) -> Result<Option<Outcome>, StoreError> {
        cec_ledger::history_work::before_effect().map_err(cec_ledger::LedgerError::Staking)?;
        if self.failed {
            return Err(StoreError::SigningHalted);
        }
        #[cfg(feature = "local-fault-tests")]
        if self.retained_space_unavailable {
            // Exercise the same owning refusal before even constructing an
            // unselected candidate. Cached completed replies bypass persist.
            self.check_retained_storage(&self.state, None)?;
        }
        self.check_effect_event_clock(&event)?;
        if let Event::OperationalExtension {
            permit,
            selection,
            clock,
            ..
        } = &event
        {
            cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(permit)?
                .check_live_clock(clock, *selection)?;
        }
        if self
            .state
            .ledger
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            self.install_retained_publication_budget()?;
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
        if matches!(&event, Event::OperationalEffectLease { .. }) {
            // A clock-only event must not recalculate/debit monetary credit or
            // reinterpret the preceding operation's accounting flags.
            check_selected_journal_headroom(
                &next.ledger,
                self.guard.projected_len(&records)?,
                next.financial.credit,
                self.resources,
            )?;
        } else {
            self.check_financial_capacity(&next, &records, &event)?;
        }
        // Native workers may complete in any order. Resource admission is
        // rechecked under the same writer lock as all input conflicts.
        if next.intents.len() > self.state.intents.len() {
            self.check_new_intent()?;
        }

        self.check_effect_event_clock(&event)?;
        if let Some(extension) = next.local.operational_extension() {
            next.operational_clock
                .as_ref()
                .ok_or(StoreError::Integrity)?
                .check_live(extension)?;
        }
        // No new B06/B04 intent or B04 capacity activation may become durable
        // after validation consumed its authority. Signed/receipt/delivery records below retain completed
        // original effects even if freshness expires after the signature.
        if matches!(&event, Event::FinancialJoin(_)) && self.state.enrollment_financial.is_some() {
            self.b06_authority
                .as_ref()
                .ok_or(StoreError::FastPathDisabled)?
                .check(&self.state.ledger)?;
        }
        if matches!(
            &event,
            Event::B04LocalCapacity { .. }
                | Event::Reserve(_)
                | Event::Publish { .. }
                | Event::ConditionalPublish { .. }
                | Event::Continue { .. }
                | Event::FinancialSeal(_)
                | Event::FinancialInstall(_)
                | Event::FinancialRelease(_)
                | Event::FinancialJoin(_)
        ) {
            self.check_b06_financial_authority()?;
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
                if matches!(&event, Event::OperationalEffectLease { .. }) {
                    self.check_effect_event_clock(&event)?;
                }
                self.store
                    .write_records(batch.records.records(), batch.seq, batch.hash)?;
            }
            #[cfg(feature = "local-fault-tests")]
            if self.retained_selection_after_database && matches!(&event, Event::RetainedSegment(_))
            {
                self.retained_selection_after_database = false;
                return Err(std::io::Error::from_raw_os_error(5).into());
            }
            #[cfg(feature = "local-fault-tests")]
            if self.p7_selection_after_database
                && matches!(&event, Event::Activate { height, .. }
                    if *height == cec_core::pndr_dpos_b10_p7_binding::TRANSITION_ENTRY_HEIGHT)
            {
                self.p7_selection_after_database = false;
                // The original Guard prepare and DB batch already exist. This
                // instance is fenced by persist; only ordinary same-custody
                // guarded reopen may reconcile the ambiguous durable result.
                return Err(std::io::Error::from_raw_os_error(5).into());
            }
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterDatabase)?;
            {
                let _span = metrics.span(Timing::GuardCommit);
                if matches!(&event, Event::OperationalEffectLease { .. }) {
                    self.check_effect_event_clock(&event)?;
                }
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
        let indexed = if self.state.ledger.descriptor().dpos_b10_retained_local() {
            Ok(())
        } else {
            self.guard
                .batches
                .len()
                .checked_sub(1)
                .ok_or(StoreError::Integrity)
                .and_then(|index| {
                    self.publications
                        .insert(index, &self.guard.batches[index], &event)
                })
        };
        if let Err(error) = indexed {
            self.failed = true;
            return Err(error);
        }
        metrics.add(
            Counter::DurableRecordsEmitted,
            records.records().len() as u64,
        );
        self.state = next;
        Ok(outcome)
    }
    fn sign(
        &mut self,
        crypto: &NativeCrypto,
        phase: Phase,
        tx: Id,
    ) -> Result<VoteOutcome, StoreError> {
        cec_ledger::history_work::before_effect().map_err(cec_ledger::LedgerError::Staking)?;
        self.check_operational_clock()?;
        if self.state.terminal_fenced() {
            return Ok(VoteOutcome::SafetyHalt);
        }
        if !self.state.ledger.descriptor().network_admission_allowed()
            && (self.state.ledger.descriptor().admission_deadlines_enabled()
                || !self.state.ledger.descriptor().financial_handover_enabled())
        {
            return Err(StoreError::FastPathDisabled);
        }
        if self.failed || self.state.integrity_halt || self.state.local.halted() {
            return Ok(VoteOutcome::SafetyHalt);
        }
        self.state.require_conditional_permission(phase, tx)?;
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
            self.check_b06_financial_authority()?;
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
        self.check_operational_clock()?;
        self.check_b06_financial_authority()?;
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
        self.check_b06_financial_authority()?;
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
    /// Bind only after the native host has independently admitted this exact
    /// historical B06/B04 or current P6 snapshot selection. A reopened snapshot
    /// service must reacquire independent verification before binding or serving.
    pub fn bind_b06_financial_authority(
        &self,
        authority: Arc<dyn B06FinancialAuthority>,
    ) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        if !(g.state.ledger.descriptor().dpos_b06_local()
            || g.state.ledger.descriptor().dpos_b04_local()
            || g.state.ledger.descriptor().dpos_b10_unified_local())
            || !g.state.ledger.descriptor().network_admission_allowed()
            || g.b06_authority.is_some()
        {
            return Err(StoreError::Configuration);
        }
        authority.check(&g.state.ledger)?;
        g.b06_authority = Some(authority);
        Ok(())
    }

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
    pub(crate) fn inject(&self, fault: crate::tests::Fault) {
        self.inner.lock().unwrap().fault = Some(fault);
    }
    /// Test-target hook for the sole predeclared P7 ambiguous selection boundary.
    /// Entirely absent from normal production builds.
    #[cfg(feature = "local-fault-tests")]
    pub fn test_interrupt_lifetime_selection_after_database(&self) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        let selection = g
            .state
            .staged
            .get(&cec_core::pndr_dpos_b10_p7_binding::TRANSITION_ENTRY_HEIGHT)
            .ok_or(StoreError::NotFound)?;
        if !g.state.ledger.descriptor().dpos_b10_lifetime_local()
            || g.state.ledger.height() != cec_core::pndr_dpos_b10_p7_binding::STATE_CUT_HEIGHT
            || !selection
                .entries()
                .iter()
                .any(|entry| entry.get(4..12) == Some(cec_ledger::lifetime::TAG.as_slice()))
        {
            return Err(StoreError::Configuration);
        }
        g.p7_selection_after_database = true;
        Ok(())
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
        Self::create_nam_selected(config, identity, genesis, resources, None)
    }
    /// Enroll a pristine identity after complete authenticated public replay.
    /// A used or missing continuity journal is never a registration allowance.
    pub fn create_nam_enrolled(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        admission: &EnrolledWriterAdmission,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        let writer = Self::create_nam_selected(
            config,
            identity,
            admission.genesis.clone(),
            resources,
            Some(admission),
        )?;
        writer.import_enrollment_bootstrap(admission)?;
        Ok(writer)
    }
    fn create_nam_selected(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        genesis: Ledger,
        resources: WriterResourceLimits,
        admission: Option<&EnrolledWriterAdmission>,
    ) -> Result<Self, StoreError> {
        resources.check()?;
        let metrics = Arc::new(PerformanceMetrics::from_env());
        let (database, directory) = normalized_paths(&config)?;
        if database.exists() || directory != identity.directory.canonicalize()? {
            return Err(StoreError::Exists);
        }
        check_s01_writer_selection(&genesis, &database, &directory, identity.public_key())?;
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
                if let Some(admission) = admission {
                    if admission.key != guard.public_key {
                        return Err(StoreError::Configuration);
                    }
                    admission.state(&crypto, guard.nonce, &directory, resources)
                } else {
                    State::new(
                        genesis,
                        guard.public_key,
                        guard.nonce,
                        Some(&directory),
                        resources,
                    )
                }
            })?;
        if state.ledger.descriptor().dpos_b10_retained_local() {
            guard.bound_retained_batches();
        }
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

        if initialized.ledger.descriptor().financial_handover_enabled() {
            check_selected_journal_headroom(
                &initialized.ledger,
                guard.projected_len(&records)?,
                initialized.financial.credit,
                resources,
            )?;
        }
        // The final private birth allocation happened after the last native
        // page permit. Recheck the same actual interval headroom immediately
        // before binding Init/its initial allowance to this private key.
        if initialized
            .ledger
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            let native_directory = initialized
                .ledger
                .native_history_directory()
                .ok_or(StoreError::Configuration)?;
            financial_handover::native_history_genesis_budget(
                &initialized.ledger,
                &native_directory,
                resources,
            )?;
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
                b06_authority: None,
                #[cfg(test)]
                fault: None,
                #[cfg(feature = "local-fault-tests")]
                p7_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_space_unavailable: false,
            }),
            crypto,
            metrics,
            resources,
            nam_s10_optional_height: std::sync::atomic::AtomicU64::new(0),
        })
    }
    pub fn open_nam_with_operational_extension(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
        extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    ) -> Result<Self, StoreError> {
        let genesis = if let Some(extension) = extension {
            genesis.with_operational_extension(extension)?
        } else {
            genesis
        };
        Self::open_nam_with_limits(config, genesis, resources)
    }
    pub fn operational_extension(
        &self,
    ) -> Result<Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>, StoreError>
    {
        Ok(self.lock()?.state.local.operational_extension().cloned())
    }
    /// Journal-derived immutable DATA for health; never a signing capability.
    pub fn operational_effect_clock(
        &self,
    ) -> Result<Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock>, StoreError>
    {
        Ok(self.lock()?.state.operational_clock.clone())
    }
    pub fn renew_operational_effect_lease(
        &self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        raw: &[u8],
        selection: Id,
    ) -> Result<(), StoreError> {
        let next = extension.verify_live_clock(raw, selection)?;
        if next.effect_lease().is_none() {
            return Err(StoreError::Integrity);
        }
        let mut g = self.lock()?;
        if g.state.local.operational_extension() != Some(extension) {
            return Err(StoreError::Integrity);
        }
        let previous = g
            .state
            .operational_clock
            .as_ref()
            .ok_or(StoreError::Integrity)?;
        if previous == &next {
            return Ok(());
        }
        checked_operational_effect_lease(
            extension,
            previous,
            raw,
            selection,
            g.state.operational_checkpoint()?,
        )?;
        g.persist(
            &self.crypto,
            Event::OperationalEffectLease {
                permit_identity: extension.identity(),
                selection,
                clock: raw.to_vec(),
            },
            None,
        )?;
        Ok(())
    }
    pub fn activate_operational_extension(
        &self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        clock: &[u8],
        selection: Id,
    ) -> Result<(), StoreError> {
        let clock = extension.verify_live_clock(clock, selection)?;
        if clock.effect_lease().is_some() && !extension.is_successor() {
            return Err(StoreError::Integrity);
        }
        let mut g = self.lock()?;
        if g.resources.max_journal_bytes != cec_core::pndr_swaps_s08_extension::JOURNAL_MAX_BYTES {
            return Err(StoreError::Configuration);
        }
        if let Some(current) = g.state.local.operational_extension() {
            if current == extension {
                if g.state.operational_clock.as_ref() != Some(&clock) {
                    return Err(StoreError::Integrity);
                }
                return Ok(());
            }
            if !extension.is_successor_of(current) {
                return Err(StoreError::Integrity);
            }
            clock.check_successor_of(
                g.state
                    .operational_clock
                    .as_ref()
                    .ok_or(StoreError::Integrity)?,
            )?;
        }
        let delta = g.state.operational_extension_delta(extension)?;
        // Actual batch size plus unchanged credit and its additive extension are
        // checked by persist before the guarded append.
        g.persist(
            &self.crypto,
            Event::OperationalExtension {
                permit: extension.canonical_bytes().to_vec(),
                additional_credit: delta,
                selection,
                clock: clock.canonical_bytes().to_vec(),
            },
            None,
        )?;
        Ok(())
    }
    pub fn open_nam(config: WriterConfig, genesis: Ledger) -> Result<Self, StoreError> {
        Self::open_nam_with_limits(config, genesis, WriterResourceLimits::default())
    }
    pub fn open_nam_with_limits(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        Self::open_nam_selected(config, genesis, resources, None, None)
    }
    /// Replay existing Stages against explicit signed history while retaining
    /// the supplied ledger's original live source for every new callback.
    pub fn open_nam_with_limits_and_replay_history(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
        replay: &ReplayHistoryVerifier,
    ) -> Result<Self, StoreError> {
        genesis.check_replay_history_verifier(replay)?;
        Self::open_nam_selected(config, genesis, resources, Some(replay), None)
    }
    /// Reopen the same enrolled key using its exact original admission proof.
    /// Public history cannot replace this writer's retained private journal.
    pub fn open_nam_enrolled(
        config: WriterConfig,
        admission: &EnrolledWriterAdmission,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        let writer = Self::open_nam_selected(
            config,
            admission.genesis.clone(),
            resources,
            None,
            Some(admission),
        )?;
        writer.import_enrollment_bootstrap(admission)?;
        Ok(writer)
    }
    pub fn open_nam_enrolled_with_history_verifier(
        config: WriterConfig,
        admission: &EnrolledWriterAdmission,
        resources: WriterResourceLimits,
        replay: &ReplayHistoryVerifier,
    ) -> Result<Self, StoreError> {
        admission.genesis.check_replay_history_verifier(replay)?;
        let writer = Self::open_nam_selected(
            config,
            admission.genesis.clone(),
            resources,
            Some(replay),
            Some(admission),
        )?;
        writer.import_enrollment_bootstrap(admission)?;
        Ok(writer)
    }
    fn open_nam_selected(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
        replay: Option<&ReplayHistoryVerifier>,
        admission: Option<&EnrolledWriterAdmission>,
    ) -> Result<Self, StoreError> {
        if genesis.descriptor().dpos_b10_retained_local() {
            return Self::open_nam_retained(config, genesis, resources, replay, admission);
        }
        resources.check()?;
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
                let state = if let Some(admission) = admission {
                    if admission.key != guard.public_key {
                        return Err(StoreError::Configuration);
                    }
                    admission.state(&crypto, guard.nonce, &directory, resources)?
                } else {
                    State::new(
                        genesis,
                        guard.public_key,
                        guard.nonce,
                        Some(&directory),
                        resources,
                    )?
                };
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
            let (records, _) =
                state.apply_replay(&crypto, &event, batch.seq, None, None, replay)?;
            if records.records() != batch.records.records() {
                return Err(StoreError::Integrity);
            }
            publications.insert(index, batch, &event)?;
        }

        if let Some(selection) = &state.retained_selection {
            if !state.ledger.descriptor().dpos_b10_retained_local() {
                return Err(StoreError::Integrity);
            }
            if guard.segment_generation != selection.generation {
                check_selected_journal_headroom(
                    &state.ledger,
                    guard
                        .len()?
                        .checked_add(Guard::SEGMENT_SELECTION_BYTES)
                        .ok_or(StoreError::Limit)?,
                    state.financial.credit,
                    resources,
                )?;
            }
            guard.select_segment(selection)?;
        } else if guard.segment_generation != 0 {
            return Err(StoreError::Integrity);
        }
        if state.ledger.descriptor().financial_handover_enabled() {
            check_selected_journal_headroom(
                &state.ledger,
                guard.len()?,
                state.financial.credit,
                resources,
            )?;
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
                b06_authority: None,
                #[cfg(test)]
                fault: None,
                #[cfg(feature = "local-fault-tests")]
                p7_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_space_unavailable: false,
            }),
            crypto,
            metrics,
            resources,
            nam_s10_optional_height: std::sync::atomic::AtomicU64::new(0),
        })
    }
    fn open_nam_retained(
        config: WriterConfig,
        genesis: Ledger,
        resources: WriterResourceLimits,
        replay: Option<&ReplayHistoryVerifier>,
        admission: Option<&EnrolledWriterAdmission>,
    ) -> Result<Self, StoreError> {
        use std::os::unix::fs::DirBuilderExt;
        resources.check()?;
        let metrics = Arc::new(PerformanceMetrics::from_env());
        let (database, directory) = normalized_paths(&config)?;
        let mut crypto = NativeCrypto::new();
        crypto.configure_verification(resources.proof_workers, resources.queued_verifications)?;
        let crypto = Arc::new(crypto);
        let key = load_key(&directory)?;
        check_s01_writer_selection(
            &genesis,
            &database,
            &directory,
            key.verifying_key().to_bytes(),
        )?;
        // A used A1 custody cannot create a replacement empty database.
        if !database.exists() {
            return Err(StoreError::HistoryUnavailable);
        }
        let mut store = Store::open_existing(&database)?;
        financial_handover::prepare_retained_audit(&store, &genesis, &directory, resources)?;
        let audit_path = directory.join(format!(
            "retained-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| StoreError::Configuration)?
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&audit_path)?;
        let audit = Store::create(&audit_path.join("database"))?;
        let (mut guard, (state, audit)) = Guard::open_fold_checked(
            &directory.join("cec-continuity.bin"),
            |guard| {
                if key.verifying_key().to_bytes() != guard.public_key {
                    return Err(StoreError::Integrity);
                }
                let state = if let Some(a) = admission {
                    if a.key != guard.public_key {
                        return Err(StoreError::Configuration);
                    }
                    a.state(&crypto, guard.nonce, &directory, resources)?
                } else {
                    State::new(
                        genesis,
                        guard.public_key,
                        guard.nonce,
                        Some(&directory),
                        resources,
                    )?
                };
                Ok((state, audit))
            },
            |(state, audit), batch| {
                let event = batch_event(batch)?;
                if batch.seq == 1
                    && !matches!(&event,Event::Initialize(bytes) if bytes==state.initialization.as_ref())
                {
                    return Err(StoreError::HistoryUnavailable);
                }
                let (records, _) =
                    state.apply_replay(&crypto, &event, batch.seq, None, None, replay)?;
                if records.records() != batch.records.records() {
                    return Err(StoreError::Integrity);
                }
                audit.write_records(records.records(), batch.seq, batch.hash)?;
                Ok(())
            },
            |guard, (state, audit)| {
                if guard.committed_seq == 0 {
                    return Err(StoreError::HistoryUnavailable);
                }
                let marker_now = store.get("meta", b"continuity")?;
                let old = Some(marker(guard.committed_seq, guard.committed_hash));
                if marker_now == old {
                    store.compare_streamed(audit)?;
                }
                if let Some(pending) = &guard.pending {
                    // Validate the exact pending transition before any torn-tail
                    // repair or DB effect, even if its DB write is ambiguous.
                    let event = batch_event(pending)?;
                    let (records, _) =
                        state.apply_replay(&crypto, &event, pending.seq, None, None, replay)?;
                    if records.records() != pending.records.records() {
                        return Err(StoreError::Integrity);
                    }
                    audit.write_records(records.records(), pending.seq, pending.hash)?;
                    if marker_now != old {
                        if marker_now != Some(marker(pending.seq, pending.hash)) {
                            return Err(StoreError::HistoryUnavailable);
                        }
                        store.compare_streamed(audit)?;
                    }
                } else if marker_now != old {
                    return Err(StoreError::HistoryUnavailable);
                }
                Ok(())
            },
        )?;
        if let Some(pending) = guard.pending.clone() {
            store.write_records(pending.records.records(), pending.seq, pending.hash)?;
            guard.commit()?;
        }
        if let Some(selection) = &state.retained_selection {
            if guard.segment_generation != selection.generation {
                check_selected_journal_headroom(
                    &state.ledger,
                    guard
                        .len()?
                        .checked_add(Guard::SEGMENT_SELECTION_BYTES)
                        .ok_or(StoreError::Limit)?,
                    state.financial.credit,
                    resources,
                )?;
            }
            guard.select_segment(selection)?;
        } else if guard.segment_generation != 0 {
            return Err(StoreError::Integrity);
        }
        check_selected_journal_headroom(
            &state.ledger,
            guard.len()?,
            state.financial.credit,
            resources,
        )?;
        drop(audit);
        // Only the successfully checked derived image is disposable. On any
        // earlier refusal its private scratch remains available for diagnosis.
        std::fs::remove_dir_all(&audit_path)?;
        Ok(Self {
            inner: Mutex::new(Inner {
                store,
                guard,
                publications: PublicationIndex::default(),
                key,
                state,
                metrics: Arc::clone(&metrics),
                failed: false,
                resources,
                b06_authority: None,
                #[cfg(test)]
                fault: None,
                #[cfg(feature = "local-fault-tests")]
                p7_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_selection_after_database: false,
                #[cfg(feature = "local-fault-tests")]
                retained_space_unavailable: false,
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
            _history_critical: cec_ledger::history_work::critical_section(),
            inner,
        })
    }
    pub fn performance_metrics(&self) -> serde_json::Value {
        self.metrics.as_json()
    }
    /// Transient test-only free-space observation. It changes no selected
    /// resource limit, duty, profile, clock, reservation or signing history.
    /// Clearing it merely resumes the ordinary fresh owning checks.
    #[cfg(feature = "local-fault-tests")]
    pub fn test_set_retained_space_unavailable(&self, unavailable: bool) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        if g.failed || !g.state.ledger.descriptor().dpos_b10_retained_local() {
            return Err(StoreError::Configuration);
        }
        g.retained_space_unavailable = unavailable;
        Ok(())
    }
    /// The A1 native fixture's one owning durable DB/Guard ambiguity hook.
    #[cfg(feature = "local-fault-tests")]
    pub fn test_interrupt_retained_selection_after_database(&self) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        if g.failed
            || !g.state.ledger.descriptor().dpos_b10_retained_local()
            || g.guard.pending.is_some()
        {
            return Err(StoreError::Configuration);
        }
        g.retained_selection_after_database = true;
        Ok(())
    }
    /// Retain/select a storage successor in the same context and custody. This
    /// preserves original admission, signing exclusions and native clocks. The
    /// fresh frontier profile also provisions its next bounded financial interval;
    /// the same checked batch must reserve the corresponding real future credit.
    pub fn select_retained_segment(&self) -> Result<(), StoreError> {
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        if g.failed || !g.state.ledger.descriptor().dpos_b10_retained_local() {
            return Err(StoreError::Configuration);
        }
        let selection = if let Some(old) = g.state.retained_selection.as_ref().filter(|s| {
            s.height == g.state.ledger.height() && s.state == g.state.ledger.state_hash()
        }) {
            old.clone()
        } else {
            let l = &g.state.ledger;
            let staking = l.staking().ok_or(StoreError::Configuration)?;
            if l.descriptor().dpos_b10_retained_live_local() {
                let selected = staking.retained_selection().ok_or(StoreError::Integrity)?;
                if selected.transition.predecessor_end != l.height()
                    || selected.transition.selection_height()?.checked_add(1) != Some(l.height())
                {
                    return Err(StoreError::Integrity);
                }
            }
            let selection = crate::guard::SegmentSelection {
                context: l.context(),
                genesis: l.genesis_hash(),
                height: l.height(),
                state: l.state_hash(),
                root: l.root(),
                public_history: staking
                    .retained_history_root()
                    .ok_or(StoreError::Configuration)?,
                public_generation: staking
                    .retained_history_generation()
                    .ok_or(StoreError::Configuration)?,
                generation: g
                    .guard
                    .segment_generation
                    .checked_add(1)
                    .ok_or(StoreError::Limit)?,
                predecessor_seq: g.guard.committed_seq,
                predecessor_hash: g.guard.committed_hash,
            };
            g.persist(
                &self.crypto,
                Event::RetainedSegment(selection.clone()),
                None,
            )?;
            selection
        };
        let result = (|| {
            if g.guard.segment_generation != selection.generation {
                check_selected_journal_headroom(
                    &g.state.ledger,
                    g.guard
                        .len()?
                        .checked_add(Guard::SEGMENT_SELECTION_BYTES)
                        .ok_or(StoreError::Limit)?,
                    g.state.financial.credit,
                    g.resources,
                )?;
            }
            g.guard.select_segment(&selection)
        })();
        if let Err(e) = result {
            g.failed = true;
            return Err(e);
        }

        Ok(())
    }
    pub fn snapshot(&self) -> Result<Ledger, StoreError> {
        self.metrics.increment(Counter::SnapshotCalls);
        let guard = self.lock()?;
        if let Some(staking) = guard.state.ledger.staking() {
            staking
                .register_pending_history_work()
                .map_err(cec_ledger::LedgerError::Staking)?;
        }
        Ok(guard.state.ledger.as_ref().clone())
    }
    fn financial_accounting_snapshot(
        &self,
    ) -> Result<
        (
            Arc<Ledger>,
            OrdMap<Id, financial_handover::Dependency>,
            Vec<Arc<PreparedCheckpoint>>,
        ),
        StoreError,
    > {
        let guard = self.lock()?;
        if let Some(staking) = guard.state.ledger.staking() {
            staking
                .register_pending_history_work()
                .map_err(cec_ledger::LedgerError::Staking)?;
        }
        Ok((
            guard.state.ledger.clone(),
            guard.state.financial.accounting_dependencies(),
            guard.state.staged.values().cloned().collect(),
        ))
    }
    /// Capacity probes read a bounded set of retained dependencies against the
    /// current AND staged public states. Prepare their exact historical reads
    /// outside the private lock, including a just-prepared next-H checkpoint.
    /// This installs only unencoded checked facts; final ownership, freshness,
    /// eligibility, authority and resource checks remain in the guarded probe.
    pub(super) fn prepare_financial_accounting_history(
        &self,
        extra_payments: &[&[u8]],
        extra_prepared: Option<&PreparedCheckpoint>,
    ) -> Result<(), StoreError> {
        self.prepare_financial_accounting_history_with_receipt(extra_payments, extra_prepared, None)
    }
    fn prepare_financial_accounting_history_with_receipt(
        &self,
        extra_payments: &[&[u8]],
        extra_prepared: Option<&PreparedCheckpoint>,
        receipt: Option<&cec_ledger::staking::CheckedHistoricalRead>,
    ) -> Result<(), StoreError> {
        let (ledger, dependencies, staged) = self.financial_accounting_snapshot()?;
        if !ledger.descriptor().dpos_b10_retained_local() {
            return Ok(());
        }
        let capacity = financial_handover::handover_capacity(&ledger).max_payments();
        if dependencies.len() > capacity || extra_payments.len() > capacity {
            return Err(StoreError::Limit);
        }
        let descriptor = ledger.descriptor();
        let mut statements = BTreeMap::new();
        for (known_tx, raw) in dependencies
            .iter()
            .map(|(tx, dependency)| (Some(*tx), dependency.payment.as_slice()))
            .chain(extra_payments.iter().map(|raw| (None, *raw)))
        {
            let candidate =
                cec_nam::operation::Candidate::decode(raw).map_err(|error| match known_tx {
                    Some(_) => StoreError::Integrity,
                    None => cec_ledger::LedgerError::Nam(error).into(),
                })?;
            if descriptor.conditional_admission()
                && &candidate.body.context == descriptor.nam_context()
                && matches!(candidate.body.kind, cec_nam::operation::Kind::FeeContribution { .. })
            {
                // A conditional fee dependency has no staking history to
                // prepare. Its contextual proof/certificates remain owned by
                // the conditional event, fee group or handover validation.
                continue;
            }
            let tx = match known_tx {
                Some(tx) => tx,
                None => descriptor.payment_id(raw)?,
            };
            if let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind {
                let statement = cec_nam::dpos::Statement::decode(&statement)
                    .map_err(|_| StoreError::Integrity)?;
                if matches!(
                    statement.action,
                    cec_nam::dpos::Action::Adopt | cec_nam::dpos::Action::AdoptCommission
                ) {
                    if let Some(previous) = statements.insert(tx, statement.clone()) {
                        if previous != statement {
                            return Err(StoreError::Integrity);
                        }
                    }
                }
            }
        }
        let prepare = |staking: &cec_ledger::staking::State,
                       applied: &dyn Fn(&Id) -> Result<bool, StoreError>|
         -> Result<(), StoreError> {
            if let Some(receipt) = receipt {
                match staking.accept_history_receipt(receipt.clone()) {
                    Ok(()) | Err(cec_nam::dpos::Reject::Context) => {}
                    Err(error) => return Err(cec_ledger::LedgerError::Staking(error).into()),
                }
            }
            for (tx, statement) in &statements {
                if applied(tx)? {
                    continue;
                }
                let preparation = match staking.prepare_statement_history(statement) {
                    Ok(preparation) => preparation,
                    // Old dependencies remain retained after their original
                    // current selection is no longer eligible. These errors
                    // never establish a checked prefix or eligibility fact.
                    Err(
                        cec_nam::dpos::Reject::Authorization
                        | cec_nam::dpos::Reject::Conflict
                        | cec_nam::dpos::Reject::Context,
                    ) => continue,
                    Err(error) => return Err(cec_ledger::LedgerError::Staking(error).into()),
                };
                if let Some(mut preparation) = preparation {
                    while !preparation
                        .step(cec_ledger::staking::HISTORY_WORK_ROWS)
                        .map_err(cec_ledger::LedgerError::Staking)?
                    {}
                    staking
                        .accept_history_receipt(
                            preparation
                                .finish()
                                .map_err(cec_ledger::LedgerError::Staking)?,
                        )
                        .map_err(cec_ledger::LedgerError::Staking)?;
                }
            }
            Ok(())
        };
        if let Some(staking) = ledger.staking() {
            prepare(staking, &|tx| Ok(ledger.applied_checked(tx)?.is_some()))?;
        }
        for checkpoint in &staged {
            if let Some(staking) = checkpoint.staking() {
                prepare(staking, &|tx| Ok(checkpoint.applied_checked(tx)?.is_some()))?;
            }
        }
        if let Some(checkpoint) = extra_prepared {
            if let Some(staking) = checkpoint.staking() {
                prepare(staking, &|tx| Ok(checkpoint.applied_checked(tx)?.is_some()))?;
            }
        }
        Ok(())
    }
    pub fn nam_s10_fee_window(&self) -> Result<u64, StoreError> {
        let g = self.lock()?;
        if !g.state.ledger.descriptor().nam_fee_local() {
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
        let descriptor = g.state.ledger.descriptor();
        if !descriptor.nam_fee_local() || !descriptor.fee_acceleration_allowed() {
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
        if !self.lock()?.state.ledger.descriptor().nam_fee_local() {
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
        Ok(self.lock()?.state.ledger.accepted_roots_export()?)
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
                .map(|root| ledger.accepted_root_checked(root))
                .collect::<cec_ledger::Result<Vec<_>>>()?,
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
    /// Read only the activated state and its exact retained checkpoint. A
    /// staged future block may coexist with this view, but cannot advance it.
    pub fn native_authority_projection(&self) -> Result<NativeAuthorityProjection, StoreError> {
        let guard = self.lock()?;
        if guard.failed || guard.state.integrity_halt {
            return Err(StoreError::Integrity);
        }
        let ledger = &guard.state.ledger;
        let descriptor = ledger.descriptor();
        let staking = ledger
            .staking()
            .filter(|staking| {
                descriptor.dpos_operational_native() && staking.config().operational_native()
            })
            .ok_or(StoreError::Configuration)?;
        let height = ledger.height();
        let app_hash = ledger.state_hash();
        let terminal = staking.terminal_halt();
        let authority = |at| {
            staking
                .authority_at(at)
                .map_err(cec_ledger::LedgerError::Staking)
        };
        let next_height = height.checked_add(1).ok_or(StoreError::Limit)?;
        let next = authority(next_height)?;
        let next_plus_one = if terminal.is_some() {
            Vec::new()
        } else {
            authority(next_height.checked_add(1).ok_or(StoreError::Limit)?)?
        };
        let mut projection = NativeAuthorityProjection {
            height,
            time: None,
            block_hash: None,
            previous_app_hash: None,
            app_hash,
            previous: Vec::new(),
            current: Vec::new(),
            next,
            next_plus_one,
            rotation: staking.rotation_receipt().cloned(),
            retirement: staking.retirement_receipt().cloned(),
            emergency_removal: staking.emergency_removal_receipt().cloned(),
            removal_after_rotation: staking.removal_after_rotation_receipt().cloned(),
            terminal: terminal.is_some(),
            context: descriptor.retirement_context(staking),
            live_candidates: if descriptor.dpos_authority_continuity() {
                staking
                    .candidates()
                    .map(|(pool, row)| {
                        Ok((
                            *pool,
                            row.origin.encode().map_err(cec_ledger::LedgerError::Nam)?,
                        ))
                    })
                    .collect::<Result<_, StoreError>>()?
            } else {
                Vec::new()
            },
            live_controls: if descriptor.dpos_authority_continuity()
                && !descriptor.dpos_b10_retained_frontier_local()
            {
                let mut controls = staking
                    .control_receipts()
                    .map(|(_, r)| (r.candidate.clone(), r.accepted_height, r.accepted_operation))
                    .collect::<Vec<_>>();
                controls.sort_by_key(|(_, h, i)| (*h, *i));
                controls
            } else {
                Vec::new()
            },
            control_summary: if descriptor.dpos_b10_retained_frontier_local() {
                Some(
                    staking
                        .checked_control_summary()
                        .map_err(cec_ledger::LedgerError::Staking)?,
                )
            } else {
                None
            },
            financial_mapping: if descriptor.dpos_authority_continuity() {
                ledger.financial_mapping_at(next_height)?
            } else {
                Vec::new()
            },
            members: descriptor
                .financial_pool_slots()?
                .into_iter()
                .zip(descriptor.members())
                .map(|(pool, member)| {
                    let registration = descriptor
                        .nam_genesis()
                        .partition()
                        .pools()
                        .iter()
                        .find(|entry| entry.registration.pool == pool)
                        .ok_or(StoreError::Integrity)?;
                    Ok(NativeAuthorityMember {
                        pool,
                        operator: registration.registration.operator,
                        consensus: member.comet_public_key,
                        financial: member.cec_public_key,
                    })
                })
                .collect::<Result<_, StoreError>>()?,
        };
        if height == 0 {
            return Ok(projection);
        }
        let record = guard
            .state
            .checkpoints
            .get(&height)
            .ok_or(StoreError::Integrity)?;
        let context = staking
            .committed_native_context(height)
            .map_err(cec_ledger::LedgerError::Staking)?;
        if !record.committed
            || record.state_hash != app_hash
            || context != ledger.block_context()
            || context.engine_hash != Some(record.engine_block_hash)
            || context.time != record.time
            || terminal != record.terminal_halt
        {
            return Err(StoreError::Integrity);
        }
        projection.time = context.time;
        projection.block_hash = context.engine_hash;
        projection.previous_app_hash = Some(record.previous_hash);
        projection.current = authority(height)?;
        if height > staking.config().initial_height {
            projection.previous = authority(height - 1)?;
        }
        let native = record.native_input.as_ref().ok_or(StoreError::Integrity)?;
        let powers = |values: &[cec_ledger::staking::Power]| {
            let mut rows = values
                .iter()
                .map(|value| cec_ledger::NativePower {
                    consensus: value.consensus,
                    power: value.power,
                })
                .collect::<Vec<_>>();
            rows.sort_by_key(|row| row.consensus);
            rows
        };
        if native.current != powers(&projection.current) || native.next != powers(&projection.next)
        {
            return Err(StoreError::Integrity);
        }
        Ok(projection)
    }
    /// Pin the committed control selection under the writer lock. The returned
    /// iterator owns that immutable root and reads its pages outside the lock.
    pub fn native_authority_control_suffix(
        &self,
        projection: &NativeAuthorityProjection,
        after: Option<(u64, u32)>,
    ) -> Result<
        impl Iterator<Item = Result<cec_ledger::staking::ControlReceipt, StoreError>> + use<>,
        StoreError,
    > {
        let guard = self.lock()?;
        let ledger = &guard.state.ledger;
        if guard.failed
            || guard.state.integrity_halt
            || ledger.height() != projection.height
            || ledger.state_hash() != projection.app_hash
            || ledger.block_context().engine_hash != projection.block_hash
            || !ledger.descriptor().dpos_b10_retained_live_local()
        {
            return Err(StoreError::Integrity);
        }
        let staking = ledger.staking().ok_or(StoreError::Integrity)?;
        if ledger.descriptor().retirement_context(staking) != projection.context
            || Some(
                staking
                    .checked_control_summary()
                    .map_err(cec_ledger::LedgerError::Staking)?,
            ) != projection.control_summary
        {
            return Err(StoreError::Integrity);
        }
        Ok(staking
            .checked_retained_control_receipts_after(after)
            .map_err(cec_ledger::LedgerError::Staking)?
            .map(|row| {
                row.map(|(_, receipt)| receipt)
                    .map_err(cec_ledger::LedgerError::Staking)
                    .map_err(StoreError::from)
            }))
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
            reserve_budget: g.state.local.budget(),
            signing_halted: g.failed
                || g.state.integrity_halt
                || g.state.local.halted()
                || g.state.terminal_fenced(),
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
    /// Prepare bounded exact-candidate facts before calling `update` while the
    /// writer mutex remains held. The callback may take the anchor admission
    /// fence, then the node admission mutex, in that order. It must not await,
    /// call back into this writer, verify proofs, persist, or perform network I/O.
    /// No signing capability or mutable financial state escapes this view.
    pub fn with_admission_view<T>(
        &self,
        candidates: &[WriterAdmissionCandidate<'_>],
        update: impl FnOnce(&WriterAdmissionView) -> T,
    ) -> Result<T, StoreError> {
        if candidates.len() > WRITER_ADMISSION_LIMIT {
            return Err(StoreError::Limit);
        }
        let g = self.lock()?;
        let mut entries = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for candidate in candidates {
            if candidate.payment.len() > g.state.ledger.descriptor().limits().max_transaction_bytes
            {
                return Err(StoreError::Limit);
            }
            if g.state.ledger.descriptor().payment_id(candidate.payment)? != candidate.tx {
                return Err(StoreError::Integrity);
            }
            // Repeated supplied IDs are permitted only for exactly bound bytes.
            // This bounded input check never traverses retained lifetime history.
            if bindings
                .insert(candidate.tx, candidate.payment)
                .is_some_and(|old| old != candidate.payment)
            {
                return Err(StoreError::Integrity);
            }
            if entries.contains_key(&candidate.tx) {
                continue;
            }
            if g.store
                .get("tx", &candidate.tx)?
                .is_some_and(|raw| raw != candidate.payment)
            {
                return Err(StoreError::Integrity);
            }
            let terminal = g.state.ledger.applied_checked(&candidate.tx)?.is_some()
                || g.state.local.target_terminal(&candidate.tx);
            let conditional = g
                .state
                .local
                .conditional_bindings_for(&candidate.tx)
                .into_iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>();
            let mut duty = g.state.local.has_reservation(&candidate.tx)
                || g.state.local.admission_payment_known(&candidate.tx)
                || !conditional.is_empty()
                || g.state
                    .financial
                    .admission_duty(candidate.tx, candidate.payment)?;
            for phase in [Phase::Reserve, Phase::Publish] {
                duty |= g.state.intents.contains(&(phase, candidate.tx));
                if let Some(vote) = g.state.votes.get(&(phase, candidate.tx)) {
                    duty = true;
                    // Pending and already delivered outbox records both remain
                    // signing history. The vote index selects their exact row.
                    if let Some(outbox) = g.state.outbox.get(&vote.id)
                        && outbox.vote != vote.vote
                    {
                        return Err(StoreError::Integrity);
                    }
                }
            }
            duty |= !g.store.variants("rc", &candidate.tx, 1)?.is_empty();
            for prefix in [
                b"nam/fee-group/".as_slice(),
                b"nam/fee-contribution/".as_slice(),
            ] {
                let mut key = prefix.to_vec();
                key.extend(candidate.tx);
                if let Some(raw) = g.store.get("meta", &key)? {
                    let group = cec_core::conditional::FeeGroup::decode(&raw)?;
                    let matching = if prefix == b"nam/fee-group/" {
                        group.target == candidate.payment
                    } else {
                        group.additions.iter().any(|addition| {
                            addition.binding.contribution == candidate.tx
                                && addition.payment == candidate.payment
                        })
                    };
                    if !matching {
                        return Err(StoreError::Integrity);
                    }
                    duty = true;
                }
            }
            let first = g.store.variants("receipts", &candidate.tx, 1)?.pop();
            let receipt = match first {
                // FeeGroups retain their separate route. Reserve-only groups
                // especially must never become unconditional Publish authority.
                Some(raw) if cec_core::conditional::FeeGroup::is_group(&raw) => {
                    let group = cec_core::conditional::FeeGroup::decode(&raw)?;
                    if group.target != candidate.payment
                        && !group.additions.iter().any(|addition| {
                            addition.binding.contribution == candidate.tx
                                && addition.payment == candidate.payment
                        })
                    {
                        return Err(StoreError::Integrity);
                    }
                    duty = true;
                    None
                }
                Some(raw) => {
                    let receipt = decode_receipt(&g.state.ledger, &raw)?;
                    if receipt.payment != candidate.payment
                        || receipt.reserve.tx_id() != candidate.tx
                        || receipt.publish.tx_id() != candidate.tx
                    {
                        return Err(StoreError::Integrity);
                    }
                    Some(raw)
                }
                None => None,
            };
            let class = if receipt.is_some() && !terminal {
                WriterAdmissionClass::CompleteReceipt
            } else if duty || receipt.is_some() {
                WriterAdmissionClass::Duty
            } else {
                WriterAdmissionClass::Ordinary
            };
            entries.insert(
                candidate.tx,
                WriterAdmissionEntry {
                    class,
                    terminal,
                    receipt,
                    conditional,
                },
            );
        }
        let signing_halted = g.failed
            || g.state.integrity_halt
            || g.state.local.halted()
            || g.state.terminal_fenced();
        let view = WriterAdmissionView {
            financial_ready: !signing_halted && g.state.local.financial_ready(),
            signing_halted,
            entries,
        };
        let result = update(&view);
        drop(g);
        Ok(result)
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
        g.check_b06_financial_authority()?;
        if g.state.terminal_fenced() {
            return Err(StoreError::SigningHalted);
        }
        if !g.state.ledger.descriptor().network_admission_allowed()
            && (g.state.ledger.descriptor().admission_deadlines_enabled()
                || !g.state.ledger.descriptor().financial_handover_enabled())
        {
            return Err(StoreError::FastPathDisabled);
        }
        Ok(())
    }
    fn prevalidate(&self, event: &Event) -> Result<Validated, StoreError> {
        let snapshot = self.snapshot()?;
        let mut validated = Validated::admission(&snapshot, &self.crypto, event)?;
        if let Some(payment) = &validated.payment {
            // Exact already-applied originals use their retained terminal
            // result; a second prefix selection is not a new admission gate.
            if snapshot.applied_checked(payment.tx_id())?.is_none() {
                if let Some(claim) = payment.nam().and_then(|payment| payment.dpos_claim()) {
                    // Capture's origin is constructed only at its actual next
                    // native application boundary; its Reserve check itself
                    // performs no prefix hash. The native evaluator owns that
                    // separate current-H preparation outside the writer lock.
                    if claim.statement().action != cec_nam::dpos::Action::CaptureReserve {
                        let staking = snapshot.staking().ok_or(StoreError::Configuration)?;
                        if let Some(mut work) = staking
                            .prepare_statement_history(claim.statement())
                            .map_err(cec_ledger::LedgerError::Staking)?
                        {
                            while !work
                                .step(cec_ledger::staking::HISTORY_WORK_ROWS)
                                .map_err(cec_ledger::LedgerError::Staking)?
                            {
                            }
                            let receipt =
                                work.finish().map_err(cec_ledger::LedgerError::Staking)?;
                            staking
                                .accept_history_receipt(receipt.clone())
                                .map_err(cec_ledger::LedgerError::Staking)?;
                            validated.history_receipt = Some(receipt);
                        }
                    }
                }
            }
        }
        let extra = validated
            .payment
            .iter()
            .chain(validated.target.iter())
            .chain(
                validated
                    .group
                    .iter()
                    .flat_map(|(entry, _)| entry.payments().iter()),
            )
            .map(|payment| payment.bytes())
            .collect::<Vec<_>>();
        self.prepare_financial_accounting_history_with_receipt(
            &extra,
            validated.prepared.as_ref(),
            validated.history_receipt.as_ref(),
        )?;
        Ok(validated)
    }
    fn check_request_size(&self, payment: usize, extra: usize) -> Result<(), StoreError> {
        let g = self.lock()?;
        let limits = g.state.ledger.descriptor().limits();
        if payment > limits.max_transaction_bytes || extra > limits.max_frame_bytes {
            return Err(StoreError::Limit);
        }
        Ok(())
    }
    /// Read-only collector hint. Only finish_reserve owns the decisive check.
    pub fn reservation_admitted(&self, payment: &[u8]) -> Result<bool, StoreError> {
        let g = self.lock()?;
        Ok(g.state.ledger.reservation_admitted(payment)?)
    }
    pub fn reserve(&self, payment: &[u8]) -> Result<VoteOutcome, StoreError> {
        self.require_network_admission()?;
        self.check_request_size(payment.len(), 0)?;
        let retained_live_original = {
            let g = self.lock()?;
            let ledger = &g.state.ledger;
            let descriptor = ledger.descriptor();
            let tx = descriptor.payment_id(payment)?;
            if !g.state.intents.contains(&(Phase::Reserve, tx)) {
                g.check_new_intent()?;
                false
            } else if descriptor.dpos_b10_retained_live_local()
                && reserve_crosses_completed_handover(
                    g.state.local.signing_authority(Phase::Reserve, tx)?,
                    g.state.local.financial_authority_tag(),
                    g.state.local.authority_tag(),
                )
                && ledger.applied_checked(&tx)?.is_none()
            {
                if g.store.get("tx", &tx)?.as_deref() != Some(payment) {
                    return Err(StoreError::Integrity);
                }
                true
            } else {
                false
            }
        };
        if retained_live_original {
            // The old local intent cannot emit a vote for the new authority.
            // The continuation path reauthenticates the currently installed
            // handover, its learned facts, and admission under the writer lock.
            return self.continue_financial(Phase::Reserve, payment, None);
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
        g.state
            .ledger
            .require_reservation_admission(p.nam_candidate().ok_or(StoreError::Configuration)?)?;
        g.state
            .prime_native_checkpoint_event(&event, Some(&validated))?;
        let mut planned = g.state.local.clone();
        let outcome = if g.state.p8_completion(p)? {
            planned.reserve_completion(&facts(p))?
        } else {
            planned.reserve(&facts(p))?
        };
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
        g.state
            .prime_native_checkpoint_event(&event, Some(&validated))?;
        let mut planned = g.state.local.clone();
        let planned_outcome = if g.state.p8_completion(payment)? {
            planned.publish_completion(&facts(payment), reserve)?
        } else {
            planned.publish(&facts(payment), reserve)?
        };
        if g.state.ledger.descriptor().dpos_synthetic_candidate()
            && planned_outcome == Outcome::AlreadyCheckpointed
        {
            return Ok(VoteOutcome::AlreadyCheckpointed);
        }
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
    /// Retain independently authenticated public exclusion evidence. No vote,
    /// intent, delivery or reserve/leaf counter is created by this operation.
    pub fn learn_reservation(&self, payment: &[u8], rc: &[u8]) -> Result<(), StoreError> {
        self.require_network_admission()?;
        self.check_request_size(payment.len(), rc.len())?;
        let event = Event::LearnReservation {
            payment: payment.to_vec(),
            rc: rc.to_vec(),
        };
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        g.retain_reservation(&self.crypto, event, validated)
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
        // Also guard retained intents before emitting a first/recovered vote:
        // local duty knowledge and target Reserve do not grant permission.
        g.state.ledger.require_reservation_admission(
            validated
                .payment
                .as_ref()
                .and_then(|p| p.nam_candidate())
                .ok_or(StoreError::Configuration)?,
        )?;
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
    pub fn learn_receipt(&self, receipt: &[u8]) -> Result<(), StoreError> {
        self.check_request_size(0, receipt.len())?;
        let event = Event::Receipt(receipt.to_vec());
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        validated.check_current(&g.state.ledger, &event)?;
        g.persist(&self.crypto, event, Some(&validated))?;
        Ok(())
    }
    pub fn pending_votes(&self) -> Result<Vec<PendingVote>, StoreError> {
        let g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() || g.state.terminal_fenced()
        {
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
        if g.failed || g.state.integrity_halt || g.state.local.halted() || g.state.terminal_fenced()
        {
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
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        let delivered = match g.state.outbox.get(&id) {
            Some(vote) => vote.delivered,
            None if g
                .state
                .ledger
                .descriptor()
                .dpos_b10_retained_frontier_local() =>
            {
                let history = &g.state.financial.history;
                if let Some((_, vote)) = history.vote(id)? {
                    vote.delivered
                } else if g.state.ledger.descriptor().dpos_synthetic_candidate() {
                    history
                        .retired_ordinary_vote(id)?
                        .ok_or(StoreError::NotFound)?
                        .delivered
                } else {
                    return Err(StoreError::NotFound);
                }
            }
            None => return Err(StoreError::NotFound),
        };
        if delivered {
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
        self.prepare_financial_accounting_history(&[], Some(&prepared))?;
        let proposed = record_for(&prepared, engine_block_hash)?;
        let mut g = self.lock()?;
        if let Some(old) = g.checkpoint_lookup(proposed.height)? {
            let mut compare = old.clone();
            compare.committed = false;
            if compare == proposed {
                return Ok(old.clone());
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
        if snapshot.staking().is_none() {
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
        self.prepare_financial_accounting_history(&[], None)?;
        {
            let g = self.lock()?;
            if g.state.ledger.descriptor().dpos_b10_retained_local() {
                if g.state.ledger.state_hash() != snapshot.state_hash() {
                    return Err(StoreError::Busy);
                }
                if g.state.ledger.descriptor().dpos_synthetic_candidate() {
                    g.check_retained_live_execution(height)?;
                }
                g.check_retained_storage(&g.state, None)?;
                g.install_retained_publication_budget()?;
            }
        }
        let prepared = match native_input {
            Some(input) => {
                let source = snapshot.state_hash();
                snapshot.prepare_with_native_context_with_history_scheduler(
                    &self.crypto,
                    context,
                    entries,
                    input,
                    |mut preparation| {
                        loop {
                            // The snapshot and cursor remain immutable. This
                            // brief lock checks live ownership only; no history
                            // read/hash step runs while WriterGuard is held.
                            {
                                let current = self
                                    .lock()
                                    .map_err(|_| cec_ledger::LedgerError::PublicStateCorrupt)?;
                                if current.state.ledger.state_hash() != source {
                                    return Err(cec_ledger::LedgerError::Height);
                                }
                            }
                            if preparation
                                .step(cec_ledger::staking::HISTORY_WORK_ROWS)
                                .map_err(cec_ledger::LedgerError::Staking)?
                            {
                                break;
                            }
                            std::thread::yield_now();
                        }
                        preparation
                            .finish()
                            .map_err(cec_ledger::LedgerError::Staking)
                    },
                )?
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
        self.prepare_financial_accounting_history(&[], None)?;
        let mut g = self.lock()?;
        let old = g.checkpoint_lookup(height)?.ok_or(StoreError::NotFound)?;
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
        self.lock()?.checkpoint_lookup(height)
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
            if g.state.ledger.descriptor().financial_handover_enabled()
                && (!g.state.vote_permitted(phase, tx) || !g.state.current_intent(phase, tx))
            {
                return Err(StoreError::SigningHalted);
            }
        }
        if g.state
            .ledger
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            return g.native_artifact(family, key);
        }
        g.store.get(family, key)
    }
    /// Read exact historical duty knowledge without an emission check. Absence
    /// is established from retained authenticated state, never from a refusal to
    /// emit a current vote. Integrity/read failures remain errors, not zeroes.
    /// This method does not sign, persist, recover an intent or expose a vote.
    pub fn historical_payment_duties(&self, tx: Id) -> Result<HistoricalPaymentDuties, StoreError> {
        let g = self.lock()?;
        Self::historical_payment_duties_locked(&g, tx)
    }

    fn historical_payment_duties_locked(
        g: &Inner,
        tx: Id,
    ) -> Result<HistoricalPaymentDuties, StoreError> {
        if g.failed || g.state.integrity_halt {
            return Err(StoreError::SigningHalted);
        }
        if g.state.ledger.descriptor().dpos_synthetic_candidate()
            && let Some(duties) = g.state.financial.history.settled_dependency(tx)?
        {
            return Ok(duties);
        }
        g.state.active_payment_duties(tx)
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
            && matches!(kind, ArtifactKind::ReserveVote | ArtifactKind::PublishVote)
        {
            return Err(StoreError::FastPathDisabled);
        }
        if g.failed && matches!(kind, ArtifactKind::ReserveVote | ArtifactKind::PublishVote) {
            return Err(StoreError::SigningHalted);
        }
        match kind {
            ArtifactKind::Payment => Ok(g.payment_data(tx)?.into_iter().collect()),
            ArtifactKind::ReserveVote | ArtifactKind::PublishVote => {
                let phase = if kind == ArtifactKind::ReserveVote {
                    Phase::Reserve
                } else {
                    Phase::Publish
                };
                if g.state.ledger.descriptor().financial_handover_enabled()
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
            if !g.state.ledger.applied_checked(&tx)?.is_some() {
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
            if g.state.ledger.applied_checked(tx)?.is_some()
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

impl DurableWriter {
    /// Read one authenticated transition under the same state lock. This does
    /// not seal it: the controller distributes these exact bytes to all old slots.
    pub fn selected_financial_transition(
        &self,
    ) -> Result<(cec_core::handover::Transition, bool), StoreError> {
        let g = self.lock()?;
        g.state.require_handover()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        let transition = g.state.financial_transition()?;
        g.state.transition_rosters(&transition)?;
        let pending = g.state.checked_pending_financial_transition()?;
        if pending.is_some_and(|pinned| pinned != &transition) {
            return Err(StoreError::Integrity);
        }
        Ok((transition, pending.is_some()))
    }

    /// Public transition metadata only; no private signing rows are exposed.
    pub fn pending_financial_transition(
        &self,
    ) -> Result<Option<cec_core::handover::Transition>, StoreError> {
        let g = self.lock()?;
        g.state.require_handover()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        Ok(g.state.checked_pending_financial_transition()?.cloned())
    }
}

#[cfg(test)]
#[path = "backlog_tests.rs"]
mod backlog_tests;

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
        authority_response_case(false);
    }
    #[test]
    #[ignore = "genuine durable cached vote with injected checked expiry; no r2 activation"]
    fn s08_expired_operational_clock_refuses_cached_and_delivered_signed_emission() {
        authority_response_case(true);
    }
    fn authority_response_case(emission_only: bool) {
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
            if emission_only && !signed {
                continue;
            }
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
                        admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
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
                let pending = match writer.reserve(&a).unwrap() {
                    VoteOutcome::Vote(vote) => vote,
                    _ => panic!("expected actual durable vote"),
                };
                writer.validate_signed_vote_emission(&pending.vote).unwrap();
                if emission_only {
                    use cec_core::pndr_swaps_s08_extension::{
                        CLOCK_SCHEMA, DECISION_SHA256, RUN_ROOT, VerifiedOperationalExtension,
                        approved_permit_bytes,
                    };
                    let extension =
                        VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap())
                            .unwrap();
                    let unix = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        - 9001;
                    let selection = [53; 32];
                    let raw = cj::encode(&json!({"schema":CLOCK_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),
                        "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(extension.permit_sha256()),
                        "boot_id":fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim(),
                        "started_monotonic_ns":1,"action_deadline_monotonic_ns":8_400_000_000_001u64,"deadline_monotonic_ns":9_000_000_000_001u64,
                        "start_unix":unix,"action_deadline_unix":unix+8400,"deadline_unix":unix+9000,"budget_seconds":9000,"cleanup_reserve_seconds":600})).unwrap();
                    let expired = extension.verify_clock_binding(&raw, selection).unwrap();
                    let before = writer
                        .lock()
                        .unwrap()
                        .state
                        .votes
                        .get(&(pending.vote.phase, pending.vote.tx))
                        .unwrap()
                        .clone();
                    writer.lock().unwrap().state.emission_clock_probe =
                        Some((extension.clone(), expired.clone()));
                    assert!(matches!(
                        writer.validate_signed_vote_emission(&pending.vote),
                        Err(StoreError::Core(cec_core::Error::InvalidAuthorization))
                    ));
                    writer.lock().unwrap().state.emission_clock_probe = None;
                    writer.mark_delivered(pending.id).unwrap();
                    writer.validate_signed_vote_emission(&pending.vote).unwrap();
                    writer.lock().unwrap().state.emission_clock_probe = Some((extension, expired));
                    assert!(matches!(
                        writer.validate_signed_vote_emission(&pending.vote),
                        Err(StoreError::Core(cec_core::Error::InvalidAuthorization))
                    ));
                    let retained = writer
                        .lock()
                        .unwrap()
                        .state
                        .votes
                        .get(&(pending.vote.phase, pending.vote.tx))
                        .unwrap()
                        .clone();
                    assert_eq!(retained.vote, before.vote);
                    assert!(retained.delivered);
                    writer.lock().unwrap().state.emission_clock_probe = None;
                    writer.validate_signed_vote_emission(&pending.vote).unwrap();
                    drop(writer);
                    continue;
                }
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
            let before = writer.status().unwrap();
            let historical = writer.historical_payment_duties(a_id).unwrap();
            assert!(historical.has_duty());
            assert_eq!(historical.ordinary_intents, 1);
            assert_eq!(historical.ordinary_votes, u64::from(signed));
            assert_eq!(historical.ordinary_unsigned_intents, u64::from(!signed));
            assert_eq!(writer.status().unwrap(), before);
            assert!(
                !writer
                    .historical_payment_duties([0xab; 32])
                    .unwrap()
                    .has_duty()
            );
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

/// Explicitly opted-in stopped-history COPY validation. It never launches a
/// service, signs a vote, opens the original database, or creates a run clock.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod operational_copy_tests {
    use super::*;
    use cec_core::{
        cj,
        pndr_swaps_s08_extension::{self as extension, VerifiedOperationalExtension},
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::Path,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    fn hash_file(path: &Path, limit: Option<u64>) -> Id {
        let mut file = fs::File::open(path)
            .unwrap()
            .take(limit.unwrap_or(u64::MAX));
        let mut hash = Sha256::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let length = file.read(&mut buffer).unwrap();
            if length == 0 {
                break;
            }
            hash.update(&buffer[..length]);
        }
        hash.finalize().into()
    }
    fn inventory(path: &Path, root: &Path, result: &mut BTreeMap<PathBuf, (u64, u32, Id)>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        assert!(!metadata.file_type().is_symlink());
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                inventory(&entry.unwrap().path(), root, result);
            }
        } else {
            assert!(metadata.is_file());
            result.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (
                    metadata.len(),
                    metadata.permissions().mode(),
                    hash_file(path, None),
                ),
            );
        }
    }
    fn source_inventory(root: &Path) -> BTreeMap<PathBuf, (u64, u32, Id)> {
        let mut result = BTreeMap::new();
        for relative in [
            "native/app-state.json",
            "native/engine-genesis.json",
            "native/pndr-local-authorization.json",
            "native/validators/v000/identity",
            "native/validators/v000/cec-data",
        ] {
            inventory(&root.join(relative), root, &mut result);
        }
        result
    }
    fn copy_private(source: &Path, target: &Path) {
        let metadata = fs::symlink_metadata(source).unwrap();
        assert!(!metadata.file_type().is_symlink());
        if metadata.is_dir() {
            fs::DirBuilder::new().mode(0o700).create(target).unwrap();
            for entry in fs::read_dir(source).unwrap() {
                let entry = entry.unwrap();
                copy_private(&entry.path(), &target.join(entry.file_name()));
            }
        } else {
            assert!(metadata.is_file());
            let mut input = fs::File::open(source).unwrap();
            let mut output = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(target)
                .unwrap();
            fs::set_permissions(target, fs::Permissions::from_mode(0o600)).unwrap();
            std::io::copy(&mut input, &mut output).unwrap();
            output.flush().unwrap();
            output.sync_all().unwrap();
            let copied = output.metadata().unwrap();
            assert_ne!(
                (metadata.dev(), metadata.ino()),
                (copied.dev(), copied.ino())
            );
        }
    }
    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    fn fixture_clock(permit: &VerifiedOperationalExtension, selection: Id) -> serde_json::Value {
        // Leave 120 seconds for the unsigned append/idempotence checks; full
        // historical reopen then exercises an actually expired persisted clock.
        let uptime = fs::read_to_string("/proc/uptime").unwrap();
        let uptime = uptime.split_whitespace().next().unwrap();
        let (seconds, fraction) = uptime.split_once('.').unwrap();
        let mono = seconds.parse::<u64>().unwrap() * 1_000_000_000
            + fraction.parse::<u64>().unwrap() * 10u64.pow(9 - fraction.len() as u32);
        let start = mono
            .checked_sub(8280 * 1_000_000_000)
            .expect("fixture needs existing boot longer than 8280 seconds");
        let unix = unix_now() - 8280;
        serde_json::json!({"schema":extension::CLOCK_SCHEMA,"root":extension::RUN_ROOT,
            "owner_decision_sha256":extension::DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim(),
            "started_monotonic_ns":start,"action_deadline_monotonic_ns":start+8_400_000_000_000u64,
            "deadline_monotonic_ns":start+9_000_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+8400,"deadline_unix":unix+9000,"budget_seconds":9000,"cleanup_reserve_seconds":600})
    }
    fn genesis(copy: &Path, permit: &VerifiedOperationalExtension) -> Ledger {
        let app: serde_json::Value =
            serde_json::from_slice(&fs::read(copy.join("app-state.json")).unwrap()).unwrap();
        let descriptor = hex::decode(app["network_descriptor_hex"].as_str().unwrap()).unwrap();
        let nam = hex::decode(app["nam_genesis_hex"].as_str().unwrap()).unwrap();
        let context = permit.original_context();
        let trust = cec_ledger::InitializationTrust {
            descriptor: context.descriptor_identity,
            genesis: cec_nam::genesis::Trust {
                artifact: hex::decode(
                    "5be6c52cee0b441fc11f12b5339045a1b088b9584f1aa6a66e6afd9dfcc27f02",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                proof: context.nam.proof,
                policy: context.nam.policy,
            },
        };
        let crypto = NativeCrypto::new();
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        let mut ledger =
            Ledger::initialize_nam(&crypto, artifacts, &descriptor, &nam, &trust).unwrap();
        let binding = cec_ledger::native_context::NativeGenesisBinding::verify_bytes(
            &fs::read(copy.join("engine-genesis.json")).unwrap(),
            permit.engine_genesis_sha256(),
            &ledger,
        )
        .unwrap();
        ledger.bind_native_genesis(binding).unwrap();
        ledger
            .authorize_swaps_s08_local(
                &fs::read(copy.join("pndr-local-authorization.json")).unwrap(),
                permit.engine_genesis_sha256(),
            )
            .unwrap();
        ledger
    }
    fn validate_copy(root: &Path, copy: &Path) {
        let total = std::time::Instant::now();
        eprintln!(
            "S08_ACTIVATION_COPY clock_scope=ISOLATED_COPY_TEST_NOT_CONTINUATION stage=copy START"
        );
        for name in [
            "app-state.json",
            "engine-genesis.json",
            "pndr-local-authorization.json",
        ] {
            copy_private(&root.join("native").join(name), &copy.join(name));
        }
        for name in ["identity", "cec-data"] {
            copy_private(
                &root.join("native/validators/v000").join(name),
                &copy.join(name),
            );
        }
        eprintln!(
            "S08_ACTIVATION_COPY stage=copy END elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        let permit =
            VerifiedOperationalExtension::verify(&extension::approved_permit_bytes().unwrap())
                .unwrap();
        let initial = genesis(copy, &permit);
        let config = WriterConfig {
            database: copy.join("cec-data"),
            identity: copy.join("identity"),
        };
        let resources = WriterResourceLimits {
            max_journal_bytes: extension::JOURNAL_MAX_BYTES,
            ..Default::default()
        };
        // This is the complete ordinary private-history replay, not a public
        // reconstruction or a copied application-state substitute.
        eprintln!(
            "S08_ACTIVATION_COPY stage=original-private-replay START elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        let writer = DurableWriter::open_nam_with_operational_extension(
            config.clone(),
            initial.clone(),
            resources,
            Some(permit.clone()),
        )
        .unwrap();
        eprintln!(
            "S08_ACTIVATION_COPY stage=original-private-replay END elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        let before = writer.snapshot().unwrap();
        assert_eq!(before.height(), permit.anchor().height);
        assert_eq!(before.state_hash(), permit.anchor().state_hash);
        let staking_bytes = before.staking().unwrap().encode().unwrap();
        let (sequence, credit, batches, delta) = {
            let g = writer.lock().unwrap();
            assert_eq!(g.state.local.completed_handovers(), 8);
            assert!(g.state.local.operational_extension().is_none());
            (
                g.guard.committed_seq,
                g.state.financial.credit,
                g.guard.batches.len(),
                g.state.operational_extension_delta(&permit).unwrap(),
            )
        };
        assert!(delta > 0);
        let journal = config.identity.join("cec-continuity.bin");
        let prefix_length = fs::metadata(&journal).unwrap().len();
        let prefix = hash_file(&journal, None);
        let selection: Id =
            Sha256::digest(b"UNSIGNED_ISOLATED_S08_ACTIVATION_COPY_TEST_ONLY").into();
        let clock = fixture_clock(&permit, selection);
        let raw_clock = cj::encode(&clock).unwrap();
        // Actual capacity admission must refuse an unfunded append atomically.
        writer.lock().unwrap().state.financial.credit = extension::JOURNAL_MAX_BYTES;
        assert!(matches!(
            writer.activate_operational_extension(&permit, &raw_clock, selection),
            Err(StoreError::Busy)
        ));
        {
            let mut g = writer.lock().unwrap();
            assert_eq!(g.guard.committed_seq, sequence);
            assert!(g.state.local.operational_extension().is_none());
            g.state.financial.credit = credit;
        }
        eprintln!(
            "S08_ACTIVATION_COPY stage=unsigned-activation START elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        writer
            .activate_operational_extension(&permit, &raw_clock, selection)
            .unwrap();
        writer
            .activate_operational_extension(&permit, &raw_clock, selection)
            .unwrap();
        {
            let g = writer.lock().unwrap();
            assert_eq!(g.guard.committed_seq, sequence + 1);
            assert_eq!(g.guard.batches.len(), batches + 1);
            assert_eq!(g.state.financial.credit, credit.checked_add(delta).unwrap());
            assert_eq!(g.state.local.completed_handovers(), 8);
            assert_eq!(g.state.local.installed_transition_allowance(), 14);
            assert!(
                g.guard
                    .len()
                    .unwrap()
                    .checked_add(g.state.financial.credit)
                    .unwrap()
                    <= extension::JOURNAL_MAX_BYTES
            );
        }
        let mut changed = clock.clone();
        for field in [
            "started_monotonic_ns",
            "action_deadline_monotonic_ns",
            "deadline_monotonic_ns",
        ] {
            changed[field] = (changed[field].as_u64().unwrap() + 1_000_000_000).into();
        }
        for field in ["start_unix", "action_deadline_unix", "deadline_unix"] {
            changed[field] = (changed[field].as_u64().unwrap() + 1).into();
        }
        assert!(matches!(
            writer.activate_operational_extension(
                &permit,
                &cj::encode(&changed).unwrap(),
                selection
            ),
            Err(StoreError::Integrity)
        ));
        changed = clock.clone();
        changed["selection_sha256"] = hex::encode([37; 32]).into();
        assert!(matches!(
            writer.activate_operational_extension(
                &permit,
                &cj::encode(&changed).unwrap(),
                [37; 32]
            ),
            Err(StoreError::Integrity)
        ));
        let mut crossed: serde_json::Value =
            serde_json::from_slice(permit.canonical_bytes()).unwrap();
        crossed["anchor"]["state_hash"] = hex::encode([37; 32]).into();
        assert!(VerifiedOperationalExtension::verify(&cj::encode(&crossed).unwrap()).is_err());
        assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
        assert_eq!(
            writer
                .snapshot()
                .unwrap()
                .staking()
                .unwrap()
                .encode()
                .unwrap(),
            staking_bytes
        );
        assert_eq!(hash_file(&journal, Some(prefix_length)), prefix);
        drop(writer);
        let expires = clock["action_deadline_unix"].as_u64().unwrap();
        loop {
            let remaining = expires.saturating_add(1).saturating_sub(unix_now());
            if remaining == 0 {
                break;
            }
            eprintln!(
                "S08_ACTIVATION_COPY stage=fixture-expiry-wait remaining_seconds={remaining}"
            );
            std::thread::sleep(Duration::from_secs(remaining.min(60)));
        }
        eprintln!(
            "S08_ACTIVATION_COPY stage=expired-private-reopen START elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        // Replay uses only authenticated retained clock DATA. It must not ask
        // that its old effect interval is still live while reopening history.
        let writer = DurableWriter::open_nam_with_operational_extension(
            config,
            initial,
            resources,
            Some(permit.clone()),
        )
        .unwrap();
        assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
        assert_eq!(
            writer
                .snapshot()
                .unwrap()
                .staking()
                .unwrap()
                .encode()
                .unwrap(),
            staking_bytes
        );
        {
            let g = writer.lock().unwrap();
            assert_eq!(g.guard.committed_seq, sequence + 1);
            assert_eq!(g.state.financial.credit, credit + delta);
            assert_eq!(
                g.state
                    .operational_clock
                    .as_ref()
                    .unwrap()
                    .canonical_bytes(),
                raw_clock
            );
        }
        eprintln!(
            "S08_ACTIVATION_COPY stage=expired-private-reopen END elapsed_seconds={:.3}",
            total.elapsed().as_secs_f64()
        );
        assert!(permit.check_live_clock(&raw_clock, selection).is_err());
        assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
        let vote = writer
            .lock()
            .unwrap()
            .state
            .votes
            .values()
            .next()
            .expect("actual retained signed vote")
            .vote
            .clone();
        assert!(matches!(
            writer.validate_signed_vote_emission(&vote),
            Err(StoreError::Core(cec_core::Error::InvalidAuthorization))
        ));
        assert!(
            writer
                .activate_operational_extension(&permit, &raw_clock, selection)
                .is_err()
        );
        assert_eq!(hash_file(&journal, Some(prefix_length)), prefix);
    }
    #[test]
    #[ignore = "one explicitly selected closed-node COPY; full DATA replay, no writer or repair"]
    fn s08_closed_copy_read_only_replay_timing() {
        use std::{collections::BTreeSet, panic::AssertUnwindSafe, time::Instant};

        const COPY: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/build/c2r/operational-extension/read-only-replay-fixture";
        type FileImage = (u64, u64, u64, i64, i64, i64, i64, u32, u32, u32, u64);
        fn census(path: &Path, root: &Path, uid: u32, out: &mut BTreeMap<PathBuf, FileImage>) {
            let m = fs::symlink_metadata(path).unwrap();
            assert!(!m.file_type().is_symlink());
            assert!(m.is_file() || m.is_dir());
            assert_eq!(m.uid(), uid);
            assert_eq!(m.mode() & 0o077, 0, "fixture must be owner-only");
            if m.is_file() {
                assert_eq!(m.nlink(), 1, "fixture must not share original file inodes");
            }
            assert!(out.len() < 4096, "bounded single-node fixture required");
            out.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (
                    m.dev(),
                    m.ino(),
                    m.len(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                    m.mode(),
                    m.uid(),
                    m.gid(),
                    m.nlink(),
                ),
            );
            if m.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    census(&entry.unwrap().path(), root, uid, out);
                }
            }
        }

        let total = Instant::now();
        let selected = PathBuf::from(
            std::env::var_os("CEC_S08_REPLAY_FIXTURE")
                .expect("explicit closed-copy opt-in required"),
        );
        assert_eq!(selected, PathBuf::from(COPY));
        let copy = selected.canonicalize().unwrap();
        assert_eq!(copy, selected, "fixture aliases are forbidden");
        assert!(!copy.starts_with(extension::RUN_ROOT));
        check_private(&copy, true).unwrap();
        let uid = fs::symlink_metadata(&copy).unwrap().uid();
        let mut before = BTreeMap::new();
        census(&copy, &copy, uid, &mut before);
        let names = |path: &Path| {
            fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            names(&copy),
            [
                "fixture.json",
                "app-state.json",
                "engine-genesis.json",
                "pndr-local-authorization.json",
                "identity",
                "cec-data"
            ]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect()
        );
        assert_eq!(
            names(&copy.join("identity")),
            [std::ffi::OsString::from("cec-continuity.bin")].into()
        );
        let metadata_path = copy.join("fixture.json");
        assert!(fs::metadata(&metadata_path).unwrap().len() <= 16 * 1024);
        let metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(metadata_path).unwrap()).unwrap();
        assert_eq!(
            metadata
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            [
                "schema",
                "scope",
                "source_root",
                "source_node",
                "original_services_stopped",
                "expected_height",
                "expected_state_hash_hex",
                "expected_guard_public_key_hex",
                "expected_guard_sequence",
                "expected_guard_hash_hex"
            ]
            .into()
        );
        assert_eq!(
            metadata["schema"],
            "cec-swaps-s08-read-only-replay-fixture-v1"
        );
        assert_eq!(metadata["scope"], "COPIED_CLOSED_NODE_DATA_ONLY");
        assert_eq!(metadata["source_root"], extension::RUN_ROOT);
        assert_eq!(metadata["source_node"], "v000");
        assert_eq!(metadata["original_services_stopped"], true);
        let id = |field: &str| -> Id {
            let value: Id = hex::decode(metadata[field].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert_ne!(value, [0; 32]);
            value
        };
        let expected_height = metadata["expected_height"].as_u64().unwrap();
        let expected_state = id("expected_state_hash_hex");
        let expected_key = id("expected_guard_public_key_hex");
        let expected_sequence = metadata["expected_guard_sequence"].as_u64().unwrap();
        let expected_hash = id("expected_guard_hash_hex");
        assert!(
            (extension::ACTIVATION_HEIGHT..=extension::MAX_NATIVE_HEIGHT)
                .contains(&expected_height)
        );
        assert!(expected_sequence > 0);
        let mut guard_seconds = 0.0;
        let mut database_seconds = 0.0;
        let mut replay_seconds = 0.0;
        let mut setup_seconds = 0.0;
        let mut batches = 0usize;
        let mut verified = false;
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let permit =
                VerifiedOperationalExtension::verify(&extension::approved_permit_bytes().unwrap())
                    .unwrap();
            let initial = genesis(&copy, &permit)
                .with_operational_extension(permit)
                .unwrap();
            let resources = WriterResourceLimits {
                max_journal_bytes: extension::JOURNAL_MAX_BYTES,
                ..Default::default()
            };
            resources.check().unwrap();
            let mut crypto = NativeCrypto::new();
            crypto
                .configure_verification(resources.proof_workers, resources.queued_verifications)
                .unwrap();
            setup_seconds = total.elapsed().as_secs_f64();
            let guard_started = Instant::now();
            let declined =
                Guard::open_checked(&copy.join("identity/cec-continuity.bin"), |guard| {
                    guard_seconds = guard_started.elapsed().as_secs_f64();
                    assert!(guard.pending.is_none(), "pending recovery is forbidden");
                    // The checked parser can expose a truncated final frame to its
                    // callback. Require the exact complete header + prepare/commit
                    // frame sizes before accepting any DATA; never repair that tail.
                    let complete_length = guard
                        .batches
                        .iter()
                        .try_fold(80u64, |length, batch| {
                            length
                                .checked_add(batch.records.encoded_len())?
                                .checked_add(190)
                        })
                        .unwrap();
                    assert_eq!(guard.len()?, complete_length, "torn or trailing guard DATA");
                    assert_eq!(guard.public_key, expected_key);
                    assert_eq!(guard.committed_seq, expected_sequence);
                    assert_eq!(guard.committed_hash, expected_hash);
                    let mut state = State::new(
                        initial,
                        guard.public_key,
                        guard.nonce,
                        Some(&copy.join("identity")),
                        resources,
                    )?;
                    check_initialization(guard, &state, &crypto)?;

                    let database_started = Instant::now();
                    let diagnostics = copy.with_file_name(format!(
                        "read-only-replay-diagnostics-{}-{}",
                        std::process::id(),
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_nanos()
                    ));
                    let database =
                        crate::ForensicStore::open_existing(&copy.join("cec-data"), &diagnostics)?;
                    let mut expected = expected_image(&guard.batches)?;
                    for (index, family) in crate::COLUMN_FAMILIES.iter().enumerate() {
                        let index = u8::try_from(index).unwrap();
                        let range = expected.range((index, Vec::new())..(index + 1, Vec::new()));
                        let (rows, bytes) =
                            range.fold((0usize, 0usize), |(rows, bytes), ((_, key), value)| {
                                (
                                    rows.checked_add(1).unwrap(),
                                    bytes
                                        .checked_add(key.len())
                                        .unwrap()
                                        .checked_add(value.len())
                                        .unwrap(),
                                )
                            });
                        // Keep the existing bounded forensic reader. Unexpected
                        // rows/bytes and every native iterator error must refuse.
                        for (key, value) in database.rows(family, rows, bytes)? {
                            assert!(
                                expected
                                    .remove(&(index, key))
                                    .is_some_and(|want| want == value),
                                "database differs from authenticated guard records"
                            );
                        }
                    }
                    assert!(
                        expected.is_empty(),
                        "database is missing guard-derived records"
                    );
                    assert!(database.rows("default", 0, 0)?.is_empty());
                    drop(database);
                    database_seconds = database_started.elapsed().as_secs_f64();

                    let replay_started = Instant::now();
                    let mut publications = PublicationIndex::default();
                    for (index, batch) in guard.batches.iter().enumerate() {
                        let event = batch_event(batch)?;
                        let (records, _) = state.apply(&crypto, &event, batch.seq, None, None)?;
                        assert!(
                            records.records() == batch.records.records(),
                            "ordinary replay record mismatch at sequence {}",
                            batch.seq
                        );
                        publications.insert(index, batch, &event)?;
                    }
                    check_journal_headroom(
                        guard.len()?,
                        state.financial.credit,
                        resources.max_journal_bytes,
                    )?;
                    assert_eq!(state.ledger.height(), expected_height);
                    assert_eq!(state.ledger.state_hash(), expected_state);
                    replay_seconds = replay_started.elapsed().as_secs_f64();
                    batches = guard.batches.len();
                    verified = true;
                    // open_checked's documented callback runs before tail repair
                    // or returning a writable Guard. Always decline that capability,
                    // including after success; no key, writer or signer is created.
                    Err::<(), _>(StoreError::FastPathDisabled)
                });
            assert!(verified, "complete DATA verification did not finish");
            assert!(matches!(declined, Err(StoreError::FastPathDisabled)));
        }));
        let mut after = BTreeMap::new();
        census(&copy, &copy, uid, &mut after);
        assert_eq!(before, after, "fixture files or metadata changed");
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        let total_seconds = total.elapsed().as_secs_f64();
        eprintln!(
            "S08_READ_ONLY_REPLAY {}",
            serde_json::json!({
                "scope":"ONE_CLOSED_NODE_COPY_DATA_ONLY", "correctness":"PASS",
                "performance_target_seconds":60, "performance_target_met":total_seconds < 60.0,
                "total_seconds":total_seconds, "setup_seconds":setup_seconds,
                "guard_seconds":guard_seconds, "database_seconds":database_seconds,
                "replay_seconds":replay_seconds, "height":expected_height, "batches":batches,
                "fixture_unchanged":true, "writer_opened":false, "repair_permitted":false,
                "new_signatures":0, "new_proofs":0, "new_native_blocks":0,
                "test_reference_equivalence":true, "filesystem_cache":"UNCONTROLLED"
            })
        );
    }

    #[test]
    #[ignore = "explicit stopped r2 history COPY, about 5GiB disk plus complete replay twice; never signs"]
    fn s08_actual_stopped_anchor_unsigned_activation_reopen_copy() {
        let selected = std::env::var_os("CEC_S08_OPERATIONAL_COPY_ROOT")
            .expect("explicit opt-in source root required");
        let root = PathBuf::from(selected).canonicalize().unwrap();
        assert_eq!(
            root,
            PathBuf::from(extension::RUN_ROOT).canonicalize().unwrap()
        );
        let original_clock = root.join("s08-operational-extension-started-r4.json");
        assert!(
            !original_clock.exists(),
            "original operational clock must remain absent"
        );
        eprintln!(
            "S08_ACTIVATION_COPY clock_scope=ISOLATED_COPY_TEST_NOT_CONTINUATION stage=source-fingerprint START"
        );
        let original = source_inventory(&root);
        eprintln!(
            "S08_ACTIVATION_COPY stage=source-fingerprint END original_files={} original_bytes={}",
            original.len(),
            original.values().map(|row| row.0).sum::<u64>()
        );
        let mut random = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
        let copy = std::env::temp_dir().join(format!(
            "cec-s08-unsigned-activation-copy-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
        let result = std::panic::catch_unwind(|| validate_copy(&root, &copy));
        assert!(
            !original_clock.exists(),
            "test must never create original operational clock"
        );
        eprintln!("S08_ACTIVATION_COPY stage=source-refingerprint START");
        assert_eq!(
            source_inventory(&root),
            original,
            "original stopped inputs changed"
        );
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        fs::remove_dir_all(&copy).unwrap();
        eprintln!(
            "S08_ACTIVATION_COPY clock_scope=ISOLATED_COPY_TEST_NOT_CONTINUATION status=PASS original_inputs_unchanged=true new_signatures=0 new_native_blocks=0"
        );
    }
}

#[cfg(test)]
mod operational_effect_lease_tests {
    use super::*;
    use cec_core::{
        cj,
        pndr_swaps_s08_extension::{
            self as ext, OperationalCheckpoint, VerifiedOperationalExtension,
        },
    };
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn s08_operational_effect_lease_data_survives_guard_store_reopen_without_reset() {
        // Genuine checked time DATA and real Guard/Store durability. The tuple
        // is the independently checked stopped checkpoint; this component does
        // not forge its ledger, activate r2, or claim financial authority.
        let permit =
            VerifiedOperationalExtension::verify(&ext::approved_permit_bytes().unwrap()).unwrap();
        let old_selection = [42; 32];
        let selection = [45; 32];
        let old_raw = cj::encode(&serde_json::json!({"schema":ext::CLOCK_SCHEMA,"root":ext::RUN_ROOT,"owner_decision_sha256":ext::DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([43;32]),"selection_sha256":hex::encode(old_selection),"permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":"component-expired-boot",
            "started_monotonic_ns":1,"action_deadline_monotonic_ns":8_400_000_000_001u64,"deadline_monotonic_ns":9_000_000_000_001u64,
            "start_unix":1,"action_deadline_unix":8401,"deadline_unix":9001,"budget_seconds":9000,"cleanup_reserve_seconds":600})).unwrap();
        let old = permit
            .verify_clock_binding(&old_raw, old_selection)
            .unwrap();
        let mut new = serde_json::json!({"schema":ext::CLOCK_LEASE_SCHEMA,"root":ext::RUN_ROOT,"owner_decision_sha256":ext::DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([44;32]),"selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":"component-expired-boot",
            "started_monotonic_ns":2,"action_deadline_monotonic_ns":10_200_000_000_002u64,"deadline_monotonic_ns":10_800_000_000_002u64,
            "start_unix":2,"action_deadline_unix":10202,"deadline_unix":10802,"budget_seconds":10800,"cleanup_reserve_seconds":600,
            "master_authorization_sha256":ext::EFFECT_MASTER_SHA256,"run_ordinal":2,"predecessor_clock_sha256":hex::encode(old.clock_sha256()),
            "checkpoint_height":ext::EFFECT_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":ext::EFFECT_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":ext::EFFECT_CHECKPOINT_STATE_HEX});
        let checkpoint = OperationalCheckpoint {
            height: ext::EFFECT_CHECKPOINT_HEIGHT,
            block_hash: fixed_id(ext::EFFECT_CHECKPOINT_BLOCK_HEX),
            state_hash: fixed_id(ext::EFFECT_CHECKPOINT_STATE_HEX),
        };
        let raw = cj::encode(&new).unwrap();
        let next =
            checked_operational_effect_lease(&permit, &old, &raw, selection, checkpoint).unwrap();
        assert!(next.check_live(&permit).is_err());
        assert!(
            checked_operational_effect_lease(&permit, &next, &raw, selection, checkpoint).is_err()
        );
        let mut crossed = checkpoint;
        crossed.state_hash = [8; 32];
        assert!(checked_operational_effect_lease(&permit, &old, &raw, selection, crossed).is_err());
        new["predecessor_clock_sha256"] = hex::encode([9; 32]).into();
        assert!(
            checked_operational_effect_lease(
                &permit,
                &old,
                &cj::encode(&new).unwrap(),
                selection,
                checkpoint
            )
            .is_err()
        );

        let selection3 = [46; 32];
        let mut third = serde_json::from_slice::<serde_json::Value>(&raw).unwrap();
        third["schema"] = ext::CLOCK_RUN3_SCHEMA.into();
        third["selection_sha256"] = hex::encode(selection3).into();
        third["run_ordinal"] = 3.into();
        third["predecessor_clock_sha256"] = hex::encode(next.clock_sha256()).into();
        third["checkpoint_height"] = ext::RUN3_CHECKPOINT_HEIGHT.into();
        third["checkpoint_block_hash_hex"] = ext::RUN3_CHECKPOINT_BLOCK_HEX.into();
        third["checkpoint_state_hash_hex"] = ext::RUN3_CHECKPOINT_STATE_HEX.into();
        third["started_monotonic_ns"] = 3.into();
        third["action_deadline_monotonic_ns"] = 10_200_000_000_003u64.into();
        third["deadline_monotonic_ns"] = 10_800_000_000_003u64.into();
        third["start_unix"] = 3.into();
        third["action_deadline_unix"] = 10203.into();
        third["deadline_unix"] = 10803.into();
        let checkpoint3 = OperationalCheckpoint {
            height: ext::RUN3_CHECKPOINT_HEIGHT,
            block_hash: fixed_id(ext::RUN3_CHECKPOINT_BLOCK_HEX),
            state_hash: fixed_id(ext::RUN3_CHECKPOINT_STATE_HEX),
        };
        let raw3 = cj::encode(&third).unwrap();
        let run3 = checked_operational_effect_lease(&permit, &next, &raw3, selection3, checkpoint3)
            .unwrap();
        assert!(run3.check_live(&permit).is_err());
        assert!(
            checked_operational_effect_lease(&permit, &old, &raw3, selection3, checkpoint3)
                .is_err()
        );
        assert!(
            checked_operational_effect_lease(&permit, &next, &raw3, selection3, checkpoint)
                .is_err()
        );
        assert!(
            checked_operational_effect_lease(&permit, &run3, &raw3, selection3, checkpoint3)
                .is_err()
        );
        assert_ne!(
            operational_effect_lease_key(&next).unwrap(),
            operational_effect_lease_key(&run3).unwrap()
        );

        let selection4 = [47; 32];
        let mut fourth = third.clone();
        fourth["schema"] = ext::CLOCK_RUN4_SCHEMA.into();
        fourth["selection_sha256"] = hex::encode(selection4).into();
        fourth["run_ordinal"] = 4.into();
        fourth["predecessor_clock_sha256"] = ext::RUN4_PREDECESSOR_CLOCK_SHA256.into();
        let raw4 = cj::encode(&fourth).unwrap();
        let run4 = permit.verify_clock_binding(&raw4, selection4).unwrap();
        assert_eq!(
            operational_effect_lease_key(&run4).unwrap(),
            b"swaps-s08-operational-effect-lease-4"
        );
        assert_ne!(
            operational_effect_lease_key(&next).unwrap(),
            operational_effect_lease_key(&run4).unwrap()
        );
        assert_ne!(
            operational_effect_lease_key(&run3).unwrap(),
            operational_effect_lease_key(&run4).unwrap()
        );
        assert!(run4.check_live(&permit).is_err());
        // The actual R5 installed hash is mandatory. These synthetic second
        // and third clocks cannot stand in for that native predecessor.
        assert!(
            checked_operational_effect_lease(&permit, &next, &raw4, selection4, checkpoint3)
                .is_err()
        );
        assert!(
            checked_operational_effect_lease(&permit, &run3, &raw4, selection4, checkpoint3)
                .is_err()
        );

        let successor =
            VerifiedOperationalExtension::verify(&ext::approved_successor_permit_bytes().unwrap())
                .unwrap();
        let selection5 = [48; 32];
        let mut fifth = fourth.clone();
        fifth["schema"] = ext::CLOCK_RUN5_SCHEMA.into();
        fifth["selection_sha256"] = hex::encode(selection5).into();
        fifth["permit_sha256"] = hex::encode(successor.permit_sha256()).into();
        fifth["run_ordinal"] = 5.into();
        fifth["predecessor_clock_sha256"] = ext::RUN5_PREDECESSOR_CLOCK_SHA256.into();
        fifth["checkpoint_height"] = ext::RUN5_CHECKPOINT_HEIGHT.into();
        fifth["checkpoint_block_hash_hex"] = ext::RUN5_CHECKPOINT_BLOCK_HEX.into();
        fifth["checkpoint_state_hash_hex"] = ext::RUN5_CHECKPOINT_STATE_HEX.into();
        let raw5 = cj::encode(&fifth).unwrap();
        let run5 = successor.verify_clock_binding(&raw5, selection5).unwrap();
        assert_eq!(
            operational_effect_lease_key(&run5).unwrap(),
            b"swaps-s08-operational-effect-lease-5"
        );
        assert!(run5.check_live(&successor).is_err());
        assert!(run5.check_successor_of(&run4).is_err()); // synthetic fourth clock is not installed r2 R4
        let mut random = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
        let root = std::env::temp_dir().join(format!(
            "cec-s08-effect-lease-data-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
        let guard_path = identity.directory().join("cec-continuity.bin");
        let public = identity.public_key();
        let (mut guard, ()) = Guard::open_checked(&guard_path, |g| {
            g.require_pristine()?;
            if g.public_key != public {
                return Err(StoreError::Integrity);
            }
            Ok(())
        })
        .unwrap();
        let mut store = Store::create(&root.join("database")).unwrap();
        let persist = |store: &mut Store, guard: &mut Guard, rows: Vec<Record>| {
            let rows = codec::CheckedRecords::new(rows).unwrap();
            let batch = guard.prepare(&rows).unwrap();
            store
                .write_records(batch.records.records(), batch.seq, batch.hash)
                .unwrap();
            guard.commit().unwrap();
        };
        persist(
            &mut store,
            &mut guard,
            vec![
                Record::new("meta", b"base-clock", old_raw.clone()),
                Record::new("meta", b"ledger", checkpoint.state_hash),
                Record::new("meta", b"credit", 31u64.to_le_bytes()),
                Record::new("meta", b"handover-count", [8]),
            ],
        );
        let prefix = fs::read(&guard_path).unwrap();
        let event = Event::OperationalEffectLease {
            permit_identity: permit.identity(),
            selection,
            clock: raw.clone(),
        };
        persist(
            &mut store,
            &mut guard,
            vec![
                Record::new("meta", codec::event_key(2), event.encode().unwrap()),
                Record::new(
                    "meta",
                    operational_effect_lease_key(&next).unwrap(),
                    raw.clone(),
                ),
            ],
        );
        let prefix2 = fs::read(&guard_path).unwrap();
        let event3 = Event::OperationalEffectLease {
            permit_identity: permit.identity(),
            selection: selection3,
            clock: raw3.clone(),
        };
        persist(
            &mut store,
            &mut guard,
            vec![
                Record::new("meta", codec::event_key(3), event3.encode().unwrap()),
                Record::new(
                    "meta",
                    operational_effect_lease_key(&run3).unwrap(),
                    raw3.clone(),
                ),
            ],
        );
        // Persist the verified fourth-clock DATA in its distinct namespace.
        // This is not a fourth native transition from the synthetic Run3 row.
        let prefix3 = fs::read(&guard_path).unwrap();
        persist(
            &mut store,
            &mut guard,
            vec![Record::new(
                "meta",
                operational_effect_lease_key(&run4).unwrap(),
                raw4.clone(),
            )],
        );
        assert!(fs::read(&guard_path).unwrap().starts_with(&prefix3));
        let prefix4 = fs::read(&guard_path).unwrap();
        persist(
            &mut store,
            &mut guard,
            vec![
                Record::new(
                    "meta",
                    operational_effect_lease_key(&run5).unwrap(),
                    raw5.clone(),
                ),
                Record::new(
                    "meta",
                    b"swaps-s08-operational-extension-run5",
                    successor.canonical_bytes().to_vec(),
                ),
            ],
        );
        assert!(fs::read(&guard_path).unwrap().starts_with(&prefix4));
        let prefix5 = fs::read(&guard_path).unwrap();
        let mut further = Vec::new();
        for ordinal in 6..=10 {
            let mut wire = fifth.clone();
            wire["schema"] = ext::CLOCK_FURTHER_SCHEMA.into();
            wire["master_authorization_sha256"] = ext::FURTHER_MASTER_SHA256.into();
            wire["run_ordinal"] = ordinal.into();
            wire["predecessor_clock_sha256"] = ext::FURTHER_PREDECESSOR_CLOCK_SHA256.into();
            wire["checkpoint_height"] = ext::FURTHER_CHECKPOINT_HEIGHT.into();
            wire["checkpoint_block_hash_hex"] = ext::FURTHER_CHECKPOINT_BLOCK_HEX.into();
            wire["checkpoint_state_hash_hex"] = ext::FURTHER_CHECKPOINT_STATE_HEX.into();
            let raw = cj::encode(&wire).unwrap();
            let clock = successor.verify_clock_binding(&raw, selection5).unwrap();
            let key = operational_effect_lease_key(&clock).unwrap();
            assert_ne!(key, operational_effect_lease_key(&run5).unwrap());
            persist(
                &mut store,
                &mut guard,
                vec![Record::new("meta", key, raw.clone())],
            );
            further.push((key, raw));
        }
        assert!(fs::read(&guard_path).unwrap().starts_with(&prefix5));
        // Exercise the exact production key selector for all original
        // Transfer clocks. Keep the failed allowance separate from installed
        // predecessor history; these are checked DATA rows, not a fabricated
        // native transition or a live lease on the original r2 writer.
        let tail = VerifiedOperationalExtension::verify(
            &ext::approved_tail_successor_permit_bytes().unwrap(),
        )
        .unwrap();
        let mut contacts: Vec<(
            &'static [u8],
            Event,
            cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
            Id,
        )> = Vec::new();
        for ordinal in [11u8, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24] {
            let contact_selection = if ordinal == 23 {
                fixed_id(ext::CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 22 {
                fixed_id(ext::CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 21 {
                fixed_id(ext::CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 12 {
                fixed_id(ext::STORE_CORRECTION_ORIGINAL_SELECTION_SHA256)
            } else if ordinal == 13 {
                fixed_id(ext::CONTACT_NS3_FAILED_SELECTION_SHA256)
            } else if ordinal == 14 {
                fixed_id(ext::CONTACT_NS4_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 15 {
                fixed_id(ext::CONTACT_NS5_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 20 {
                fixed_id(ext::CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 19 {
                fixed_id(ext::CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 18 {
                fixed_id(ext::CONTACT_NS8_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 17 {
                fixed_id(ext::CONTACT_NS7_PREDECESSOR_SELECTION_SHA256)
            } else if ordinal == 16 {
                fixed_id(ext::CONTACT_NS6_PREDECESSOR_SELECTION_SHA256)
            } else {
                [ordinal; 32]
            };
            let mut wire = serde_json::json!({
                "schema":ext::CLOCK_CONTACT_SCHEMA,"root":ext::RUN_ROOT,
                "owner_decision_sha256":ext::DECISION_SHA256,
                "time_owner_decision_sha256":ext::CONTACT_MASTER_SHA256,
                "selection_sha256":hex::encode(contact_selection),
                "permit_sha256":hex::encode(tail.permit_sha256()),
                "boot_id":"component-expired-boot","started_monotonic_ns":1,
                "action_deadline_monotonic_ns":6_600_000_000_001u64,
                "deadline_monotonic_ns":7_200_000_000_001u64,
                "start_unix":1794497000u64,"action_deadline_unix":1794503600u64,
                "deadline_unix":1794504200u64,"budget_seconds":7200,
                "cleanup_reserve_seconds":600,
                "master_authorization_sha256":ext::CONTACT_MASTER_SHA256,
                "run_ordinal":ordinal,
                "predecessor_clock_sha256":ext::CONTACT_PREDECESSOR_CLOCK_SHA256,
                "checkpoint_height":5001,
                "checkpoint_block_hash_hex":"b081a6c4b1fd44c37d64a815df4962f0ea0a25778b7bcebe48ad8440f902361d",
                "checkpoint_state_hash_hex":"6b4f98aeacc10bd79fbd3d7f01336da01b5cec1edbd4d09d467b4b805f5d25af",
            });
            if ordinal == 12 {
                wire["schema"] = ext::CLOCK_CONTACT_SUCCESSOR_SCHEMA.into();
                wire["time_owner_decision_sha256"] =
                    ext::CONTACT_SUCCESSOR_TIME_OWNER_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_FAILED_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] = ext::CONTACT_FAILED_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_FAILED_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
            }
            if ordinal == 12 {
                // Exact historical public clock bytes bind the actual installed
                // lease digest; no original wallet, journal or clock is opened.
                wire["selection_sha256"] = ext::STORE_CORRECTION_ORIGINAL_SELECTION_SHA256.into();
                wire["boot_id"] = "819bdb0f-a9ea-4c04-996e-e34ec934acdc".into();
                wire["started_monotonic_ns"] = 787807046530194u64.into();
                wire["action_deadline_monotonic_ns"] = 794407046530194u64.into();
                wire["deadline_monotonic_ns"] = 795007046530194u64.into();
                wire["start_unix"] = 1794498848u64.into();
                wire["action_deadline_unix"] = 1794505448u64.into();
                wire["deadline_unix"] = 1794506048u64.into();
            } else if ordinal == 13 {
                wire["schema"] = ext::CLOCK_CONTACT_NS2_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS2_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS2_FAILED_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS2_FAILED_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] = ext::CONTACT_NS2_FAILED_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS2_FAILED_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS2_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS2_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS2_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "819bdb0f-a9ea-4c04-996e-e34ec934acdc".into();
                wire["started_monotonic_ns"] = 792944913584433u64.into();
                wire["action_deadline_monotonic_ns"] = 799544913584433u64.into();
                wire["deadline_monotonic_ns"] = 800144913584433u64.into();
                wire["start_unix"] = 1794503986u64.into();
                wire["action_deadline_unix"] = 1794510586u64.into();
                wire["deadline_unix"] = 1794511186u64.into();
            } else if ordinal == 14 {
                wire["schema"] = ext::CLOCK_CONTACT_NS3_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS3_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS3_FAILED_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS3_FAILED_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] = ext::CONTACT_NS3_FAILED_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS3_FAILED_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS3_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS3_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS3_CHECKPOINT_STATE_HEX.into();
                // Exact installed NS3 clock DATA makes the next transition
                // exercise the real predecessor digest without retained I/O.
                wire["boot_id"] = "819bdb0f-a9ea-4c04-996e-e34ec934acdc".into();
                wire["started_monotonic_ns"] = 806048897507099u64.into();
                wire["action_deadline_monotonic_ns"] = 812648897507099u64.into();
                wire["deadline_monotonic_ns"] = 813248897507099u64.into();
                wire["start_unix"] = 1794517090u64.into();
                wire["action_deadline_unix"] = 1794523690u64.into();
                wire["deadline_unix"] = 1794524290u64.into();
            } else if ordinal == 15 {
                wire["schema"] = ext::CLOCK_CONTACT_NS4_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS4_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS4_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS4_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS4_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS4_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS4_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 4863382238861u64.into();
                wire["action_deadline_monotonic_ns"] = 11463382238861u64.into();
                wire["deadline_monotonic_ns"] = 12063382238861u64.into();
                wire["start_unix"] = 1794542344u64.into();
                wire["action_deadline_unix"] = 1794548944u64.into();
                wire["deadline_unix"] = 1794549544u64.into();
            } else if ordinal == 16 {
                wire["schema"] = ext::CLOCK_CONTACT_NS5_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS5_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS5_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS5_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS5_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS5_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS5_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 26641206482125u64.into();
                wire["action_deadline_monotonic_ns"] = 33241206482125u64.into();
                wire["deadline_monotonic_ns"] = 33841206482125u64.into();
                wire["start_unix"] = 1794564122u64.into();
                wire["action_deadline_unix"] = 1794570722u64.into();
                wire["deadline_unix"] = 1794571322u64.into();
            } else if ordinal == 17 {
                wire["schema"] = ext::CLOCK_CONTACT_NS6_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS6_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS6_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS6_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS6_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS6_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS6_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 39269833575714u64.into();
                wire["action_deadline_monotonic_ns"] = 45869833575714u64.into();
                wire["deadline_monotonic_ns"] = 46469833575714u64.into();
                wire["start_unix"] = 1794576751u64.into();
                wire["action_deadline_unix"] = 1794583351u64.into();
                wire["deadline_unix"] = 1794583951u64.into();
            } else if ordinal == 18 {
                wire["schema"] = ext::CLOCK_CONTACT_NS7_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS7_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS7_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS7_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS7_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS7_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS7_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 45348777088639u64.into();
                wire["action_deadline_monotonic_ns"] = 51948777088639u64.into();
                wire["deadline_monotonic_ns"] = 52548777088639u64.into();
                wire["start_unix"] = 1794582829u64.into();
                wire["action_deadline_unix"] = 1794589429u64.into();
                wire["deadline_unix"] = 1794590029u64.into();
            } else if ordinal == 19 {
                wire["schema"] = ext::CLOCK_CONTACT_NS8_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS8_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] = ext::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS8_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS8_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS8_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS8_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS8_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 50048359035540u64.into();
                wire["action_deadline_monotonic_ns"] = 56648359035540u64.into();
                wire["deadline_monotonic_ns"] = 57248359035540u64.into();
                wire["start_unix"] = 1794587529u64.into();
                wire["action_deadline_unix"] = 1794594129u64.into();
                wire["deadline_unix"] = 1794594729u64.into();
            } else if ordinal == 20 {
                wire["schema"] = ext::CLOCK_CONTACT_NS8_R1_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_NS8_R1_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] =
                    ext::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] =
                    ext::CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_NS8_R1_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_NS8_R1_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 54006122278453u64.into();
                wire["action_deadline_monotonic_ns"] = 60606122278453u64.into();
                wire["deadline_monotonic_ns"] = 61206122278453u64.into();
                wire["start_unix"] = 1794591487u64.into();
                wire["action_deadline_unix"] = 1794598087u64.into();
                wire["deadline_unix"] = 1794598687u64.into();
            } else if ordinal == 21 {
                wire["schema"] = ext::CLOCK_CONTACT_OBS2_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_OBS2_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] =
                    ext::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_OBS2_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_OBS2_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_OBS2_CHECKPOINT_STATE_HEX.into();
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 76733029112391u64.into();
                wire["action_deadline_monotonic_ns"] = 83333029112391u64.into();
                wire["deadline_monotonic_ns"] = 83933029112391u64.into();
                wire["start_unix"] = 1794614214u64.into();
                wire["action_deadline_unix"] = 1794620814u64.into();
                wire["deadline_unix"] = 1794621414u64.into();
            } else if ordinal == 22 {
                wire["schema"] = ext::CLOCK_CONTACT_OBS3_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_OBS3_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] =
                    ext::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_OBS3_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_OBS3_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_OBS3_CHECKPOINT_STATE_HEX.into();
                // Reproduce installed22 exactly; ordinal23 must follow that digest.
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 81826355293580u64.into();
                wire["action_deadline_monotonic_ns"] = 88426355293580u64.into();
                wire["deadline_monotonic_ns"] = 89026355293580u64.into();
                wire["start_unix"] = 1794619307u64.into();
                wire["action_deadline_unix"] = 1794625907u64.into();
                wire["deadline_unix"] = 1794626507u64.into();
            } else if ordinal == 23 {
                wire["schema"] = ext::CLOCK_CONTACT_OBS5_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_OBS5_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] =
                    ext::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_OBS5_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_OBS5_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_OBS5_CHECKPOINT_STATE_HEX.into();
                // Reproduce installed23 exactly; ordinal24 must follow that digest.
                wire["boot_id"] = "cd33d162-62b2-4f43-8bbd-002450e18521".into();
                wire["started_monotonic_ns"] = 89790878366486u64.into();
                wire["action_deadline_monotonic_ns"] = 96390878366486u64.into();
                wire["deadline_monotonic_ns"] = 96990878366486u64.into();
                wire["start_unix"] = 1794627272u64.into();
                wire["action_deadline_unix"] = 1794633872u64.into();
                wire["deadline_unix"] = 1794634472u64.into();
            } else if ordinal == 24 {
                wire["schema"] = ext::CLOCK_CONTACT_OBS6_SCHEMA.into();
                wire["time_owner_decision_sha256"] = ext::CONTACT_OBS6_TIME_OWNER_SHA256.into();
                wire["predecessor_clock_sha256"] =
                    ext::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_clock_sha256"] = ext::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256.into();
                wire["failed_selection_sha256"] =
                    ext::CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256.into();
                wire["failed_cleanup_sha256"] = ext::CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256.into();
                wire["original_preparation_receipt_sha256"] =
                    ext::CONTACT_PREPARATION_RECEIPT_SHA256.into();
                wire["confirmed_transfer_sha256"] =
                    ext::CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256.into();
                wire["checkpoint_height"] = ext::CONTACT_OBS6_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = ext::CONTACT_OBS6_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = ext::CONTACT_OBS6_CHECKPOINT_STATE_HEX.into();
                wire["start_unix"] = (ext::CONTACT_OBS6_AFTER_UNIX + 1).into();
                wire["action_deadline_unix"] = (ext::CONTACT_OBS6_AFTER_UNIX + 6601).into();
                wire["deadline_unix"] = (ext::CONTACT_OBS6_AFTER_UNIX + 7201).into();
            }
            let raw = cj::encode(&wire).unwrap();
            let clock = tail.verify_clock_binding(&raw, contact_selection).unwrap();
            if ordinal == 12 {
                assert_eq!(
                    hex::encode(clock.clock_sha256()),
                    ext::CONTACT_NS2_FAILED_CLOCK_SHA256
                );
            } else if ordinal >= 13 {
                if ordinal == 23 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 22 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 21 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 20 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 19 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 18 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 17 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 16 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 15 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 14 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256
                    );
                }
                if ordinal == 13 {
                    assert_eq!(
                        hex::encode(clock.clock_sha256()),
                        ext::CONTACT_NS3_FAILED_CLOCK_SHA256
                    );
                }
                let previous = &contacts.last().unwrap().2;
                let checkpoint = clock.effect_lease().unwrap().checkpoint;
                assert_eq!(
                    checked_operational_effect_lease(
                        &tail,
                        previous,
                        &raw,
                        contact_selection,
                        checkpoint
                    )
                    .unwrap(),
                    clock
                );
                let mut crossed = checkpoint;
                crossed.state_hash[0] ^= 1;
                assert!(
                    checked_operational_effect_lease(
                        &tail,
                        previous,
                        &raw,
                        contact_selection,
                        crossed
                    )
                    .is_err()
                );
                assert!(
                    checked_operational_effect_lease(
                        &tail,
                        &contacts[contacts.len() - 2].2,
                        &raw,
                        contact_selection,
                        checkpoint
                    )
                    .is_err()
                );
            }
            // Historical clocks reproduce exact retained bytes and can still
            // be wall-clock live when this DATA fixture runs on the same boot.
            // Only synthetic fixture clocks are deliberately expired.
            if !matches!(
                ordinal,
                12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23
            ) {
                assert!(clock.check_live(&tail).is_err());
            }
            let key = operational_effect_lease_key(&clock).unwrap();
            assert_eq!(
                key,
                format!("swaps-s08-operational-effect-lease-{ordinal}").as_bytes()
            );
            for (previous_key, _) in &further {
                assert_ne!(key, *previous_key);
            }
            for (previous_key, _, _, _) in &contacts {
                assert_ne!(key, *previous_key);
            }
            let event = Event::OperationalEffectLease {
                permit_identity: tail.identity(),
                selection: contact_selection,
                clock: raw.clone(),
            };
            let seq = guard.committed_seq + 1;
            let prefix = fs::read(&guard_path).unwrap();
            // Match State::apply's event bytes in the selected fixed key.
            persist(
                &mut store,
                &mut guard,
                vec![
                    Record::new("meta", codec::event_key(seq), event.encode().unwrap()),
                    Record::new("meta", key, event.encode().unwrap()),
                ],
            );
            assert!(fs::read(&guard_path).unwrap().starts_with(&prefix));
            assert!(tail.verify_clock_binding(&raw, [99; 32]).is_err());
            let mut crossed = wire;
            crossed["predecessor_clock_sha256"] = ext::CONTACT_FAILED_CLOCK_SHA256.into();
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), contact_selection)
                    .is_err()
            );
            contacts.push((key, event, clock, contact_selection));
        }
        let current_hash = guard.committed_hash;
        assert!(fs::read(&guard_path).unwrap().starts_with(&prefix2));
        assert!(prefix2.starts_with(&prefix));
        drop(guard);
        drop(store);
        let (guard, ()) = Guard::open_checked(&guard_path, |g| {
            if g.public_key != public || g.committed_seq != 24 || g.committed_hash != current_hash {
                return Err(StoreError::Integrity);
            }
            Ok(())
        })
        .unwrap();
        let store = Store::open_existing(&root.join("database")).unwrap();
        assert!(batch_event(&guard.batches[1]).unwrap() == event);
        assert!(batch_event(&guard.batches[2]).unwrap() == event3);
        assert_eq!(store.get("meta", b"base-clock").unwrap().unwrap(), old_raw);
        assert_eq!(
            store.get("meta", b"ledger").unwrap().unwrap(),
            checkpoint.state_hash
        );
        assert_eq!(
            store.get("meta", b"credit").unwrap().unwrap(),
            31u64.to_le_bytes()
        );
        assert_eq!(store.get("meta", b"handover-count").unwrap().unwrap(), [8]);
        let retained = store
            .get("meta", operational_effect_lease_key(&next).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            checked_operational_effect_lease(&permit, &old, &retained, selection, checkpoint)
                .unwrap(),
            next
        );
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&retained)),
            next.clock_sha256()
        );
        let retained3 = store
            .get("meta", operational_effect_lease_key(&run3).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retained3, raw3);
        assert_eq!(
            checked_operational_effect_lease(&permit, &next, &retained3, selection3, checkpoint3)
                .unwrap(),
            run3
        );
        assert!(run3.check_live(&permit).is_err());
        let retained4 = store
            .get("meta", operational_effect_lease_key(&run4).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retained4, raw4);
        assert_eq!(
            permit.verify_clock_binding(&retained4, selection4).unwrap(),
            run4
        );
        assert!(
            checked_operational_effect_lease(&permit, &next, &retained4, selection4, checkpoint3)
                .is_err()
        );
        assert_eq!(
            store
                .get("meta", operational_effect_lease_key(&run5).unwrap())
                .unwrap()
                .unwrap(),
            raw5
        );
        assert_eq!(
            store
                .get("meta", b"swaps-s08-operational-extension-run5")
                .unwrap()
                .unwrap(),
            successor.canonical_bytes()
        );
        for (key, raw) in further {
            assert_eq!(store.get("meta", key).unwrap().unwrap(), raw);
        }
        // Reopen both stored event payloads through the same decoder and
        // checked transition used by State::apply, with unchanged accounting.
        let read_clock = |index: usize| {
            let row = store.get("meta", contacts[index].0).unwrap().unwrap();
            let Event::OperationalEffectLease {
                selection, clock, ..
            } = Event::decode(&row).unwrap()
            else {
                panic!("wrong event")
            };
            (selection, clock)
        };
        let (selection12, raw12) = read_clock(1);
        let prior12 = tail.verify_clock_binding(&raw12, selection12).unwrap();
        let (selection13, raw13) = read_clock(2);
        let checkpoint13 = OperationalCheckpoint {
            height: ext::CONTACT_NS2_CHECKPOINT_HEIGHT,
            block_hash: fixed_id(ext::CONTACT_NS2_CHECKPOINT_BLOCK_HEX),
            state_hash: fixed_id(ext::CONTACT_NS2_CHECKPOINT_STATE_HEX),
        };
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior12, &raw13, selection13, checkpoint13)
                .unwrap(),
            contacts[2].2
        );
        assert!(
            checked_operational_effect_lease(
                &tail,
                &contacts[2].2,
                &raw13,
                selection13,
                checkpoint13
            )
            .is_err()
        );
        let prior13 = tail.verify_clock_binding(&raw13, selection13).unwrap();
        let (selection14, raw14) = read_clock(3);
        let checkpoint14 = contacts[3].2.effect_lease().unwrap().checkpoint;
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior13, &raw14, selection14, checkpoint14)
                .unwrap(),
            contacts[3].2
        );
        for predecessor in [&prior12, &contacts[3].2] {
            assert!(
                checked_operational_effect_lease(
                    &tail,
                    predecessor,
                    &raw14,
                    selection14,
                    checkpoint14
                )
                .is_err()
            );
        }
        let prior14 = tail.verify_clock_binding(&raw14, selection14).unwrap();
        let (selection15, raw15) = read_clock(4);
        let checkpoint15 = contacts[4].2.effect_lease().unwrap().checkpoint;
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior14, &raw15, selection15, checkpoint15)
                .unwrap(),
            contacts[4].2
        );
        for predecessor in [&prior13, &contacts[4].2] {
            assert!(
                checked_operational_effect_lease(
                    &tail,
                    predecessor,
                    &raw15,
                    selection15,
                    checkpoint15
                )
                .is_err()
            );
        }
        let (selection21, raw21) = read_clock(10);
        let prior21 = tail.verify_clock_binding(&raw21, selection21).unwrap();
        let (selection22, raw22) = read_clock(11);
        let checkpoint22 = contacts[11].2.effect_lease().unwrap().checkpoint;
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior21, &raw22, selection22, checkpoint22)
                .unwrap(),
            contacts[11].2
        );
        // A reopened current lease cannot renew itself or skip its installed predecessor.
        for predecessor in [&contacts[9].2, &contacts[11].2] {
            assert!(
                checked_operational_effect_lease(
                    &tail,
                    predecessor,
                    &raw22,
                    selection22,
                    checkpoint22
                )
                .is_err()
            );
        }
        let prior22 = tail.verify_clock_binding(&raw22, selection22).unwrap();
        let (selection23, raw23) = read_clock(12);
        let checkpoint23 = contacts[12].2.effect_lease().unwrap().checkpoint;
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior22, &raw23, selection23, checkpoint23)
                .unwrap(),
            contacts[12].2
        );
        for predecessor in [&prior21, &contacts[12].2] {
            assert!(
                checked_operational_effect_lease(
                    &tail,
                    predecessor,
                    &raw23,
                    selection23,
                    checkpoint23
                )
                .is_err()
            );
        }
        let prior23 = tail.verify_clock_binding(&raw23, selection23).unwrap();
        let (selection24, raw24) = read_clock(13);
        let checkpoint24 = contacts[13].2.effect_lease().unwrap().checkpoint;
        assert_eq!(
            checked_operational_effect_lease(&tail, &prior23, &raw24, selection24, checkpoint24)
                .unwrap(),
            contacts[13].2
        );
        for predecessor in [&prior22, &contacts[13].2] {
            assert!(
                checked_operational_effect_lease(
                    &tail,
                    predecessor,
                    &raw24,
                    selection24,
                    checkpoint24
                )
                .is_err()
            );
        }
        let mut unsupported = cj::parse_unique(&raw24, ext::MAX_PERMIT_BYTES).unwrap();
        unsupported["run_ordinal"] = 25.into();
        assert!(
            tail.verify_clock_binding(&cj::encode(&unsupported).unwrap(), selection24)
                .is_err()
        );
        for (offset, (key, event, clock, selection)) in contacts.into_iter().enumerate() {
            let retained_event = Event::decode(&store.get("meta", key).unwrap().unwrap()).unwrap();
            assert!(retained_event == event);
            assert!(batch_event(&guard.batches[10 + offset]).unwrap() == event);
            let Event::OperationalEffectLease {
                permit_identity,
                selection: retained_selection,
                clock: raw,
            } = retained_event
            else {
                panic!("wrong retained event");
            };
            assert_eq!(permit_identity, tail.identity());
            assert_eq!(retained_selection, selection);
            assert_eq!(tail.verify_clock_binding(&raw, selection).unwrap(), clock);
            assert_eq!(operational_effect_lease_key(&clock).unwrap(), key);
            assert!(tail.verify_clock_binding(&raw, [99; 32]).is_err());
        }
        drop(store);
        drop(guard);
        drop(identity);
        fs::remove_dir_all(root).unwrap();
    }
    fn fixed_id(raw: &str) -> Id {
        hex::decode(raw).unwrap().try_into().unwrap()
    }
}
