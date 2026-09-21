//! Serialized signing authority and exact replay. All native validation precedes
//! intents; intents and computed votes have separate synchronous durable batches.
use crate::{
    StorageMetricsSnapshot, Store, StoreError,
    codec::{self, Record},
    events::Event,
    guard::{Guard, PreparedBatch, check_private},
    identity::{ProvisionedIdentity, load_key},
    validation::{Validated, VerificationGate},
};
use cec_core::{
    Id,
    certificate::{Certificate, Vote},
    protocol::{LocalState, Outcome, PaymentFacts},
    wire::{Phase, Reader},
};
use cec_crypto::{NativeCrypto, ProfileArtifacts, VerifiedPayment};
use cec_ledger::{Ledger, Mode, PreparedCheckpoint};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::{BTreeMap, BTreeSet},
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
    pub input_hash: Id,
    pub previous_hash: Id,
    pub state_hash: Id,
    pub root: Id,
    pub history: Id,
    pub tree_size: u64,
    pub engine_block_hash: Id,
    pub entries: Vec<Vec<u8>>,
    pub committed: bool,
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
pub const PAYMENT_BACKLOG_SCHEMA: &str = "cec-local-payment-backlog-v1";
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
/// Local retained IDs only. Observations in a truncated prefix are lower bounds;
/// totals are exact only when the entire retained transaction keyspace fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentBacklogSnapshot {
    pub state: PaymentBacklogState,
    pub pending_total: Option<u64>,
    pub final_total: Option<u64>,
    pub pending_observed: Option<u64>,
    pub final_observed: Option<u64>,
    pub examined: Option<u64>,
    pub limit: u64,
    pub unavailable_reason: Option<PaymentBacklogUnavailable>,
}
impl PaymentBacklogSnapshot {
    pub(crate) fn observed(pending: u64, finalized: u64, examined: u64, more: bool) -> Self {
        Self {
            state: if more {
                PaymentBacklogState::Truncated
            } else {
                PaymentBacklogState::Complete
            },
            pending_total: (!more).then_some(pending),
            final_total: (!more).then_some(finalized),
            pending_observed: Some(pending),
            final_observed: Some(finalized),
            examined: Some(examined),
            limit: PAYMENT_BACKLOG_LIMIT,
            unavailable_reason: None,
        }
    }
    fn unavailable(reason: PaymentBacklogUnavailable) -> Self {
        Self {
            state: PaymentBacklogState::Unavailable,
            pending_total: None,
            final_total: None,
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
    fn from_census(result: Result<Self, StoreError>) -> Self {
        result.unwrap_or_else(|error| {
            Self::unavailable(match error {
                StoreError::Storage(_) => PaymentBacklogUnavailable::StorageFailure,
                _ => PaymentBacklogUnavailable::StoreIntegrityFailure,
            })
        })
    }
}
/// Head, durable writer status and retained-payment census share one writer lock.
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
    initialization: Vec<u8>,
    intents: BTreeSet<(Phase, Id)>,
    votes: BTreeMap<(Phase, Id), PendingVote>,
    outbox: BTreeMap<u64, PendingVote>,
    staged: BTreeMap<u64, PreparedCheckpoint>,
    checkpoints: BTreeMap<u64, CheckpointRecord>,
    integrity_halt: bool,
}
struct Inner {
    store: Store,
    guard: Guard,
    key: SigningKey,
    state: State,
    failed: bool,
    resources: WriterResourceLimits,
    #[cfg(test)]
    fault: Option<crate::tests::Fault>,
}
/// A cloneable committed ledger is the only snapshot exposed; neither the raw
/// database nor mutable local reservation state can escape the serialized writer.
pub struct DurableWriter {
    inner: Mutex<Inner>,
    crypto: Arc<NativeCrypto>,
    verification: VerificationGate,
    resources: WriterResourceLimits,
}
fn facts(p: &VerifiedPayment) -> PaymentFacts {
    PaymentFacts {
        tx: *p.tx_id(),
        nullifiers: *p.nullifiers(),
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
fn intent_value(state: &State, phase: Phase, tx: Id) -> Vec<u8> {
    let mut b = vec![1, 0];
    b.extend(state.signer.to_le_bytes());
    b.extend(state.ledger.context().statement(phase, tx));
    b
}
fn vote_value(state: &State, v: &Vote) -> Vec<u8> {
    let mut b = vec![1, 1];
    b.extend(state.ledger.context().statement(v.phase, v.tx));
    b.extend(v.encode());
    b
}
fn outbox_value(v: &PendingVote) -> Vec<u8> {
    let mut b = vec![1, u8::from(v.delivered)];
    b.extend(v.vote.encode());
    b
}
fn counter_records(s: &State) -> Vec<Record> {
    vec![
        Record::new(
            "meta",
            b"reserve_count",
            s.local.reserve_count().to_le_bytes(),
        ),
        Record::new("meta", b"reserve_budget", s.local.budget().to_le_bytes()),
        Record::new(
            "meta",
            b"signing_halted",
            [u8::from(s.local.halted() || s.integrity_halt)],
        ),
    ]
}
fn ledger_records(s: &State, previous: Option<&Ledger>) -> Result<Vec<Record>, StoreError> {
    let l = &s.ledger;
    let mut head = vec![1];
    head.extend(l.height().to_le_bytes());
    head.extend(l.state_hash());
    head.extend(l.root());
    head.extend(l.tree_size().to_le_bytes());
    head.extend(l.history());
    head.extend(l.issued().to_le_bytes());
    head.extend(l.burned().to_le_bytes());
    let mut out = vec![
        Record::new("tree_state", b"head", head),
        Record::new("meta", b"committed_height", l.height().to_le_bytes()),
        Record::new("meta", b"committed_hash", l.state_hash()),
    ];
    for (i, c) in l
        .commitments()
        .iter()
        .enumerate()
        .skip(previous.map_or(0, |p| p.commitments().len()))
    {
        out.push(Record::new("commitments", (i as u64).to_be_bytes(), *c));
    }
    for (nf, tx) in l.spends() {
        if previous.is_some_and(|p| p.spends().contains_key(nf)) {
            continue;
        }
        out.push(Record::new("checkpoint_spends", *nf, *tx));
    }
    for (tx, (h, i)) in l.applied() {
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
        if !l.spends().contains_key(nf) || previous.is_some_and(|p| p.spends().contains_key(nf)) {
            continue;
        }
        out.push(Record::new("certified_owner", *nf, *tx));
    }
    Ok(out)
}
fn initialization(genesis: &Ledger, signer: u32, nonce: Id) -> Result<Vec<u8>, StoreError> {
    let mut b = vec![1];
    b.extend(signer.to_le_bytes());
    b.extend(nonce);
    b.extend(genesis.genesis_hash());
    codec::bytes(&mut b, genesis.descriptor().bytes())?;
    codec::bytes(&mut b, &genesis.genesis_artifacts().metadata)?;
    codec::bytes(&mut b, &genesis.genesis_artifacts().bundles)?;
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
        let mut local = LocalState::new(
            genesis.context(),
            genesis.tree_size(),
            genesis.descriptor().roster(),
        )?;
        let genesis_facts = genesis
            .genesis_entries()
            .iter()
            .map(|g| PaymentFacts {
                tx: *g.entry_id(),
                nullifiers: *g.nullifiers(),
            })
            .collect::<Vec<_>>();
        local.checkpoint(&genesis_facts)?;
        Ok(Self {
            ledger: Arc::new(genesis),
            local,
            signer,
            initialization,
            intents: BTreeSet::new(),
            votes: BTreeMap::new(),
            outbox: BTreeMap::new(),
            staged: BTreeMap::new(),
            checkpoints: BTreeMap::new(),
            integrity_halt: false,
        })
    }
    fn require_fast_path(&self) -> Result<(), StoreError> {
        if self.ledger.descriptor().mode() != Mode::Cec {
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
    ) -> Result<(Vec<Record>, Option<Outcome>), StoreError> {
        let replay_validation;
        let checked = if let Some(v) = validated {
            Some(v)
        } else if matches!(
            event,
            Event::Reserve(_) | Event::Publish { .. } | Event::Receipt(_) | Event::Stage { .. }
        ) {
            replay_validation = Validated::new(&self.ledger, crypto, event)?;
            Some(&replay_validation)
        } else {
            None
        };
        if let Some(v) = checked {
            v.check_current(&self.ledger, event)?;
        }

        let mut records = Vec::new();
        let mut outcome = None;
        match event {
            Event::Initialize(b) => {
                if seq != 1 || *b != self.initialization {
                    return Err(StoreError::Integrity);
                }
                records.push(Record::new("meta", b"initialization", b.clone()));
                records.extend([
                    Record::new("meta", b"schema", b"CEC-STORE-1"),
                    Record::new("meta", b"network", self.ledger.context().network),
                    Record::new("meta", b"config", self.ledger.context().config),
                    Record::new("meta", b"profile", self.ledger.context().profile),
                    Record::new("meta", b"genesis", self.ledger.genesis_hash()),
                    Record::new("meta", b"signer", self.signer.to_le_bytes()),
                ]);
                records.extend(ledger_records(self, None)?);
                records.extend(counter_records(self));
            }
            Event::Reserve(raw) => {
                self.require_fast_path()?;
                let payment = checked
                    .and_then(|v| v.payment.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let tx = *payment.tx_id();
                let result = self.local.reserve(facts(payment))?;
                if matches!(result, Outcome::NewIntent | Outcome::ExistingIntent) {
                    self.intents.insert((Phase::Reserve, tx));
                    records.push(Record::new("tx", tx, raw.clone()));
                    for nf in payment.nullifiers() {
                        records.push(Record::new("reserve_history", *nf, tx));
                    }
                    if !self.votes.contains_key(&(Phase::Reserve, tx)) {
                        records.push(Record::new(
                            "reserve_votes",
                            tx,
                            intent_value(self, Phase::Reserve, tx),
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
                let cert = checked
                    .and_then(|v| v.reserve.as_ref())
                    .ok_or(StoreError::Integrity)?;
                let result = self.local.publish(facts(p), cert)?;
                records.push(Record::new("tx", tx, payment.clone()));
                records.push(Record::new("rc", keyed_variant(tx, rc), rc.clone()));
                if result == Outcome::SafetyHalt {
                    records.push(evidence_record(event)?);
                } else if matches!(result, Outcome::NewIntent | Outcome::ExistingIntent) {
                    self.intents.insert((Phase::Publish, tx));
                    for nf in p.nullifiers() {
                        records.push(Record::new("certified_owner", *nf, tx));
                    }
                    if !self.votes.contains_key(&(Phase::Publish, tx)) {
                        records.push(Record::new(
                            "publish_votes",
                            tx,
                            intent_value(self, Phase::Publish, tx),
                        ));
                    }
                }
                records.extend(counter_records(self));
                outcome = Some(result);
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
                records.push(Record::new("rc", keyed_variant(tx, &rc), rc));
                records.push(Record::new("receipts", keyed_variant(tx, raw), raw.clone()));
                // Learning availability/certification is not a request to emit a
                // local publication signature. A later publish call writes its intent.
                if !self.local.halted() && !self.integrity_halt {
                    let result = self.local.publish(facts(p), reserve)?;
                    if result == Outcome::SafetyHalt {
                        records.push(evidence_record(event)?);
                    } else {
                        for nf in p.nullifiers() {
                            records.push(Record::new("certified_owner", *nf, tx));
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
                self.require_fast_path()?;
                let vote = Vote::decode(raw)?;
                if vote.signer != self.signer
                    || !self.intents.contains(&(vote.phase, vote.tx))
                    || self.votes.contains_key(&(vote.phase, vote.tx))
                {
                    return Err(StoreError::Integrity);
                }
                self.ledger
                    .descriptor()
                    .roster()
                    .verify_vote(&self.ledger.context(), &vote)?;
                let pending = PendingVote {
                    id: seq,
                    vote: vote.clone(),
                    delivered: false,
                };
                let cf = if vote.phase == Phase::Reserve {
                    "reserve_votes"
                } else {
                    "publish_votes"
                };
                records.push(Record::new(cf, vote.tx, vote_value(self, &vote)));
                records.push(Record::new(
                    "outbox",
                    seq.to_be_bytes(),
                    outbox_value(&pending),
                ));
                self.votes.insert((vote.phase, vote.tx), pending.clone());
                self.outbox.insert(seq, pending);
            }
            Event::Delivered(id) => {
                let v = self.outbox.get_mut(id).ok_or(StoreError::NotFound)?;
                v.delivered = true;
                self.votes.insert((v.vote.phase, v.vote.tx), v.clone());
                records.push(Record::new("outbox", id.to_be_bytes(), outbox_value(v)));
            }
            Event::Stage {
                height,
                input_hash,
                previous_hash,
                state_hash,
                root,
                history,
                tree_size,
                engine_block_hash,
                entries,
            } => {
                if self.checkpoints.contains_key(height) {
                    return Err(StoreError::ReplayMismatch);
                }
                let prepared = checked
                    .and_then(|v| v.prepared.as_ref())
                    .ok_or(StoreError::Integrity)?
                    .clone();
                if prepared.input_hash() != *input_hash
                    || prepared.previous_hash() != *previous_hash
                    || prepared.state_hash() != *state_hash
                    || prepared.root() != *root
                    || prepared.history() != *history
                    || prepared.tree_size() != *tree_size
                {
                    return Err(StoreError::Integrity);
                }
                self.checkpoints.insert(
                    *height,
                    CheckpointRecord {
                        height: *height,
                        input_hash: *input_hash,
                        previous_hash: *previous_hash,
                        state_hash: *state_hash,
                        root: *root,
                        history: *history,
                        tree_size: *tree_size,
                        engine_block_hash: *engine_block_hash,
                        entries: entries.clone(),
                        committed: false,
                    },
                );
                self.staged.insert(*height, prepared);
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
                self.local
                    .checkpoint(&prepared.payments().iter().map(facts).collect::<Vec<_>>())?;
                let record = self
                    .checkpoints
                    .get_mut(height)
                    .ok_or(StoreError::Integrity)?;
                record.committed = true;
                let mut encoded = stage_event(record).encode()?;
                encoded.push(1);
                records.push(Record::new(
                    "checkpoint_blocks",
                    height.to_be_bytes(),
                    encoded,
                ));
                for (p, entry) in prepared.payments().iter().zip(prepared.entries()) {
                    records.push(Record::new("tx", *p.tx_id(), p.bytes().to_vec()));
                    if self.ledger.descriptor().mode() == Mode::Cec {
                        // The private prepared token has already verified the
                        // entire receipt. Preserve those exact availability
                        // bytes for artifact-by-transaction retrieval too.
                        let limits = self.ledger.descriptor().limits();
                        let mut outer = Reader::new(entry, limits.max_checkpoint_bytes)?;
                        let receipt = outer.bytes(limits.max_frame_bytes)?;
                        outer.finish()?;
                        let mut reader = Reader::new(receipt, limits.max_frame_bytes)?;
                        if reader.bytes(limits.max_transaction_bytes)? != p.bytes() {
                            return Err(StoreError::Integrity);
                        }
                        let rc = reader
                            .bytes(Certificate::max_size(self.ledger.descriptor().roster())?)?;
                        records.push(Record::new("rc", keyed_variant(*p.tx_id(), rc), rc));
                        records.push(Record::new(
                            "receipts",
                            keyed_variant(*p.tx_id(), receipt),
                            receipt,
                        ));
                    }
                }
                records.extend(ledger_records(self, Some(&previous))?);
                records.extend(counter_records(self));
                if self.local.halted() {
                    records.push(evidence_record(event)?);
                }
                self.staged.remove(height);
                // Keep exact prepared bytes in the immutable durable records;
                // release the superseded in-memory full-state token.
            }
            Event::Halt { .. } => {
                self.integrity_halt = true;
                records.extend(counter_records(self));
                records.push(evidence_record(event)?);
            }
        }
        records.push(Record::new("meta", codec::event_key(seq), event.encode()?));
        // Bound the complete atomic batch before touching the guard or database.
        codec::encode_records(&records)?;
        Ok((records, outcome))
    }
}
fn stage_event(p: &CheckpointRecord) -> Event {
    Event::Stage {
        height: p.height,
        input_hash: p.input_hash,
        previous_hash: p.previous_hash,
        state_hash: p.state_hash,
        root: p.root,
        history: p.history,
        tree_size: p.tree_size,
        engine_block_hash: p.engine_block_hash,
        entries: p.entries.clone(),
    }
}
fn record_for(prepared: &PreparedCheckpoint, engine_block_hash: Id) -> CheckpointRecord {
    CheckpointRecord {
        height: prepared.height(),
        input_hash: prepared.input_hash(),
        previous_hash: prepared.previous_hash(),
        state_hash: prepared.state_hash(),
        root: prepared.root(),
        history: prepared.history(),
        tree_size: prepared.tree_size(),
        engine_block_hash,
        entries: prepared.entries().to_vec(),
        committed: false,
    }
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
        || !matches!(batch_event(first)?, Event::Initialize(ref bytes) if *bytes == state.initialization)
    {
        return Err(StoreError::HistoryUnavailable);
    }
    let (expected, _) = state.clone().apply(
        crypto,
        &Event::Initialize(state.initialization.clone()),
        1,
        None,
    )?;
    if first.records != expected {
        return Err(StoreError::Integrity);
    }
    Ok(())
}
fn expected_image(batches: &[PreparedBatch]) -> Result<crate::DatabaseImage, StoreError> {
    let mut expected = BTreeMap::new();
    for b in batches {
        for r in &b.records {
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
            store.write_records(&pending.records, pending.seq, pending.hash)?;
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
    fn check_new_intent(&self) -> Result<(), StoreError> {
        let pending = self
            .state
            .intents
            .iter()
            .filter(|key| self.state.votes.get(key).is_none_or(|v| !v.delivered))
            .count();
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
        let mut next = self.state.clone();
        let seq = self
            .guard
            .committed_seq
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let (records, outcome) = next.apply(crypto, &event, seq, validated)?;
        // Native workers may complete in any order. Resource admission is
        // rechecked under the same writer lock as all input conflicts.
        if next.intents.len() > self.state.intents.len() {
            self.check_new_intent()?;
        }

        let result = (|| {
            #[cfg(test)]
            self.hit(crate::tests::Point::BeforePrepare)?;
            let batch = self.guard.prepare(&records)?;
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterPrepare)?;
            self.store
                .write_records(&batch.records, batch.seq, batch.hash)?;
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterDatabase)?;
            self.guard.commit()?;
            #[cfg(test)]
            self.hit(crate::tests::Point::AfterCommit)?;
            Ok::<(), StoreError>(())
        })();
        if let Err(e) = result {
            self.failed = true;
            return Err(e);
        }
        self.state = next;
        Ok(outcome)
    }
    fn sign(
        &mut self,
        crypto: &NativeCrypto,
        phase: Phase,
        tx: Id,
    ) -> Result<VoteOutcome, StoreError> {
        if self.failed || self.state.integrity_halt || self.state.local.halted() {
            return Ok(VoteOutcome::SafetyHalt);
        }
        if let Some(old) = self.state.votes.get(&(phase, tx)).cloned() {
            #[cfg(test)]
            self.hit(crate::tests::Point::BeforeReturn)?;
            return Ok(VoteOutcome::Vote(old));
        }
        if !self.state.intents.contains(&(phase, tx)) {
            return Err(StoreError::Integrity);
        }
        let family = if phase == Phase::Reserve {
            "reserve_votes"
        } else {
            "publish_votes"
        };
        let approved = match self.store.get(family, &tx) {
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
        if approved != intent_value(&self.state, phase, tx) {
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
    pub(crate) fn inject(&self, fault: crate::tests::Fault) {
        self.inner.lock().unwrap().fault = Some(fault);
    }
    pub fn create(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        genesis: Ledger,
        profile: ProfileArtifacts<'_>,
    ) -> Result<Self, StoreError> {
        Self::create_with_limits(
            config,
            identity,
            genesis,
            profile,
            WriterResourceLimits::default(),
        )
    }
    pub fn create_with_limits(
        config: WriterConfig,
        identity: ProvisionedIdentity,
        genesis: Ledger,
        profile: ProfileArtifacts<'_>,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        resources.check()?;
        let (database, directory) = normalized_paths(&config)?;
        if database.exists() || directory != identity.directory.canonicalize()? {
            return Err(StoreError::Exists);
        }
        let crypto = Arc::new(NativeCrypto::checked_with_profile(
            profile,
            &genesis.context().profile,
        )?);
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
            &Event::Initialize(state.initialization.clone()),
            1,
            None,
        )?;
        // Bind the key before creating a database. Recovery may finish only this
        // exact interrupted initialization; it cannot reset an already-used key.
        let batch = guard.prepare(&records)?;
        let mut store = Store::create(&database)?;
        store.write_records(&batch.records, batch.seq, batch.hash)?;
        guard.commit()?;
        Ok(Self {
            inner: Mutex::new(Inner {
                store,
                guard,
                key,
                state: initialized,
                failed: false,
                resources,
                #[cfg(test)]
                fault: None,
            }),
            crypto,
            verification: VerificationGate::new(resources)?,
            resources,
        })
    }
    pub fn open(
        config: WriterConfig,
        genesis: Ledger,
        profile: ProfileArtifacts<'_>,
    ) -> Result<Self, StoreError> {
        Self::open_with_limits(config, genesis, profile, WriterResourceLimits::default())
    }
    pub fn open_with_limits(
        config: WriterConfig,
        genesis: Ledger,
        profile: ProfileArtifacts<'_>,
        resources: WriterResourceLimits,
    ) -> Result<Self, StoreError> {
        resources.check()?;
        let (database, directory) = normalized_paths(&config)?;
        let crypto = Arc::new(NativeCrypto::checked_with_profile(
            profile,
            &genesis.context().profile,
        )?);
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
            if !matches!(batch_event(pending)?,Event::Initialize(ref b) if *b==state.initialization)
            {
                return Err(StoreError::HistoryUnavailable);
            }
            Store::create(&database)?
        };
        recover(&mut store, &mut guard)?;
        for batch in &guard.batches {
            let event = batch_event(batch)?;
            let (records, _) = state.apply(&crypto, &event, batch.seq, None)?;
            if records != batch.records {
                return Err(StoreError::Integrity);
            }
        }
        Ok(Self {
            inner: Mutex::new(Inner {
                store,
                guard,
                key,
                state,
                failed: false,
                resources,
                #[cfg(test)]
                fault: None,
            }),
            crypto,
            verification: VerificationGate::new(resources)?,
            resources,
        })
    }
    fn lock(&self) -> Result<MutexGuard<'_, Inner>, StoreError> {
        self.inner.lock().map_err(|_| StoreError::SigningHalted)
    }
    pub fn snapshot(&self) -> Result<Ledger, StoreError> {
        Ok(self.lock()?.state.ledger.as_ref().clone())
    }
    pub fn signer_index(&self) -> Result<u32, StoreError> {
        Ok(self.lock()?.state.signer)
    }
    pub fn public_key(&self) -> Result<Id, StoreError> {
        Ok(self.lock()?.guard.public_key)
    }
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
        let (active_verifications, queued_verifications) = self.verification.stats()?;
        Ok(WriterStatus {
            reserve_count: g.state.local.reserve_count(),
            reserve_budget: g.state.local.budget(),
            signing_halted: g.failed || g.state.integrity_halt || g.state.local.halted(),
            durable_sequence: g.guard.committed_seq,
            resources: self.resources,
            active_verifications,
            queued_verifications,
        })
    }
    /// Read-only, bounded local census. A census failure affects its availability,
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
            PaymentBacklogSnapshot::from_census(g.store.payment_backlog(ledger.applied()))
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
    fn prevalidate(&self, event: &Event) -> Result<Validated, StoreError> {
        let _permit = self.verification.acquire()?;
        let snapshot = self.snapshot()?;
        Validated::new(&snapshot, &self.crypto, event)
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
        self.check_request_size(payment.len(), 0)?;
        {
            let g = self.lock()?;
            let tx = cec_crypto::transaction_id(payment);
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
        let outcome = planned.reserve(facts(p))?;
        if outcome == Outcome::AlreadyCheckpointed {
            return Ok(VoteOutcome::AlreadyCheckpointed);
        }
        if !g.state.intents.contains(&(Phase::Reserve, tx)) {
            g.persist(&self.crypto, event, Some(&validated))?;
        }
        g.sign(&self.crypto, Phase::Reserve, tx)
    }
    pub fn publish(&self, payment: &[u8], rc: &[u8]) -> Result<VoteOutcome, StoreError> {
        self.check_request_size(payment.len(), rc.len())?;
        let event = Event::Publish {
            payment: payment.to_vec(),
            rc: rc.to_vec(),
        };
        let validated = self.prevalidate(&event)?;
        let mut g = self.lock()?;
        let result = g
            .persist(&self.crypto, event, Some(&validated))?
            .ok_or(StoreError::Integrity)?;
        match result {
            Outcome::SafetyHalt => Ok(VoteOutcome::SafetyHalt),
            Outcome::AlreadyCheckpointed => Ok(VoteOutcome::AlreadyCheckpointed),
            Outcome::NewIntent | Outcome::ExistingIntent => g.sign(
                &self.crypto,
                Phase::Publish,
                cec_crypto::transaction_id(payment),
            ),
        }
    }
    pub fn learn_receipt(&self, receipt: &[u8]) -> Result<(), StoreError> {
        self.check_request_size(0, receipt.len())?;
        let event = Event::Receipt(receipt.to_vec());
        let validated = self.prevalidate(&event)?;
        self.lock()?
            .persist(&self.crypto, event, Some(&validated))?;
        Ok(())
    }
    pub fn pending_votes(&self) -> Result<Vec<PendingVote>, StoreError> {
        let g = self.lock()?;
        if g.failed {
            return Err(StoreError::SigningHalted);
        }
        Ok(g.state
            .outbox
            .values()
            .filter(|v| !v.delivered)
            .cloned()
            .collect())
    }
    /// Recover durable unsigned intents after a crash. Each returned vote has
    /// itself passed the complete WAL+sync+external-commit path.
    pub fn resume_pending_votes(&self) -> Result<Vec<PendingVote>, StoreError> {
        let mut g = self.lock()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() {
            return Err(StoreError::SigningHalted);
        }
        let todo = g
            .state
            .intents
            .iter()
            .filter(|key| !g.state.votes.contains_key(key))
            .copied()
            .collect::<Vec<_>>();
        for (phase, tx) in todo {
            g.sign(&self.crypto, phase, tx)?;
        }
        Ok(g.state
            .outbox
            .values()
            .filter(|v| !v.delivered)
            .cloned()
            .collect())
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
        let proposed = record_for(&prepared, engine_block_hash);
        let mut g = self.lock()?;
        if let Some(old) = g.state.checkpoints.get(&proposed.height).cloned() {
            let mut compare = old.clone();
            compare.committed = false;
            if compare == proposed {
                return Ok(old);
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
        if let Some(old) = self.checkpoint_record(height)? {
            if old.entries == entries && old.engine_block_hash == engine_block_hash {
                return Ok(old);
            }
            let mut evidence = height.to_le_bytes().to_vec();
            evidence.extend(engine_block_hash);
            for e in entries {
                codec::bytes(&mut evidence, e)?;
            }
            self.lock()?.replay_halt(&self.crypto, evidence)?;
            unreachable!();
        }
        let prepared = {
            let _permit = self.verification.acquire()?;
            self.snapshot()?.prepare(&self.crypto, height, entries)?
        };
        self.stage_checkpoint(prepared, engine_block_hash)
    }
    pub fn commit_checkpoint(
        &self,
        height: u64,
        input_hash: Id,
    ) -> Result<CommittedHead, StoreError> {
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
        Ok(self.lock()?.state.checkpoints.get(&height).cloned())
    }
    /// Bounded read of immutable persisted artifacts; no mutable handle escapes.
    pub fn artifact(&self, family: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        if !matches!(
            family,
            "tx" | "reserve_history"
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
        if g.failed && matches!(family, "reserve_votes" | "publish_votes") {
            return Err(StoreError::SigningHalted);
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
        if g.failed && matches!(kind, ArtifactKind::ReserveVote | ArtifactKind::PublishVote) {
            return Err(StoreError::SigningHalted);
        }
        match kind {
            ArtifactKind::Payment => Ok(g.store.get("tx", &tx)?.into_iter().collect()),
            ArtifactKind::ReserveVote | ArtifactKind::PublishVote => {
                let phase = if kind == ArtifactKind::ReserveVote {
                    Phase::Reserve
                } else {
                    Phase::Publish
                };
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
