//! Inactive LLWR executable runtime contract, intentionally absent from lib.rs.
//!
//! This module decides local transitions, not consensus validity. The opaque
//! evidence/selected-generation types have no production constructors yet: the
//! rooted store and existing verifier must supply those boundaries at integration.
//! Logical private fields below MUST be individually encrypted by that store.
//! Cloned model maps are test scaffolding, not a scalable storage implementation.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Id = [u8; 32];
const MAX_REQUEST: usize = 64 * 1024;
const MAX_TRANSACTION: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Context {
    pub wallet: Id,
    pub network: Id,
    pub config: Id,
    pub genesis: Id,
    pub profile: Id,
    pub recovery_contract: Option<Id>,
    /// Fixed fee from the exact verified descriptor, never a request override.
    pub fixed_fee: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Bounds,
    DuplicateMismatch,
    InputLocked,
    StaleWorker,
    UnverifiedBytes,
    Generation,
    PolicyDisabled,
    PolicyExhausted,
    RecoveryGuarded,
    MissingInvalidation,
    NoRealSurvivor,
    Terminal,
    Stopped,
    Backpressure,
    Missing,
    Clock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub active: usize,
    pub normal_queue: usize,
    pub completion_queue: usize,
    pub emergency_queue: usize,
    pub normal_workers: usize,
    pub completion_workers: usize,
    pub page: usize,
    pub reboot_backoff_ms: u64,
    pub maximum_backoff_ms: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 256,
            normal_queue: 256,
            completion_queue: 16,
            emergency_queue: 8,
            normal_workers: 4,
            completion_workers: 1,
            page: 16,
            reboot_backoff_ms: 100,
            maximum_backoff_ms: 30_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    NewWork,
    Completion,
    Emergency,
}

/// Separate capacity pools: new work cannot consume completion/emergency slots.
pub struct Admission {
    limits: Limits,
    queues: [usize; 3],
    workers: [usize; 2],
}
impl Admission {
    pub fn new(limits: Limits) -> Result<Self, Refusal> {
        if limits.active == 0
            || limits.normal_queue == 0
            || limits.completion_queue == 0
            || limits.emergency_queue == 0
            || limits.normal_workers == 0
            || limits.completion_workers == 0
            || limits.page == 0
            || limits.reboot_backoff_ms == 0
            || limits.reboot_backoff_ms > limits.maximum_backoff_ms
        {
            return Err(Refusal::Bounds);
        }
        Ok(Self {
            limits,
            queues: [0; 3],
            workers: [0; 2],
        })
    }
    pub fn enqueue(&mut self, lane: Lane) -> Result<(), Refusal> {
        let (index, maximum) = match lane {
            Lane::NewWork => (0, self.limits.normal_queue),
            Lane::Completion => (1, self.limits.completion_queue),
            Lane::Emergency => (2, self.limits.emergency_queue),
        };
        if self.queues[index] >= maximum {
            return Err(Refusal::Backpressure);
        }
        self.queues[index] += 1;
        Ok(())
    }
    pub fn dequeue(&mut self, lane: Lane) -> Result<(), Refusal> {
        let index = match lane {
            Lane::NewWork => 0,
            Lane::Completion => 1,
            Lane::Emergency => 2,
        };
        self.queues[index] = self.queues[index].checked_sub(1).ok_or(Refusal::Missing)?;
        Ok(())
    }
    pub fn start_worker(&mut self, completion: bool) -> Result<(), Refusal> {
        let (index, maximum) = if completion {
            (1, self.limits.completion_workers)
        } else {
            (0, self.limits.normal_workers)
        };
        if self.workers[index] >= maximum {
            return Err(Refusal::Backpressure);
        }
        self.workers[index] += 1;
        Ok(())
    }
    pub fn finish_worker(&mut self, completion: bool) -> Result<(), Refusal> {
        let index = usize::from(completion);
        self.workers[index] = self.workers[index].checked_sub(1).ok_or(Refusal::Missing)?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct Policy {
    pub version: u64,
    pub context: Context,
    pub enabled: bool,
    pub permitted_roots: BTreeSet<Id>,
    pub per_root_candidates: u64,
    pub total_candidates: u64,
    pub per_root_fees: u64,
    pub total_fees: u64,
}

#[derive(Clone, Default)]
struct Reservations {
    candidates: u64,
    /// Cumulative charged or conservatively outstanding monetary fees.
    fees: u64,
}

#[derive(Clone)]
enum Stage {
    Reserved,
    Authorized {
        tx: Id,
        bytes: Vec<u8>,
        public_nullifiers: BTreeSet<Id>,
    },
    Fenced {
        tx: Id,
        bytes: Vec<u8>,
    },
    Recovered {
        child: Id,
        height: u64,
    },
    ClosedUnbuilt {
        height: u64,
    },
    Checkpointed {
        tx: Id,
        height: u64,
    },
    Invalidated {
        tx: Id,
        height: u64,
    },
}

#[derive(Clone)]
struct Intent {
    request: Vec<u8>,
    inputs: BTreeSet<Id>,
    first_counter: u64,
    next_counter: u64,
    root: Option<Id>,
    policy_version: Option<u64>,
    reserved_fee: u64,
    scheduling_paused: bool,
    /// Immutable once set, including after checkpoint/invalidation/archival.
    retained_transaction: Option<(Id, Vec<u8>, BTreeSet<Id>)>,
    invalidation: Option<CommittedInvalidation>,
    stage: Stage,
}

/// Worker leases contain no transport or submission method.
#[derive(Clone)]
pub struct WorkerLease {
    command: Id,
    generation: u64,
    owner: Id,
    context: Context,
    first_counter: u64,
    next_counter: u64,
    inputs: BTreeSet<Id>,
    policy_version: Option<u64>,
}

/// Future construction requires actual common crypto verification, not decoding.
pub struct VerifiedWorkerResult {
    lease: WorkerLease,
    tx: Id,
    bytes: Vec<u8>,
    public_nullifiers: BTreeSet<Id>,
    fee: u64,
}

/// Future construction requires the actual rooted store's durable commit.
pub struct SelectedGeneration {
    context: Context,
    previous: u64,
    selected: u64,
    transition_digest: Id,
}

/// Future construction requires common native/CEC verification at this prefix.
pub struct CheckpointObservation {
    context: Context,
    height: u64,
    tx: Id,
    spent_owned: BTreeSet<Id>,
    spent_original: BTreeSet<Id>,
}

/// One competing committed spend invalidates an atomic candidate as a whole.
/// The token also binds all remaining original-owned-real inputs at that prefix.
#[derive(Clone)]
pub struct CommittedInvalidation {
    context: Context,
    height: u64,
    candidate: Id,
    conflicting_nullifier: Id,
    spending_tx: Id,
    original_real: BTreeSet<Id>,
    surviving_real: BTreeSet<Id>,
}

/// Existing wallet guards, receipt protection and v2 rules remain the authority.
/// This is an opaque integration handoff, not a boolean bypass of those checks.
pub struct RecoveryEligibility {
    context: Context,
    root: Id,
    original_real: BTreeSet<Id>,
    surviving_real: BTreeSet<Id>,
}

/// A verified control is not a monetary fee or a root-episode terminal outcome.
pub struct VerifiedControlObservation {
    context: Context,
    height: u64,
}

#[derive(Clone)]
pub struct RuntimeContract {
    context: Context,
    owner: Id,
    generation: u64,
    next_counter: u64,
    height: u64,
    intents: BTreeMap<Id, Intent>,
    locks: BTreeMap<Id, Id>,
    policy: Option<Policy>,
    per_root: BTreeMap<Id, Reservations>,
    aggregate: Reservations,
    stopped: bool,
    limits: Limits,
}

pub struct Transition {
    previous: u64,
    next: RuntimeContract,
    digest: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandDecision {
    NewIntent,
    ResumeIntent,
}

// Canonical private-state binding for the modeled store handoff. Fixed-width
// integers, option tags, length-prefixed bytes and sorted maps/sets are explicit.
// This is a local storage commitment, never a new consensus hash or log field.
struct Canonical(Sha256);
impl Canonical {
    fn integer(&mut self, n: u64) {
        self.0.update(n.to_le_bytes());
    }
    fn flag(&mut self, value: bool) {
        self.0.update([u8::from(value)]);
    }
    fn id(&mut self, id: &Id) {
        self.0.update(id);
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.integer(bytes.len() as u64);
        self.0.update(bytes);
    }
    fn optional_id(&mut self, value: Option<Id>) {
        self.flag(value.is_some());
        if let Some(id) = value {
            self.id(&id);
        }
    }
    fn optional_integer(&mut self, value: Option<u64>) {
        self.flag(value.is_some());
        if let Some(n) = value {
            self.integer(n);
        }
    }
    fn ids(&mut self, values: &BTreeSet<Id>) {
        self.integer(values.len() as u64);
        for id in values {
            self.id(id);
        }
    }
    fn context(&mut self, context: Context) {
        for id in [
            context.wallet,
            context.network,
            context.config,
            context.genesis,
            context.profile,
        ] {
            self.id(&id);
        }
        self.optional_id(context.recovery_contract);
        self.integer(context.fixed_fee);
    }
    fn invalidation(&mut self, proof: &CommittedInvalidation) {
        self.context(proof.context);
        self.integer(proof.height);
        self.id(&proof.candidate);
        self.id(&proof.conflicting_nullifier);
        self.id(&proof.spending_tx);
        self.ids(&proof.original_real);
        self.ids(&proof.surviving_real);
    }
}

fn state_digest(state: &RuntimeContract) -> Id {
    let mut out = Canonical(Sha256::new());
    out.bytes(b"CEC-LLWR-INACTIVE-PRIVATE-STATE-v1\0");
    out.context(state.context);
    out.id(&state.owner);
    out.integer(state.generation);
    out.integer(state.next_counter);
    out.integer(state.height);
    out.flag(state.stopped);
    let limits = state.limits;
    for n in [
        limits.active,
        limits.normal_queue,
        limits.completion_queue,
        limits.emergency_queue,
        limits.normal_workers,
        limits.completion_workers,
        limits.page,
    ] {
        out.integer(n as u64);
    }
    out.integer(limits.reboot_backoff_ms);
    out.integer(limits.maximum_backoff_ms);
    out.integer(state.intents.len() as u64);
    for (command, intent) in &state.intents {
        out.id(command);
        out.bytes(&intent.request);
        out.ids(&intent.inputs);
        out.integer(intent.first_counter);
        out.integer(intent.next_counter);
        out.optional_id(intent.root);
        out.optional_integer(intent.policy_version);
        out.integer(intent.reserved_fee);
        out.flag(intent.scheduling_paused);
        out.flag(intent.retained_transaction.is_some());
        if let Some((tx, bytes, nfs)) = &intent.retained_transaction {
            out.id(tx);
            out.bytes(bytes);
            out.ids(nfs);
        }
        out.flag(intent.invalidation.is_some());
        if let Some(proof) = &intent.invalidation {
            out.invalidation(proof);
        }
        match &intent.stage {
            Stage::Reserved => out.integer(0),
            Stage::Authorized {
                tx,
                bytes,
                public_nullifiers,
            } => {
                out.integer(1);
                out.id(tx);
                out.bytes(bytes);
                out.ids(public_nullifiers);
            }
            Stage::Fenced { tx, bytes } => {
                out.integer(2);
                out.id(tx);
                out.bytes(bytes);
            }
            Stage::Recovered { child, height } => {
                out.integer(3);
                out.id(child);
                out.integer(*height);
            }
            Stage::ClosedUnbuilt { height } => {
                out.integer(4);
                out.integer(*height);
            }
            Stage::Checkpointed { tx, height } => {
                out.integer(5);
                out.id(tx);
                out.integer(*height);
            }
            Stage::Invalidated { tx, height } => {
                out.integer(6);
                out.id(tx);
                out.integer(*height);
            }
        }
    }
    out.integer(state.locks.len() as u64);
    for (nf, command) in &state.locks {
        out.id(nf);
        out.id(command);
    }
    out.flag(state.policy.is_some());
    if let Some(policy) = &state.policy {
        out.integer(policy.version);
        out.context(policy.context);
        out.flag(policy.enabled);
        out.ids(&policy.permitted_roots);
        for n in [
            policy.per_root_candidates,
            policy.total_candidates,
            policy.per_root_fees,
            policy.total_fees,
        ] {
            out.integer(n);
        }
    }
    out.integer(state.per_root.len() as u64);
    for (root, reservations) in &state.per_root {
        out.id(root);
        out.integer(reservations.candidates);
        out.integer(reservations.fees);
    }
    out.integer(state.aggregate.candidates);
    out.integer(state.aggregate.fees);
    out.0.finalize().into()
}

fn transition_digest(previous: &RuntimeContract, next: &RuntimeContract) -> Id {
    let mut out = Sha256::new();
    out.update(b"CEC-LLWR-INACTIVE-TRANSITION-v1\0");
    out.update(state_digest(previous));
    out.update(state_digest(next));
    out.finalize().into()
}

impl RuntimeContract {
    pub fn empty(context: Context, owner: Id, limits: Limits) -> Result<Self, Refusal> {
        Admission::new(limits)?;
        if context.fixed_fee == 0 {
            return Err(Refusal::Bounds);
        }
        Ok(Self {
            context,
            owner,
            generation: 0,
            next_counter: 0,
            height: 0,
            intents: BTreeMap::new(),
            locks: BTreeMap::new(),
            policy: None,
            per_root: BTreeMap::new(),
            aggregate: Reservations::default(),
            stopped: false,
            limits,
        })
    }
    fn transition(&self, mut next: Self) -> Result<Transition, Refusal> {
        next.generation = self.generation.checked_add(1).ok_or(Refusal::Generation)?;
        let digest = transition_digest(self, &next);
        Ok(Transition {
            previous: self.generation,
            next,
            digest,
        })
    }
    /// No selected-generation constructor is exposed in this inactive contract.
    pub fn install(
        &mut self,
        transition: Transition,
        selected: SelectedGeneration,
    ) -> Result<(), Refusal> {
        if selected.context != self.context
            || selected.previous != self.generation
            || transition.previous != self.generation
            || selected.selected != transition.next.generation
            || selected.transition_digest != transition.digest
            || transition.digest != transition_digest(self, &transition.next)
        {
            return Err(Refusal::Generation);
        }
        *self = transition.next;
        Ok(())
    }
    pub fn command(
        &self,
        command: Id,
        request: &[u8],
        inputs: BTreeSet<Id>,
        outputs: u64,
    ) -> Result<(CommandDecision, Option<Transition>), Refusal> {
        if request.is_empty()
            || request.len() > MAX_REQUEST
            || inputs.is_empty()
            || inputs.len() > 2
            || outputs == 0
            || outputs > 2
        {
            return Err(Refusal::Bounds);
        }
        if let Some(old) = self.intents.get(&command) {
            if old.request != request
                || old.inputs != inputs
                || old.next_counter - old.first_counter != outputs
            {
                return Err(Refusal::DuplicateMismatch);
            }
            return Ok((CommandDecision::ResumeIntent, None));
        }
        if self.stopped {
            return Err(Refusal::Stopped);
        }
        let active = self
            .intents
            .values()
            .filter(|intent| {
                matches!(
                    intent.stage,
                    Stage::Reserved | Stage::Authorized { .. } | Stage::Fenced { .. }
                )
            })
            .count();
        if active >= self.limits.active {
            return Err(Refusal::Backpressure);
        }
        if inputs.iter().any(|input| self.locks.contains_key(input)) {
            return Err(Refusal::InputLocked);
        }
        let mut next = self.clone();
        let counter = next
            .next_counter
            .checked_add(outputs)
            .ok_or(Refusal::Bounds)?;
        for input in &inputs {
            next.locks.insert(*input, command);
        }
        next.intents.insert(
            command,
            Intent {
                request: request.to_vec(),
                inputs,
                first_counter: self.next_counter,
                next_counter: counter,
                root: None,
                policy_version: None,
                reserved_fee: 0,
                scheduling_paused: false,
                retained_transaction: None,
                invalidation: None,
                stage: Stage::Reserved,
            },
        );
        next.next_counter = counter;
        Ok((CommandDecision::NewIntent, Some(self.transition(next)?)))
    }
    pub fn lease(&self, command: Id) -> Result<WorkerLease, Refusal> {
        if self.stopped {
            return Err(Refusal::Stopped);
        }
        let intent = self.intents.get(&command).ok_or(Refusal::Missing)?;
        if intent.scheduling_paused {
            return Err(Refusal::Stopped);
        }
        if intent.root.is_some_and(|root| {
            self.intents
                .get(&root)
                .is_none_or(|original| !matches!(original.stage, Stage::Fenced { .. }))
        }) {
            return Err(Refusal::RecoveryGuarded);
        }
        if !matches!(intent.stage, Stage::Reserved) {
            return Err(Refusal::Terminal);
        }
        Ok(WorkerLease {
            command,
            generation: self.generation,
            owner: self.owner,
            context: self.context,
            first_counter: intent.first_counter,
            next_counter: intent.next_counter,
            inputs: intent.inputs.clone(),
            policy_version: intent.policy_version,
        })
    }
    pub fn authorize(&self, result: VerifiedWorkerResult) -> Result<Transition, Refusal> {
        let lease = &result.lease;
        let intent = self.intents.get(&lease.command).ok_or(Refusal::Missing)?;
        if self.stopped
            || lease.context != self.context
            || lease.owner != self.owner
            || lease.generation != self.generation
            || lease.first_counter != intent.first_counter
            || lease.next_counter != intent.next_counter
            || lease.inputs != intent.inputs
            || lease.policy_version != intent.policy_version
            || !matches!(intent.stage, Stage::Reserved)
            || intent.scheduling_paused
            || intent
                .inputs
                .iter()
                .any(|input| self.locks.get(input) != Some(&lease.command))
        {
            return Err(Refusal::StaleWorker);
        }
        if result.fee != self.context.fixed_fee
            || (intent.root.is_some() && intent.reserved_fee != result.fee)
            || result.bytes.is_empty()
            || result.bytes.len() > MAX_TRANSACTION
            || result.public_nullifiers.len() != 2
            || !intent.inputs.is_subset(&result.public_nullifiers)
        {
            return Err(Refusal::UnverifiedBytes);
        }
        let mut next = self.clone();
        next.intents
            .get_mut(&lease.command)
            .ok_or(Refusal::Missing)?
            .retained_transaction = Some((
            result.tx,
            result.bytes.clone(),
            result.public_nullifiers.clone(),
        ));
        next.intents
            .get_mut(&lease.command)
            .ok_or(Refusal::Missing)?
            .stage = Stage::Authorized {
            tx: result.tx,
            bytes: result.bytes,
            public_nullifiers: result.public_nullifiers,
        };
        self.transition(next)
    }
    /// Only a committed selected view exposes bytes to the actor's outbox.
    pub fn exact_outbox(&self, command: Id) -> Result<(Id, &[u8]), Refusal> {
        match &self.intents.get(&command).ok_or(Refusal::Missing)?.stage {
            Stage::Authorized { tx, bytes, .. } => Ok((*tx, bytes)),
            _ => Err(Refusal::Terminal),
        }
    }
    /// Stop/cancellation affects scheduling only; reservations remain selected.
    pub fn stop_scheduling(&self) -> Result<Transition, Refusal> {
        let mut next = self.clone();
        next.stopped = true;
        self.transition(next)
    }
    pub fn resume_scheduling(&self, new_owner: Id) -> Result<Transition, Refusal> {
        let mut next = self.clone();
        next.stopped = false;
        next.owner = new_owner;
        self.transition(next)
    }
    /// Cancellation pauses work; it does not delete a request, lock or counter.
    pub fn pause_command(&self, command: Id) -> Result<Transition, Refusal> {
        let mut next = self.clone();
        next.intents
            .get_mut(&command)
            .ok_or(Refusal::Missing)?
            .scheduling_paused = true;
        self.transition(next)
    }
    pub fn resume_command(&self, command: Id) -> Result<Transition, Refusal> {
        let mut next = self.clone();
        next.intents
            .get_mut(&command)
            .ok_or(Refusal::Missing)?
            .scheduling_paused = false;
        self.transition(next)
    }
    pub fn observe_control(
        &self,
        observation: VerifiedControlObservation,
    ) -> Result<Transition, Refusal> {
        if observation.context != self.context || observation.height < self.height {
            return Err(Refusal::Generation);
        }
        let mut next = self.clone();
        next.height = observation.height;
        self.transition(next)
    }
    pub fn set_policy(&self, policy: Policy) -> Result<Transition, Refusal> {
        if policy.context != self.context
            || self.context.recovery_contract.is_none()
            || policy.version == 0
            || self
                .policy
                .as_ref()
                .is_some_and(|p| policy.version <= p.version)
        {
            return Err(Refusal::RecoveryGuarded);
        }
        let mut next = self.clone();
        next.policy = Some(policy);
        self.transition(next)
    }
    pub fn checkpoint(&self, observation: CheckpointObservation) -> Result<Transition, Refusal> {
        if observation.context != self.context || observation.height < self.height {
            return Err(Refusal::Generation);
        }
        let command = self
            .intents
            .iter()
            .find_map(|(id, intent)| match intent.stage {
                Stage::Authorized { tx, .. } | Stage::Fenced { tx, .. } if tx == observation.tx => {
                    Some(*id)
                }
                _ => None,
            })
            .ok_or(Refusal::Missing)?;
        let intent = self.intents.get(&command).ok_or(Refusal::Missing)?;
        if observation.spent_owned != intent.inputs {
            return Err(Refusal::RecoveryGuarded);
        }
        let mut next = self.clone();
        next.height = observation.height;
        next.intents
            .get_mut(&command)
            .ok_or(Refusal::Missing)?
            .stage = Stage::Checkpointed {
            tx: observation.tx,
            height: observation.height,
        };
        for input in observation.spent_owned {
            next.locks.remove(&input);
        }
        if let Some(root) = intent.root {
            let original = next.intents.get(&root).ok_or(Refusal::Missing)?;
            if !observation.spent_original.is_subset(&original.inputs) {
                return Err(Refusal::RecoveryGuarded);
            }
            if !intent.inputs.is_subset(&observation.spent_original) {
                return Err(Refusal::RecoveryGuarded);
            }
            if original.inputs == observation.spent_original {
                for input in &original.inputs {
                    next.locks.remove(input);
                }
                next.intents.get_mut(&root).ok_or(Refusal::Missing)?.stage = Stage::Recovered {
                    child: observation.tx,
                    height: observation.height,
                };
            }
        } else {
            if observation.spent_original != intent.inputs {
                return Err(Refusal::RecoveryGuarded);
            }
            // A late original outcome remains protected while recovery runs.
            // Its real spends invalidate dependent children; retain all bytes.
            for child in next
                .intents
                .values_mut()
                .filter(|child| child.root == Some(command))
            {
                child.stage = match child.stage {
                    Stage::Authorized { tx, .. } => Stage::Invalidated {
                        tx,
                        height: observation.height,
                    },
                    Stage::Reserved => Stage::ClosedUnbuilt {
                        height: observation.height,
                    },
                    _ => continue,
                };
            }
        }
        self.transition(next)
    }
    /// Persist committed invalidation even when paid policy is disabled or spent.
    /// Invalidated exact bytes become nondispatchable before another child exists.
    pub fn observe_invalidation(
        &self,
        proof: CommittedInvalidation,
    ) -> Result<Transition, Refusal> {
        if proof.context != self.context || proof.height < self.height {
            return Err(Refusal::MissingInvalidation);
        }
        let (command, child) = self.intents.iter().find(|(_,intent)|
            matches!(intent.stage, Stage::Authorized {tx,..} if tx==proof.candidate)
        ).ok_or(Refusal::MissingInvalidation)?;
        let root = child.root.ok_or(Refusal::MissingInvalidation)?;
        let original = self
            .intents
            .get(&root)
            .ok_or(Refusal::MissingInvalidation)?;
        let (tx, public_nullifiers) = match &child.stage {
            Stage::Authorized {
                tx,
                public_nullifiers,
                ..
            } => (*tx, public_nullifiers),
            _ => return Err(Refusal::MissingInvalidation),
        };
        if proof.spending_tx == tx
            || !public_nullifiers.contains(&proof.conflicting_nullifier)
            || proof.original_real != original.inputs
            || !proof.surviving_real.is_subset(&proof.original_real)
            || proof.surviving_real.contains(&proof.conflicting_nullifier)
        {
            return Err(Refusal::MissingInvalidation);
        }
        let mut next = self.clone();
        next.height = proof.height;
        let child = next
            .intents
            .get_mut(command)
            .ok_or(Refusal::MissingInvalidation)?;
        child.stage = Stage::Invalidated {
            tx,
            height: proof.height,
        };
        child.invalidation = Some(proof);
        self.transition(next)
    }

    pub fn reserve_recovery(
        &self,
        child_command: Id,
        request: &[u8],
        root: Id,
        fee: u64,
        eligibility: RecoveryEligibility,
    ) -> Result<(CommandDecision, Option<Transition>), Refusal> {
        if fee != self.context.fixed_fee
            || eligibility.context != self.context
            || eligibility.root != root
            || request.is_empty()
            || request.len() > MAX_REQUEST
        {
            return Err(Refusal::RecoveryGuarded);
        }
        // A repeated local recovery command resumes its exact persisted intent,
        // even after policy disable/stop; it never reserves more paid authority.
        if let Some(old) = self.intents.get(&child_command) {
            if old.root != Some(root)
                || old.request != request
                || old.reserved_fee != fee
                || old.inputs != eligibility.surviving_real
                || self
                    .intents
                    .get(&root)
                    .is_none_or(|original| original.inputs != eligibility.original_real)
            {
                return Err(Refusal::DuplicateMismatch);
            }
            return Ok((CommandDecision::ResumeIntent, None));
        }
        if self.stopped {
            return Err(Refusal::Stopped);
        }
        let policy = self.policy.as_ref().ok_or(Refusal::PolicyDisabled)?;
        if !policy.enabled {
            return Err(Refusal::PolicyDisabled);
        }
        if !policy.permitted_roots.contains(&root)
            || eligibility.original_real.is_empty()
            || eligibility.original_real.len() > 2
            || !eligibility
                .surviving_real
                .is_subset(&eligibility.original_real)
        {
            return Err(Refusal::RecoveryGuarded);
        }
        if eligibility.surviving_real.is_empty() {
            return Err(Refusal::NoRealSurvivor);
        }
        let original = self.intents.get(&root).ok_or(Refusal::Missing)?;
        if original.root.is_some()
            || original.inputs != eligibility.original_real
            || !matches!(
                original.stage,
                Stage::Authorized { .. } | Stage::Fenced { .. }
            )
        {
            return Err(Refusal::RecoveryGuarded);
        }
        let previous = self
            .intents
            .values()
            .filter(|intent| intent.root == Some(root))
            .max_by_key(|intent| intent.first_counter);
        if let Some(child) = previous {
            let proof = child
                .invalidation
                .as_ref()
                .ok_or(Refusal::MissingInvalidation)?;
            if !matches!(child.stage, Stage::Invalidated {tx,height} if tx==proof.candidate && height==proof.height)
                || proof.context != self.context
                || proof.original_real != eligibility.original_real
                || proof.surviving_real != eligibility.surviving_real
            {
                return Err(Refusal::MissingInvalidation);
            }
        }
        let mut next = self.clone();
        let totals = next.per_root.entry(root).or_default();
        let candidates = totals
            .candidates
            .checked_add(1)
            .ok_or(Refusal::PolicyExhausted)?;
        let fees = totals
            .fees
            .checked_add(fee)
            .ok_or(Refusal::PolicyExhausted)?;
        let aggregate_candidates = next
            .aggregate
            .candidates
            .checked_add(1)
            .ok_or(Refusal::PolicyExhausted)?;
        let aggregate_fees = next
            .aggregate
            .fees
            .checked_add(fee)
            .ok_or(Refusal::PolicyExhausted)?;
        if fee == 0
            || candidates > policy.per_root_candidates
            || fees > policy.per_root_fees
            || aggregate_candidates > policy.total_candidates
            || aggregate_fees > policy.total_fees
        {
            return Err(Refusal::PolicyExhausted);
        }
        if request.is_empty() || request.len() > MAX_REQUEST {
            return Err(Refusal::Bounds);
        }
        let counter = next.next_counter.checked_add(2).ok_or(Refusal::Bounds)?;
        let active = next
            .intents
            .values()
            .filter(|intent| {
                matches!(
                    intent.stage,
                    Stage::Reserved | Stage::Authorized { .. } | Stage::Fenced { .. }
                )
            })
            .count();
        // Recovery is existing-work completion, with a separately reserved slot.
        if active
            >= self
                .limits
                .active
                .checked_add(self.limits.completion_queue)
                .ok_or(Refusal::Bounds)?
        {
            return Err(Refusal::Backpressure);
        }
        totals.candidates = candidates;
        totals.fees = fees;
        if previous.is_none() {
            let original = next.intents.get_mut(&root).ok_or(Refusal::Missing)?;
            original.stage = match &original.stage {
                Stage::Authorized { tx, bytes, .. } => Stage::Fenced {
                    tx: *tx,
                    bytes: bytes.clone(),
                },
                _ => return Err(Refusal::RecoveryGuarded),
            };
        }
        next.aggregate = Reservations {
            candidates: aggregate_candidates,
            fees: aggregate_fees,
        };
        next.intents.insert(
            child_command,
            Intent {
                request: request.to_vec(),
                inputs: eligibility.surviving_real.clone(),
                first_counter: next.next_counter,
                next_counter: counter,
                root: Some(root),
                policy_version: Some(policy.version),
                reserved_fee: fee,
                scheduling_paused: false,
                retained_transaction: None,
                invalidation: None,
                stage: Stage::Reserved,
            },
        );
        // Move survivor worker ownership without releasing the original episode.
        for input in eligibility.surviving_real {
            next.locks.insert(input, child_command);
        }
        next.next_counter = counter;
        Ok((CommandDecision::NewIntent, Some(self.transition(next)?)))
    }
    /// Control envelopes and exact retries retain monetary reservations unchanged.
    pub fn obligations(&self) -> bool {
        self.intents.values().any(|intent| {
            matches!(
                intent.stage,
                Stage::Reserved | Stage::Authorized { .. } | Stage::Fenced { .. }
            )
        })
    }
}

#[derive(Clone, Copy)]
pub struct SchedulerCursor {
    last: Option<Id>,
    delay_ms: u64,
}
impl Default for SchedulerCursor {
    fn default() -> Self {
        Self {
            last: None,
            delay_ms: 0,
        }
    }
}

pub struct Scheduler {
    cursor: SchedulerCursor,
    due_ms: u64,
    observed_ms: u64,
    limits: Limits,
}
impl Scheduler {
    /// Saved state contains a delay, never an Instant or previous boot deadline.
    pub fn reopen(cursor: SchedulerCursor, now_ms: u64, limits: Limits) -> Result<Self, Refusal> {
        Admission::new(limits)?;
        let delay = cursor
            .delay_ms
            .max(limits.reboot_backoff_ms)
            .min(limits.maximum_backoff_ms);
        Ok(Self {
            cursor,
            due_ms: now_ms.checked_add(delay).ok_or(Refusal::Clock)?,
            observed_ms: now_ms,
            limits,
        })
    }
    /// Input is one authenticated bounded index page, including wraparound.
    /// The index provider starts strictly after saved last, not at the first root.
    pub fn select_page(&mut self, page: &[Id], now_ms: u64) -> Result<Vec<Id>, Refusal> {
        let after = self.cursor.last;
        let order = |id: &Id| (after.is_some_and(|last| *id <= last), *id);
        if page.len() > self.limits.page
            || page
                .windows(2)
                .any(|pair| order(&pair[0]) >= order(&pair[1]))
        {
            return Err(Refusal::Bounds);
        }
        if now_ms < self.observed_ms {
            self.due_ms = now_ms
                .checked_add(self.limits.reboot_backoff_ms)
                .ok_or(Refusal::Clock)?;
        }
        self.observed_ms = now_ms;
        if now_ms < self.due_ms {
            return Ok(Vec::new());
        }
        if let Some(last) = page.last() {
            self.cursor.last = Some(*last);
        }
        // Persist this next cursor/delay before another scheduling turn.
        self.cursor.delay_ms = self
            .cursor
            .delay_ms
            .max(self.limits.reboot_backoff_ms)
            .saturating_mul(2)
            .min(self.limits.maximum_backoff_ms);
        self.due_ms = now_ms
            .checked_add(self.cursor.delay_ms)
            .ok_or(Refusal::Clock)?;
        Ok(page.to_vec())
    }
    pub fn cursor(&self) -> SchedulerCursor {
        self.cursor
    }
    pub fn after(&self) -> Option<Id> {
        self.cursor.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> Id {
        [n; 32]
    }
    fn inputs(ns: &[u8]) -> BTreeSet<Id> {
        ns.iter().copied().map(id).collect()
    }
    fn context() -> Context {
        Context {
            wallet: id(1),
            network: id(2),
            config: id(3),
            genesis: id(4),
            profile: id(5),
            recovery_contract: Some(id(6)),
            fixed_fee: 1,
        }
    }
    fn state() -> RuntimeContract {
        RuntimeContract::empty(context(), id(7), Limits::default()).unwrap()
    }
    // Model-selected commits test ordering only. They do not prove fsync or mint
    // any production signed-history, proof, or authenticated-store capability.
    fn commit(state: &mut RuntimeContract, transition: Transition) {
        let selected = SelectedGeneration {
            context: state.context,
            previous: state.generation,
            selected: transition.next.generation,
            transition_digest: transition.digest,
        };
        state.install(transition, selected).unwrap();
    }
    fn command(state: &mut RuntimeContract, command: u8, ns: &[u8]) {
        let (_, transition) = state
            .command(id(command), &[command], inputs(ns), 2)
            .unwrap();
        commit(state, transition.unwrap());
    }
    fn verified(state: &RuntimeContract, command: u8, tx: u8) -> VerifiedWorkerResult {
        {
            let lease = state.lease(id(command)).unwrap();
            let mut public_nullifiers = lease.inputs.clone();
            if public_nullifiers.len() == 1 {
                public_nullifiers.insert(id(250));
            }
            VerifiedWorkerResult {
                lease,
                tx: id(tx),
                bytes: vec![tx; 12],
                public_nullifiers,
                fee: state.context.fixed_fee,
            }
        }
    }
    fn authorize(state: &mut RuntimeContract, command: u8, tx: u8) {
        let transition = state.authorize(verified(state, command, tx)).unwrap();
        commit(state, transition);
    }
    fn policy(state: &mut RuntimeContract, enabled: bool, version: u64, count: u64) {
        if state
            .intents
            .get(&id(10))
            .is_some_and(|intent| matches!(intent.stage, Stage::Reserved))
        {
            authorize(state, 10, 40);
        }
        let p = Policy {
            version,
            context: state.context,
            enabled,
            permitted_roots: inputs(&[10]),
            per_root_candidates: count,
            total_candidates: count,
            per_root_fees: 5,
            total_fees: 5,
        };
        let transition = state.set_policy(p).unwrap();
        commit(state, transition);
    }
    fn eligibility(ns: &[u8]) -> RecoveryEligibility {
        RecoveryEligibility {
            context: context(),
            root: id(10),
            original_real: inputs(&[20, 21]),
            surviving_real: inputs(ns),
        }
    }
    fn child(
        state: &mut RuntimeContract,
        child: u8,
        ns: &[u8],
        invalidation: Option<CommittedInvalidation>,
    ) {
        if let Some(proof) = invalidation {
            let transition = state.observe_invalidation(proof).unwrap();
            commit(state, transition);
        }
        let (_, transition) = state
            .reserve_recovery(id(child), &[child], id(10), 1, eligibility(ns))
            .unwrap();
        commit(state, transition.unwrap());
    }
    fn invalidation(tx: u8) -> CommittedInvalidation {
        CommittedInvalidation {
            context: context(),
            height: 8,
            candidate: id(tx),
            conflicting_nullifier: id(20),
            spending_tx: id(90),
            original_real: inputs(&[20, 21]),
            surviving_real: inputs(&[21]),
        }
    }

    #[test]
    fn duplicate_commands_resume_exact_intent_and_mismatch_refuses() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        assert_eq!(s.next_counter, 2);
        assert!(matches!(
            s.command(id(10), &[10], inputs(&[20, 21]), 2),
            Ok((CommandDecision::ResumeIntent, None))
        ));
        assert!(matches!(
            s.command(id(10), &[11], inputs(&[20, 21]), 2),
            Err(Refusal::DuplicateMismatch)
        ));
        assert!(matches!(
            s.command(id(11), &[11], inputs(&[20]), 2),
            Err(Refusal::InputLocked)
        ));
        assert_eq!(s.next_counter, 2);
    }
    #[test]
    fn staged_intent_and_authorization_are_invisible_until_selected() {
        let mut s = state();
        let (_, transition) = s.command(id(10), &[10], inputs(&[20]), 2).unwrap();
        assert_eq!(s.next_counter, 0);
        assert!(s.lease(id(10)).is_err());
        commit(&mut s, transition.unwrap());
        let transition = s.authorize(verified(&s, 10, 40)).unwrap();
        assert!(s.exact_outbox(id(10)).is_err());
        commit(&mut s, transition);
        assert_eq!(s.exact_outbox(id(10)).unwrap(), (id(40), &[40; 12][..]));
    }
    #[test]
    fn stale_concurrent_worker_never_submits_or_reuses_counters() {
        let mut s = state();
        command(&mut s, 10, &[20]);
        let old = verified(&s, 10, 40);
        command(&mut s, 11, &[21]);
        assert!(matches!(s.authorize(old), Err(Refusal::StaleWorker)));
        assert_eq!(s.next_counter, 4);
        assert_eq!(s.locks.len(), 2);
        authorize(&mut s, 10, 40);
        assert_eq!(s.exact_outbox(id(10)).unwrap().1, &[40; 12]);
    }
    #[test]
    fn owner_context_and_input_mutation_reject_worker_result() {
        for which in 0..4 {
            let mut s = state();
            command(&mut s, 10, &[20]);
            let mut result = verified(&s, 10, 40);
            match which {
                0 => result.lease.owner = id(99),
                1 => result.lease.context.network = id(99),
                2 => result.lease.inputs = inputs(&[99]),
                _ => result.lease.next_counter += 1,
            }
            assert!(matches!(s.authorize(result), Err(Refusal::StaleWorker)));
            assert_eq!(s.locks.get(&id(20)), Some(&id(10)));
        }
    }
    #[test]
    fn cancelled_or_disappeared_worker_resumes_original_preproof_intent() {
        let mut s = state();
        command(&mut s, 10, &[20]);
        let old = verified(&s, 10, 40);
        let transition = s.stop_scheduling().unwrap();
        commit(&mut s, transition);
        assert!(s.obligations());
        assert!(matches!(s.authorize(old), Err(Refusal::StaleWorker)));
        let transition = s.resume_scheduling(id(8)).unwrap();
        commit(&mut s, transition);
        assert_eq!(s.next_counter, 2);
        assert_eq!(s.intents[&id(10)].request, vec![10]);
        authorize(&mut s, 10, 40);
        assert_eq!(s.next_counter, 2);
    }
    #[test]
    fn exact_retry_and_stop_retain_bytes_locks_and_observation_duties() {
        let mut s = state();
        command(&mut s, 10, &[20]);
        authorize(&mut s, 10, 40);
        let transition = s.stop_scheduling().unwrap();
        commit(&mut s, transition);
        assert_eq!(s.exact_outbox(id(10)).unwrap().1, &[40; 12]);
        assert!(s.obligations());
        assert!(matches!(
            s.command(id(11), &[11], inputs(&[21]), 2),
            Err(Refusal::Stopped)
        ));
        let observation = CheckpointObservation {
            context: context(),
            height: 3,
            tx: id(40),
            spent_owned: inputs(&[20]),
            spent_original: inputs(&[20]),
        };
        let transition = s.checkpoint(observation).unwrap();
        commit(&mut s, transition);
        assert!(s.locks.is_empty());
        assert!(s.exact_outbox(id(10)).is_err());
    }
    #[test]
    fn first_candidate_needs_policy_and_existing_eligibility() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        assert!(matches!(
            s.reserve_recovery(id(11), &[11], id(10), 1, eligibility(&[20, 21])),
            Err(Refusal::PolicyDisabled)
        ));
        policy(&mut s, true, 1, 2);
        child(&mut s, 11, &[20, 21], None);
        assert_eq!(s.aggregate.candidates, 1);
        assert_eq!(s.aggregate.fees, 1);
        assert_eq!(s.intents[&id(11)].reserved_fee, 1);
        assert_eq!(s.next_counter, 4);
    }
    #[test]
    fn replacement_requires_whole_candidate_invalidation_and_real_survivors() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        assert!(matches!(
            s.reserve_recovery(id(12), &[12], id(10), 1, eligibility(&[21])),
            Err(Refusal::MissingInvalidation)
        ));
        let mut forged = invalidation(41);
        forged.spending_tx = id(41);
        assert!(matches!(
            s.observe_invalidation(forged),
            Err(Refusal::MissingInvalidation)
        ));
        assert!(matches!(
            s.reserve_recovery(id(12), &[12], id(10), 1, eligibility(&[])),
            Err(Refusal::NoRealSurvivor)
        ));
        child(&mut s, 12, &[21], Some(invalidation(41)));
        assert_eq!(s.aggregate.candidates, 2);
        assert!(matches!(s.intents[&id(11)].stage,Stage::Invalidated {tx,height:8} if tx==id(41)));
        assert_eq!(s.locks.get(&id(21)), Some(&id(12)));
        assert_eq!(s.locks.get(&id(20)), Some(&id(11)));
    }
    #[test]
    fn disabled_or_exhausted_policy_does_not_abandon_paid_work() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 1);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        let transition = s.observe_invalidation(invalidation(41)).unwrap();
        commit(&mut s, transition);
        let before = (s.aggregate.candidates, s.aggregate.fees);
        assert!(matches!(
            s.reserve_recovery(id(12), &[12], id(10), 1, eligibility(&[21])),
            Err(Refusal::PolicyExhausted)
        ));
        policy(&mut s, false, 2, 1);
        assert!(matches!(
            s.reserve_recovery(id(12), &[12], id(10), 1, eligibility(&[21])),
            Err(Refusal::PolicyDisabled)
        ));
        assert!(matches!(s.exact_outbox(id(11)), Err(Refusal::Terminal)));
        assert_eq!(
            s.intents[&id(11)].retained_transaction.as_ref().unwrap().1,
            vec![41; 12]
        );
        assert!(s.obligations());
        assert_eq!(before, (s.aggregate.candidates, s.aggregate.fees));
    }
    #[test]
    fn forged_or_stale_selected_generation_never_installs() {
        let mut s = state();
        let (_, transition) = s.command(id(10), &[10], inputs(&[20]), 2).unwrap();
        let selected = SelectedGeneration {
            context: context(),
            previous: 0,
            selected: 2,
            transition_digest: transition.as_ref().unwrap().digest,
        };
        assert_eq!(
            s.install(transition.unwrap(), selected),
            Err(Refusal::Generation)
        );
        assert!(s.intents.is_empty());
        assert_eq!(s.next_counter, 0);
    }
    #[test]
    fn normal_saturation_preserves_completion_emergency_and_worker_reserves() {
        let limits = Limits {
            active: 1,
            normal_queue: 1,
            completion_queue: 1,
            emergency_queue: 1,
            normal_workers: 1,
            completion_workers: 1,
            ..Limits::default()
        };
        let mut admission = Admission::new(limits).unwrap();
        admission.enqueue(Lane::NewWork).unwrap();
        assert_eq!(admission.enqueue(Lane::NewWork), Err(Refusal::Backpressure));
        admission.enqueue(Lane::Completion).unwrap();
        admission.enqueue(Lane::Emergency).unwrap();
        admission.start_worker(false).unwrap();
        assert_eq!(admission.start_worker(false), Err(Refusal::Backpressure));
        admission.start_worker(true).unwrap();
        admission.finish_worker(false).unwrap();
        admission.finish_worker(true).unwrap();
        let mut s = RuntimeContract::empty(context(), id(7), limits).unwrap();
        command(&mut s, 10, &[20, 21]);
        assert!(matches!(
            s.command(id(12), &[12], inputs(&[22]), 2),
            Err(Refusal::Backpressure)
        ));
        policy(&mut s, true, 1, 1);
        child(&mut s, 11, &[20, 21], None);
    }
    #[test]
    fn paged_scheduler_advances_after_unresolved_roots_and_survives_reboot() {
        let limits = Limits {
            page: 2,
            ..Limits::default()
        };
        let mut scheduler = Scheduler::reopen(SchedulerCursor::default(), 1000, limits).unwrap();
        assert!(scheduler
            .select_page(&[id(10), id(11)], 1099)
            .unwrap()
            .is_empty());
        assert_eq!(
            scheduler.select_page(&[id(10), id(11)], 1100).unwrap(),
            vec![id(10), id(11)]
        );
        assert_eq!(scheduler.after(), Some(id(11)));
        let cursor = scheduler.cursor();
        let mut reboot = Scheduler::reopen(cursor, 0, limits).unwrap();
        assert!(reboot
            .select_page(&[id(12), id(13)], 199)
            .unwrap()
            .is_empty());
        assert_eq!(
            reboot.select_page(&[id(12), id(13)], 200).unwrap(),
            vec![id(12), id(13)]
        );
        assert_eq!(reboot.after(), Some(id(13)));
        assert!(reboot.select_page(&[id(14)], 1).unwrap().is_empty());
        assert_eq!(reboot.select_page(&[id(14)], 101).unwrap(), vec![id(14)]);
    }
    #[test]
    fn timers_never_construct_replacement_authority_and_pages_are_bounded() {
        let mut scheduler =
            Scheduler::reopen(SchedulerCursor::default(), 0, Limits::default()).unwrap();
        assert!(scheduler.select_page(&vec![id(10); 17], 1000).is_err());
        assert!(scheduler.select_page(&[id(10), id(10)], 1000).is_err());
        // Scheduler yields work IDs only; reserve_recovery still requires the
        // opaque committed invalidation token tested above at every time.
        assert_eq!(
            scheduler.select_page(&[id(10)], u64::MAX),
            Err(Refusal::Clock)
        );
    }
    #[test]
    fn checked_counters_and_complete_checkpoint_owned_scope_refuse() {
        let mut s = state();
        s.next_counter = u64::MAX;
        assert!(matches!(
            s.command(id(10), &[10], inputs(&[20]), 2),
            Err(Refusal::Bounds)
        ));
        s.next_counter = 0;
        command(&mut s, 10, &[20, 21]);
        authorize(&mut s, 10, 40);
        let observation = CheckpointObservation {
            context: context(),
            height: 1,
            tx: id(40),
            spent_owned: inputs(&[20]),
            spent_original: inputs(&[20]),
        };
        assert!(matches!(
            s.checkpoint(observation),
            Err(Refusal::RecoveryGuarded)
        ));
        assert_eq!(s.locks.len(), 2);
    }

    #[test]
    fn per_command_cancellation_retains_exact_intent_and_rejects_old_worker() {
        let mut s = state();
        command(&mut s, 10, &[20]);
        let result = verified(&s, 10, 40);
        let transition = s.pause_command(id(10)).unwrap();
        commit(&mut s, transition);
        assert!(matches!(s.lease(id(10)), Err(Refusal::Stopped)));
        assert!(matches!(s.authorize(result), Err(Refusal::StaleWorker)));
        assert_eq!(s.next_counter, 2);
        assert_eq!(s.locks.get(&id(20)), Some(&id(10)));
        let transition = s.resume_command(id(10)).unwrap();
        commit(&mut s, transition);
        authorize(&mut s, 10, 40);
        assert_eq!(s.next_counter, 2);
    }

    #[test]
    fn recovery_fences_original_and_controls_never_charge_or_close_episode() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        assert!(s.exact_outbox(id(10)).is_ok());
        child(&mut s, 11, &[20, 21], None);
        assert!(matches!(s.exact_outbox(id(10)), Err(Refusal::Terminal)));
        assert!(
            matches!(&s.intents[&id(10)].stage, Stage::Fenced { tx, bytes } if *tx == id(40) && bytes == &[40;12])
        );
        let before = (s.aggregate.candidates, s.aggregate.fees, s.next_counter);
        let transition = s
            .observe_control(VerifiedControlObservation {
                context: context(),
                height: 5,
            })
            .unwrap();
        commit(&mut s, transition);
        assert_eq!(
            before,
            (s.aggregate.candidates, s.aggregate.fees, s.next_counter)
        );
        assert!(s.obligations());
        assert_eq!(s.locks.len(), 2);
    }

    #[test]
    fn dummy_conflict_invalidates_candidate_without_unlocking_real_survivor() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        child(&mut s, 12, &[21], Some(invalidation(41)));
        authorize(&mut s, 12, 42);
        let proof = CommittedInvalidation {
            context: context(),
            height: 9,
            candidate: id(42),
            conflicting_nullifier: id(250),
            spending_tx: id(91),
            original_real: inputs(&[20, 21]),
            surviving_real: inputs(&[21]),
        };
        child(&mut s, 13, &[21], Some(proof));
        assert_eq!(s.locks.get(&id(21)), Some(&id(13)));
        assert_eq!(s.aggregate.candidates, 3);
    }

    #[test]
    fn checkpointed_child_closes_root_only_when_all_original_real_inputs_spent() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        child(&mut s, 12, &[21], Some(invalidation(41)));
        authorize(&mut s, 12, 42);
        let observation = CheckpointObservation {
            context: context(),
            height: 9,
            tx: id(42),
            spent_owned: inputs(&[21]),
            spent_original: inputs(&[20, 21]),
        };
        let transition = s.checkpoint(observation).unwrap();
        commit(&mut s, transition);
        assert!(
            matches!(s.intents[&id(10)].stage, Stage::Recovered { child, height:9 } if child==id(42))
        );
        assert!(s.locks.is_empty());
        assert!(!s.obligations());
        assert!(s.exact_outbox(id(10)).is_err());
    }

    #[test]
    fn late_original_checkpoint_preserves_bytes_and_closes_unbuilt_child() {
        for built in [false, true] {
            let mut s = state();
            command(&mut s, 10, &[20, 21]);
            policy(&mut s, true, 1, 3);
            child(&mut s, 11, &[20, 21], None);
            if built {
                authorize(&mut s, 11, 41);
            }
            let transition = s
                .checkpoint(CheckpointObservation {
                    context: context(),
                    height: 10,
                    tx: id(40),
                    spent_owned: inputs(&[20, 21]),
                    spent_original: inputs(&[20, 21]),
                })
                .unwrap();
            commit(&mut s, transition);
            assert!(!s.obligations());
            assert!(s.locks.is_empty());
            assert!(s.lease(id(11)).is_err());
            assert!(s.exact_outbox(id(10)).is_err());
            assert!(s.exact_outbox(id(11)).is_err());
            assert_eq!(
                s.intents[&id(10)].retained_transaction.as_ref().unwrap().1,
                vec![40; 12]
            );
            if built {
                assert_eq!(
                    s.intents[&id(11)].retained_transaction.as_ref().unwrap().1,
                    vec![41; 12]
                );
                assert!(
                    matches!(s.intents[&id(11)].stage,Stage::Invalidated {tx,height:10} if tx==id(41))
                );
            } else {
                assert!(matches!(
                    s.intents[&id(11)].stage,
                    Stage::ClosedUnbuilt { height: 10 }
                ));
            }
        }
    }

    #[test]
    fn selected_generation_cannot_swap_distinct_same_generation_transitions() {
        let mut s = state();
        let (_, a) = s.command(id(10), &[10], inputs(&[20]), 2).unwrap();
        let (_, b) = s.command(id(11), &[11], inputs(&[21]), 2).unwrap();
        let a = a.unwrap();
        let b = b.unwrap();
        assert_ne!(a.digest, b.digest);
        let persisted_a = SelectedGeneration {
            context: context(),
            previous: 0,
            selected: 1,
            transition_digest: a.digest,
        };
        assert_eq!(s.install(b, persisted_a), Err(Refusal::Generation));
        assert_eq!(s.generation, 0);
        assert!(s.intents.is_empty());
        assert!(s.locks.is_empty());
        commit(&mut s, a);
        assert_eq!(s.intents[&id(10)].request, vec![10]);
        assert!(!s.intents.contains_key(&id(11)));
    }

    #[test]
    fn canonical_commit_binds_private_request_bytes_not_only_generation() {
        let s = state();
        let (_, a) = s.command(id(10), &[10], inputs(&[20]), 2).unwrap();
        let (_, b) = s.command(id(10), &[11], inputs(&[20]), 2).unwrap();
        assert_ne!(a.unwrap().digest, b.unwrap().digest);
    }

    #[test]
    fn trusted_descriptor_fee_cannot_be_under_reserved_or_changed_by_worker() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        for fee in [0, 2] {
            assert!(matches!(
                s.reserve_recovery(id(11), &[11], id(10), fee, eligibility(&[20, 21])),
                Err(Refusal::RecoveryGuarded)
            ));
        }
        assert_eq!(s.aggregate.fees, 0);
        assert_eq!(s.next_counter, 2);
        child(&mut s, 11, &[20, 21], None);
        let mut result = verified(&s, 11, 41);
        result.fee = 2;
        assert!(matches!(s.authorize(result), Err(Refusal::UnverifiedBytes)));
        assert_eq!(s.intents[&id(11)].reserved_fee, s.context.fixed_fee);
        assert!(s.exact_outbox(id(11)).is_err());
    }

    #[test]
    fn disabled_policy_still_persists_invalidation_and_stops_exact_dispatch() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        policy(&mut s, false, 2, 3);
        let before = (s.aggregate.candidates, s.aggregate.fees, s.next_counter);
        let transition = s.observe_invalidation(invalidation(41)).unwrap();
        commit(&mut s, transition);
        assert!(s.exact_outbox(id(11)).is_err());
        assert!(matches!(s.intents[&id(11)].stage,Stage::Invalidated {tx,height:8} if tx==id(41)));
        assert!(matches!(
            s.reserve_recovery(id(12), &[12], id(10), 1, eligibility(&[21])),
            Err(Refusal::PolicyDisabled)
        ));
        assert_eq!(
            before,
            (s.aggregate.candidates, s.aggregate.fees, s.next_counter)
        );
        assert_eq!(s.locks.get(&id(21)), Some(&id(11)));
        assert!(s.obligations());
    }

    #[test]
    fn repeated_recovery_command_resumes_after_disable_without_paid_debit() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        authorize(&mut s, 11, 41);
        policy(&mut s, false, 2, 3);
        let before = (
            s.generation,
            s.aggregate.candidates,
            s.aggregate.fees,
            s.next_counter,
        );
        assert!(matches!(
            s.reserve_recovery(id(11), &[11], id(10), 1, eligibility(&[20, 21])),
            Ok((CommandDecision::ResumeIntent, None))
        ));
        assert!(matches!(
            s.reserve_recovery(id(11), &[12], id(10), 1, eligibility(&[20, 21])),
            Err(Refusal::DuplicateMismatch)
        ));
        assert_eq!(
            before,
            (
                s.generation,
                s.aggregate.candidates,
                s.aggregate.fees,
                s.next_counter
            )
        );
        assert_eq!(s.exact_outbox(id(11)).unwrap().1, &[41; 12]);
    }

    #[test]
    fn descriptor_fee_ten_rejects_reservation_and_worker_fee_one() {
        let mut trusted = context();
        trusted.fixed_fee = 10;
        let mut s = RuntimeContract::empty(trusted, id(7), Limits::default()).unwrap();
        command(&mut s, 10, &[20, 21]);
        authorize(&mut s, 10, 40);
        let transition = s
            .set_policy(Policy {
                version: 1,
                context: trusted,
                enabled: true,
                permitted_roots: inputs(&[10]),
                per_root_candidates: 2,
                total_candidates: 2,
                per_root_fees: 20,
                total_fees: 20,
            })
            .unwrap();
        commit(&mut s, transition);
        let eligible = || RecoveryEligibility {
            context: trusted,
            root: id(10),
            original_real: inputs(&[20, 21]),
            surviving_real: inputs(&[20, 21]),
        };
        assert!(matches!(
            s.reserve_recovery(id(11), &[11], id(10), 1, eligible()),
            Err(Refusal::RecoveryGuarded)
        ));
        let (_, transition) = s
            .reserve_recovery(id(11), &[11], id(10), 10, eligible())
            .unwrap();
        commit(&mut s, transition.unwrap());
        assert_eq!(s.aggregate.fees, 10);
        let mut result = verified(&s, 11, 41);
        result.fee = 1;
        assert!(matches!(s.authorize(result), Err(Refusal::UnverifiedBytes)));
        assert!(s.exact_outbox(id(11)).is_err());
    }

    #[test]
    fn duplicate_recovery_with_changed_original_authority_refuses() {
        let mut s = state();
        command(&mut s, 10, &[20, 21]);
        policy(&mut s, true, 1, 3);
        child(&mut s, 11, &[20, 21], None);
        let mut changed = eligibility(&[20, 21]);
        changed.original_real = inputs(&[20, 21, 22]);
        assert!(matches!(
            s.reserve_recovery(id(11), &[11], id(10), 1, changed),
            Err(Refusal::DuplicateMismatch)
        ));
        assert_eq!(s.aggregate.candidates, 1);
        assert_eq!(s.next_counter, 4);
    }
}
