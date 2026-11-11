//! Exact local materialization of remotely serialized Catalog decisions.
//!
//! The authority owns currentness and selection. This module owns authenticated
//! complete replay, the retained local lease and publication of the selected
//! ciphertext. A historical decision can finish its original pending selection;
//! it cannot authorize another command.
use crate::{
    Catalog, Command, Error, Expectation, ImportCommand, Result, Scope, StorageKey,
    envelope::{self, Kind},
    files::{self, Lease, SELECTED},
    model::{self, Stored},
};
use cec_core::pndr_catalog_authority::{
    self as authority, Current, Enrollment, State, VerifiedDecision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{cell::Cell, fs, path::Path};

const LINEAGE: &str = "lineage.enc";
const CANDIDATE: &str = "candidate.enc";
const INTENT: &str = "candidate-intent.enc";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lineage {
    identity: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adoption: Option<Adoption>,
    #[serde(default, skip_serializing_if = "is_false")]
    enrollment_pending: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Immutable original installation pin. It remains outside the semantic body
/// and permits only exact continuation of a partially installed destination.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Adoption {
    head: [u8; 32],
    generation: u64,
    digest: [u8; 32],
    payload: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Operation {
    Command { value: Command },
    Import { value: ImportCommand },
}

impl Operation {
    fn request(&self) -> [u8; 32] {
        match self {
            Self::Command { value } => value.request_id,
            Self::Import { value } => value.request_id,
        }
    }

    fn commitment(&self) -> Result<[u8; 32]> {
        // Preserve the original public command encoding. The enum tag keeps an
        // import and a derived action in separate exact-command domains.
        Ok(authority::command_identity(&model::encode(self)?))
    }

    fn apply(&self, stored: &Stored) -> Result<Stored> {
        let body = match self {
            Self::Command { value } => stored.body.apply(value)?.0,
            Self::Import { value } => stored.body.apply_import(value)?.0,
        };
        let next = Stored {
            body,
            checked: stored.checked.clone(),
        };
        next.validate()?;
        Ok(next)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    lineage: [u8; 32],
    predecessor: [u8; 32],
    epoch: u64,
    before_generation: u64,
    before_digest: [u8; 32],
    before_payload: [u8; 32],
    payload_digest: [u8; 32],
    operation: Operation,
}

/// Resolution of an original staged request against a complete current body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StagedResolution {
    Accepted,
    Rejected,
}

/// One durably retained exact candidate. Its ciphertext is safe to send only to
/// the enrolled private authority. It contains encrypted private metadata; no
/// plaintext command or raw Catalog key is exposed by this type.
///
/// Preparing a candidate grants no allocation result and changes no live body.
/// Only the authority's matching durable decision can select these exact bytes.
pub struct StagedCandidate {
    pending: Pending,
    after: State,
    payload: Vec<u8>,
}

impl StagedCandidate {
    pub fn lineage(&self) -> [u8; 32] {
        self.pending.lineage
    }
    pub fn request(&self) -> [u8; 32] {
        self.pending.operation.request()
    }
    pub fn command(&self) -> Result<[u8; 32]> {
        self.pending.operation.commitment()
    }
    pub fn predecessor(&self) -> [u8; 32] {
        self.pending.predecessor
    }
    pub fn epoch(&self) -> u64 {
        self.pending.epoch
    }
    pub fn before(&self) -> State {
        State {
            generation: self.pending.before_generation,
            digest: self.pending.before_digest,
            payload: self.pending.before_payload,
        }
    }
    pub fn after(&self) -> &State {
        &self.after
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Io),
    }
}

pub(crate) fn read_lineage(
    lease: &Lease,
    key: &StorageKey,
    scope: Scope,
    resync: bool,
) -> Result<Option<Lineage>> {
    let path = lease.path.join(LINEAGE);
    if !exists(&path)? {
        return Ok(None);
    }
    let bytes = files::read(&path)?;
    let raw = envelope::open(key, scope, Kind::Lineage, &bytes)?;
    let marker: Lineage = model::decode(&raw)?;
    if marker.identity == [0; 32] {
        return Err(Error::Invalid);
    }
    if resync {
        files::resync(&path, &bytes)?;
    }
    Ok(Some(marker))
}

pub(crate) fn check_lineage(catalog: &Catalog) -> Result<()> {
    let scope = catalog.stored.body.scope;
    if read_lineage(&catalog.lease, &catalog.key, scope, false)? != catalog.lineage {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn semantic_state(identity: &Expectation, payload: &[u8]) -> State {
    State {
        generation: identity.generation,
        digest: identity.digest,
        payload: authority::payload_identity(payload),
    }
}

fn state_matches(identity: &Expectation, state: &State) -> bool {
    identity.generation == state.generation && identity.digest == state.digest
}

fn open_selected(key: &StorageKey, scope: Scope, payload: &[u8]) -> Result<Stored> {
    let raw = envelope::open(key, scope, Kind::Live, payload)?;
    let stored: Stored = model::decode(&raw)?;
    stored.validate()?;
    if stored.body.identity()?.scope != scope {
        return Err(Error::Authentication);
    }
    Ok(stored)
}

fn retain_exact(path: &Path, bytes: &[u8]) -> Result<()> {
    if exists(path)? {
        if files::read(path)? != bytes {
            return Err(Error::Conflict);
        }
        files::resync(path, bytes)
    } else {
        files::publish(path, bytes, false)
    }
}

impl Catalog {
    /// Exact selected live ciphertext for initial private enrollment. This is
    /// distinct from a captured checkpoint, which remains inactive metadata.
    pub fn selected_payload(&self) -> Result<Vec<u8>> {
        self.check_current()?;
        files::read(&self.lease.path.join(SELECTED))
    }

    pub fn lineage(&self) -> Result<Option<[u8; 32]>> {
        self.check_current()?;
        Ok(self.lineage.as_ref().map(|lineage| lineage.identity))
    }

    /// Freeze the exact original local Catalog before any remote enrollment
    /// effect. This durable pending guard grants no current authority. A crash
    /// before enrollment completion still refuses direct semantic mutation.
    pub fn guard_enrollment(&mut self, enrollment: &Enrollment) -> Result<()> {
        let payload = self.selected_payload()?;
        self.guard_enrollment_payload(enrollment, &payload)
    }

    /// Resume the original retained enrollment ciphertext even when a local
    /// checkpoint has since updated only checked-capture bookkeeping. The native
    /// journal must retain these bytes before any remote enrollment effect.
    pub fn guard_enrollment_payload(
        &mut self,
        enrollment: &Enrollment,
        payload: &[u8],
    ) -> Result<()> {
        self.check_current()?;
        let lineage = enrollment.identity().map_err(|_| Error::Authentication)?;
        let identity = self.stored.body.identity()?;
        let retained = open_selected(&self.key, identity.scope, payload)?;
        if enrollment.scope != identity.scope.authority_binding()
            || retained.body != self.stored.body
            || semantic_state(&retained.body.identity()?, payload) != enrollment.initial
        {
            return Err(Error::Conflict);
        }
        if let Some(prior) = &self.lineage {
            return if prior.identity == lineage {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let marker = Lineage {
            identity: lineage,
            adoption: None,
            enrollment_pending: true,
        };
        let encrypted = envelope::seal(
            &self.key,
            identity.scope,
            Kind::Lineage,
            &model::encode(&marker)?,
        )?;
        if let Err(error) = files::publish(&self.lease.path.join(LINEAGE), &encrypted, false) {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        self.lineage = Some(marker);
        Ok(())
    }

    /// Bind this retained store to an already authenticated current enrollment.
    /// Initial enrollment must select the exact existing ciphertext. Thereafter
    /// checkpoint bookkeeping may change local bytes without changing the head.
    pub fn enroll_current(&mut self, current: &Current) -> Result<()> {
        self.check_current()?;
        let decision = current.decision();
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        let marker = Lineage {
            identity: lineage,
            adoption: None,
            enrollment_pending: false,
        };
        let replacing_pending = if let Some(prior) = &self.lineage {
            if prior.identity != marker.identity {
                return Err(Error::Conflict);
            }
            if !prior.enrollment_pending {
                return self.check_authority(current);
            }
            true
        } else {
            false
        };
        let bytes = self.selected_payload()?;
        let identity = self.stored.body.identity()?;
        let authoritative = open_selected(&self.key, identity.scope, decision.payload())?;
        if authoritative.body != self.stored.body
            || decision.enrollment().scope != identity.scope.authority_binding()
            || !state_matches(&identity, decision.state())
            || (!replacing_pending
                && (authority::payload_identity(&bytes) != decision.state().payload
                    || bytes != decision.payload()))
        {
            return Err(Error::Conflict);
        }
        let encrypted = envelope::seal(
            &self.key,
            identity.scope,
            Kind::Lineage,
            &model::encode(&marker)?,
        )?;
        if let Err(error) = files::publish(
            &self.lease.path.join(LINEAGE),
            &encrypted,
            replacing_pending,
        ) {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        self.lineage = Some(marker);
        Ok(())
    }

    fn check_authority(&self, current: &Current) -> Result<()> {
        self.check_current()?;
        let decision = current.decision();
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        if self.lineage.as_ref().is_some_and(|x| x.enrollment_pending)
            || self.lineage.as_ref().map(|x| x.identity) != Some(lineage)
            || !state_matches(&self.stored.body.identity()?, decision.state())
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn prepare_candidate(
        &mut self,
        command: &Command,
        current: &Current,
    ) -> Result<StagedCandidate> {
        self.prepare(
            Operation::Command {
                value: command.clone(),
            },
            current,
        )
    }

    pub fn prepare_import_candidate(
        &mut self,
        command: &ImportCommand,
        current: &Current,
    ) -> Result<StagedCandidate> {
        self.prepare(
            Operation::Import {
                value: command.clone(),
            },
            current,
        )
    }

    fn pending(&self) -> Result<Option<Pending>> {
        let path = self.lease.path.join(INTENT);
        if !exists(&path)? {
            return Ok(None);
        }
        let bytes = files::read(&path)?;
        let scope = self.stored.body.identity()?.scope;
        let raw = envelope::open(&self.key, scope, Kind::Candidate, &bytes)?;
        let pending: Pending = model::decode(&raw)?;
        files::resync(&path, &bytes)?;
        Ok(Some(pending))
    }

    /// Reopen the original pending operation after an uncertain remote reply.
    /// Query this request before preparing or dispatching any new operation.
    pub fn staged_candidate(&self) -> Result<Option<StagedCandidate>> {
        self.check_current()?;
        self.pending()?
            .map(|pending| self.checked_candidate(pending))
            .transpose()
    }

    fn checked_candidate(&self, pending: Pending) -> Result<StagedCandidate> {
        let identity = self.stored.body.identity()?;
        if self.lineage.as_ref().map(|x| x.identity) != Some(pending.lineage) {
            return Err(Error::Authentication);
        }
        let payload = files::read(&self.lease.path.join(CANDIDATE))?;
        if authority::payload_identity(&payload) != pending.payload_digest {
            return Err(Error::Conflict);
        }
        let next = open_selected(&self.key, identity.scope, &payload)?;
        let next_identity = next.body.identity()?;
        if identity.generation == pending.before_generation
            && identity.digest == pending.before_digest
        {
            if pending.operation.apply(&self.stored)?.body != next.body {
                return Err(Error::Conflict);
            }
        } else if identity != next_identity {
            return Err(Error::Stale);
        }
        if next_identity.generation
            != pending
                .before_generation
                .checked_add(1)
                .ok_or(Error::Exhausted)?
        {
            return Err(Error::Invalid);
        }
        let after = semantic_state(&next_identity, &payload);
        Ok(StagedCandidate {
            pending,
            after,
            payload,
        })
    }

    fn prepare(&mut self, operation: Operation, current: &Current) -> Result<StagedCandidate> {
        self.check_authority(current)?;
        if let Some(pending) = self.pending()? {
            if pending.operation != operation {
                return Err(Error::Conflict);
            }
            // Retain its exact predecessor, epoch and randomized ciphertext even
            // when the latest observed authority has advanced. Reconcile it.
            return self.checked_candidate(pending);
        }
        if exists(&self.lease.path.join(format!(
            "reconciled-intent-{}.enc",
            hex::encode(operation.request())
        )))? {
            return Err(Error::Conflict);
        }
        let next = operation.apply(&self.stored)?;
        if next.body == self.stored.body {
            return Err(Error::Conflict);
        }
        let decision = current.decision();
        let identity = self.stored.body.identity()?;
        let candidate_path = self.lease.path.join(CANDIDATE);
        let payload = if exists(&candidate_path)? {
            let bytes = files::read(&candidate_path)?;
            let retained = open_selected(&self.key, identity.scope, &bytes)?;
            let reconciled = if let Some(request) = retained.body.last_request_id() {
                let archived = self
                    .lease
                    .path
                    .join(format!("reconciled-candidate-{}.enc", hex::encode(request)));
                exists(&archived)? && files::read(&archived)? == bytes
            } else {
                false
            };
            if retained.body == self.stored.body || reconciled {
                // The original selection or explicit reconciliation is durable
                // and intent cleanup finished.
                // Remove only its authenticated orphaned candidate, then stage.
                fs::remove_file(&candidate_path).map_err(|_| Error::Io)?;
                files::private_dir(&self.lease.path)?
                    .sync_all()
                    .map_err(|_| Error::Io)?;
                envelope::seal(
                    &self.key,
                    identity.scope,
                    Kind::Live,
                    &model::encode(&next)?,
                )?
            } else if retained.body == next.body {
                // Crash before the intent was published: preserve selected bytes.
                files::resync(&candidate_path, &bytes)?;
                bytes
            } else {
                return Err(Error::Conflict);
            }
        } else {
            envelope::seal(
                &self.key,
                identity.scope,
                Kind::Live,
                &model::encode(&next)?,
            )?
        };
        let before = decision.state();
        let pending = Pending {
            lineage: self.lineage.as_ref().ok_or(Error::Stale)?.identity,
            predecessor: decision.head(),
            epoch: decision.epoch(),
            before_generation: before.generation,
            before_digest: before.digest,
            before_payload: before.payload,
            payload_digest: authority::payload_identity(&payload),
            operation,
        };
        let encrypted = envelope::seal(
            &self.key,
            identity.scope,
            Kind::Candidate,
            &model::encode(&pending)?,
        )?;
        self.check_current()?;
        if !exists(&candidate_path)? {
            if let Err(error) = files::publish(&candidate_path, &payload, false) {
                if error == Error::Uncertain {
                    self.poisoned.set(true);
                }
                return Err(error);
            }
        }
        if let Err(error) = files::publish(&self.lease.path.join(INTENT), &encrypted, false) {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        self.checked_candidate(pending)
    }

    /// Materialize only an authenticated durable decision for the original
    /// retained candidate. No authority precheck is turned into local execute.
    /// Exact historical decisions may finish this selection after writer fencing.
    pub fn commit_selected(&mut self, decision: &VerifiedDecision) -> Result<()> {
        self.check_current()?;
        let Some(candidate) = self.staged_candidate()? else {
            // A terminal reply may be lost after both local publication and
            // intent cleanup. Returning the original result is observation only.
            return self.reconcile_selected(decision);
        };
        let pending = &candidate.pending;
        let change = decision.change().ok_or(Error::Invalid)?;
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        let before = candidate.before();
        let after = candidate.after();
        if lineage != pending.lineage
            || change.lineage != pending.lineage
            || change.kind != authority::MUTATE
            || change.request != candidate.request()
            || change.command != candidate.command()?
            || change.predecessor != pending.predecessor
            || change.epoch != pending.epoch
            || change.before != before
            || change.after != *after
            || decision.state() != after
            || decision.payload() != candidate.payload()
        {
            return Err(Error::Conflict);
        }
        let scope = self.stored.body.identity()?.scope;
        let next = open_selected(&self.key, scope, candidate.payload())?;
        self.check_current()?;
        if let Err(error) =
            files::publish(&self.lease.path.join(SELECTED), candidate.payload(), true)
        {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        #[cfg(test)]
        if let Err(error) = crate::fault::hit(crate::fault::Point::AfterDurable) {
            self.poisoned.set(true);
            return Err(error);
        }
        self.stored = next;
        self.selected_digest = Sha256::digest(candidate.payload()).into();
        // Retaining the pending file until this point makes an accepted remote /
        // missing local selection crash recoverable without generating new bytes.
        self.clear_pending()?;
        Ok(())
    }

    fn reconcile_selected(&self, decision: &VerifiedDecision) -> Result<()> {
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        let change = decision.change().ok_or(Error::Conflict)?;
        if self.lineage.as_ref().map(|x| x.identity) != Some(lineage)
            || change.kind != authority::MUTATE
            || change.lineage != lineage
        {
            return Err(Error::Conflict);
        }
        let selected = open_selected(&self.key, self.stored.body.scope, decision.payload())?;
        if !state_matches(&selected.body.identity()?, decision.state()) {
            return Err(Error::Conflict);
        }
        let operation = if let Some(receipt) = selected.body.lookup_request(&change.request) {
            if self.stored.body.lookup_request(&change.request) != Some(receipt) {
                return Err(Error::Conflict);
            }
            Operation::Command {
                value: receipt.command.clone(),
            }
        } else if let Some(receipt) = selected.body.lookup_import_request(&change.request) {
            if self.stored.body.lookup_import_request(&change.request) != Some(receipt) {
                return Err(Error::Conflict);
            }
            Operation::Import {
                value: receipt.command.clone(),
            }
        } else {
            return Err(Error::Conflict);
        };
        if operation.commitment()? != change.command {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn clear_pending(&mut self) -> Result<()> {
        // Intent removal first: after a crash an orphan candidate is accepted
        // only if its authenticated body equals the already selected live body.
        fs::remove_file(self.lease.path.join(INTENT)).map_err(|_| {
            self.poisoned.set(true);
            Error::Uncertain
        })?;
        files::private_dir(&self.lease.path)?
            .sync_all()
            .map_err(|_| {
                self.poisoned.set(true);
                Error::Uncertain
            })?;
        fs::remove_file(self.lease.path.join(CANDIDATE)).map_err(|_| {
            self.poisoned.set(true);
            Error::Uncertain
        })?;
        files::private_dir(&self.lease.path)?
            .sync_all()
            .map_err(|_| {
                self.poisoned.set(true);
                Error::Uncertain
            })
    }

    /// Resolve the original request before adopting a different authoritative
    /// head. The complete current body retains every accepted receipt, so an
    /// advanced head with no original receipt proves that old CAS cannot win.
    /// Preserve both original encrypted files as history before clearing staging.
    pub fn reconcile_staged_current(&mut self, current: &Current) -> Result<StagedResolution> {
        self.check_current()?;
        let pending = self.pending()?.ok_or(Error::Conflict)?;
        let decision = current.decision();
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        if self.lineage.as_ref().map(|x| x.identity) != Some(lineage) || pending.lineage != lineage
        {
            return Err(Error::Authentication);
        }
        let latest = open_selected(&self.key, self.stored.body.scope, decision.payload())?;
        let latest_identity = latest.body.identity()?;
        self.stored.body.identity()?.check(&latest_identity)?;
        if !state_matches(&latest_identity, decision.state())
            || decision.head() == pending.predecessor
        {
            // The original could still be accepted against this predecessor.
            return Err(Error::Stale);
        }
        let original = self.checked_candidate(pending.clone())?;
        let request = pending.operation.request();
        let accepted = match &pending.operation {
            Operation::Command { value } => {
                if latest.body.lookup_import_request(&request).is_some() {
                    return Err(Error::Conflict);
                }
                match latest.body.lookup_request(&request) {
                    Some(receipt) if receipt.command == *value => true,
                    Some(_) => return Err(Error::Conflict),
                    None => false,
                }
            }
            Operation::Import { value } => {
                if latest.body.lookup_request(&request).is_some() {
                    return Err(Error::Conflict);
                }
                match latest.body.lookup_import_request(&request) {
                    Some(receipt) if receipt.command == *value => true,
                    Some(_) => return Err(Error::Conflict),
                    None => false,
                }
            }
        };
        let suffix = hex::encode(request);
        self.retain_reconciliation(
            &self
                .lease
                .path
                .join(format!("reconciled-candidate-{suffix}.enc")),
            original.payload(),
        )?;
        let intent = files::read(&self.lease.path.join(INTENT))?;
        self.retain_reconciliation(
            &self
                .lease
                .path
                .join(format!("reconciled-intent-{suffix}.enc")),
            &intent,
        )?;
        self.clear_pending()?;
        Ok(if accepted {
            StagedResolution::Accepted
        } else {
            StagedResolution::Rejected
        })
    }

    fn retain_reconciliation(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        if let Err(error) = retain_exact(path, bytes) {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Update an existing same-lineage retained store after exact pending-request
    /// reconciliation. This admits no command and preserves the original lease.
    /// Retain the newest valid checked-capture receipt outside the semantic head.
    /// Local ciphertext may differ from provider bytes only for that bookkeeping;
    /// staged mutation selection continues to publish its exact committed bytes.
    pub fn adopt_selected(&mut self, current: &Current) -> Result<()> {
        self.check_current()?;
        if self.pending()?.is_some() {
            return Err(Error::Conflict);
        }
        let decision = current.decision();
        let lineage = decision
            .enrollment()
            .identity()
            .map_err(|_| Error::Authentication)?;
        if self.lineage.as_ref().map(|x| x.identity) != Some(lineage) {
            return Err(Error::Authentication);
        }
        let next = open_selected(&self.key, self.stored.body.scope, decision.payload())?;
        let identity = next.body.identity()?;
        self.stored.body.identity()?.check(&identity)?;
        if !state_matches(&identity, decision.state()) {
            return Err(Error::Conflict);
        }
        let merged = next.with_newest_checked(&self.stored)?;
        if merged == self.stored {
            // The current semantic body and newest local capture are already
            // durable. Refreshing authority does not rewrite local selection.
            return Ok(());
        }
        let bytes = if merged == next {
            decision.payload().to_vec()
        } else {
            envelope::seal(
                &self.key,
                identity.scope,
                Kind::Live,
                &model::encode(&merged)?,
            )?
        };
        self.check_current()?;
        if let Err(error) = files::publish(&self.lease.path.join(SELECTED), &bytes, true) {
            if error == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(error);
        }
        self.stored = merged;
        self.selected_digest = Sha256::digest(&bytes).into();
        Ok(())
    }

    /// Install independently current complete contents into an absent private
    /// destination, or finish its exact authenticated partial installation. An
    /// existing completed destination accepts only the same original bytes.
    /// Caller authenticates original root/key custody and destination
    /// authorization before invoking this narrow boundary. A checkpoint cannot be
    /// passed here: only exact current authority-selected Live bytes are accepted.
    pub fn adopt_current(
        path: &Path,
        key: StorageKey,
        scope: Scope,
        current: &Current,
    ) -> Result<Self> {
        let decision = current.decision();
        let payload = decision.payload();
        if authority::payload_identity(payload) != decision.state().payload {
            return Err(Error::Authentication);
        }
        let stored = open_selected(&key, scope, payload)?;
        if decision.enrollment().scope != scope.authority_binding() {
            return Err(Error::Authentication);
        }
        if !state_matches(&stored.body.identity()?, decision.state()) {
            return Err(Error::Conflict);
        }
        let marker = Lineage {
            identity: decision
                .enrollment()
                .identity()
                .map_err(|_| Error::Authentication)?,
            enrollment_pending: false,
            adoption: Some(Adoption {
                head: decision.head(),
                generation: decision.state().generation,
                digest: decision.state().digest,
                payload: decision.state().payload,
            }),
        };
        let present = exists(path)?;
        let guarded = present && exists(&path.join(LINEAGE))?;
        let lease = if guarded {
            Lease::acquire(path, false)?
        } else if present {
            Lease::acquire_empty_adoption(path)?
        } else {
            Lease::acquire(path, true)?
        };
        #[cfg(test)]
        crate::fault::hit(crate::fault::Point::AdoptionLeaseDurable)?;
        if guarded {
            // Existing guarded paths require their exact original decision pin.
            if read_lineage(&lease, &key, scope, true)? != Some(marker.clone()) {
                return Err(Error::Conflict);
            }
        } else {
            // Empty/lock-only remnants contain no conflicting selected state.
            // The already authenticated original key/scope/current payload grants
            // only this exact install; preserve the acquired lock inode.
            let encrypted = envelope::seal(&key, scope, Kind::Lineage, &model::encode(&marker)?)?;
            files::publish(&lease.path.join(LINEAGE), &encrypted, false)?;
        }
        #[cfg(test)]
        crate::fault::hit(crate::fault::Point::AdoptionGuardDurable)?;
        let selected = lease.path.join(SELECTED);
        if exists(&selected)? {
            // Completion may already be durable with its terminal reply lost.
            // Authenticate before re-sync, and never replace a differing state.
            let saved = files::read(&selected)?;
            open_selected(&key, scope, &saved)?;
            if saved != payload {
                return Err(Error::Conflict);
            }
            lease.resync(payload)?;
        } else {
            files::publish(&selected, payload, false)?;
        }
        Ok(Self {
            lease,
            key,
            stored,
            selected_digest: Sha256::digest(payload).into(),
            poisoned: Cell::new(false),
            lineage: Some(marker),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Action, fault,
        tests::{Temp, allocate, error, key, scope},
    };
    use authority::{Change, Enrollment, Provider, Record};
    use ed25519_dalek::{Signer, SigningKey};

    struct Authority {
        providers: [SigningKey; 2],
        peers: [SigningKey; 2],
        enrollment: Enrollment,
        records: Vec<Vec<u8>>,
        payload: Vec<u8>,
    }
    fn sign(key: &SigningKey, raw: Vec<u8>) -> Vec<u8> {
        let signature = key.sign(&authority::signing_message(&raw));
        let mut result = raw;
        result.extend(signature.to_bytes());
        result
    }
    impl Authority {
        fn new(catalog: &Catalog) -> Self {
            let providers = [
                SigningKey::from_bytes(&[31; 32]),
                SigningKey::from_bytes(&[32; 32]),
            ];
            let peers = [
                SigningKey::from_bytes(&[33; 32]),
                SigningKey::from_bytes(&[34; 32]),
            ];
            let recovery = SigningKey::from_bytes(&[35; 32]);
            let payload = catalog.selected_payload().unwrap();
            let enrollment = Enrollment {
                network: [1; 32],
                root: [2; 32],
                scope: scope().authority_binding(),
                derivation: [4; 32],
                providers: [
                    Provider {
                        service: [5; 32],
                        key: providers[0].verifying_key().to_bytes(),
                    },
                    Provider {
                        service: [6; 32],
                        key: providers[1].verifying_key().to_bytes(),
                    },
                ],
                peers: peers.each_ref().map(|key| key.verifying_key().to_bytes()),
                recovery: recovery.verifying_key().to_bytes(),
                writer: peers[0].verifying_key().to_bytes(),
                initial: semantic_state(&catalog.identity().unwrap(), &payload),
            };
            let authorization = sign(&peers[0], enrollment.encode().unwrap());
            let record = sign(
                &providers[0],
                Record::body(0, [0; 32], &authorization).unwrap(),
            );
            Self {
                providers,
                peers,
                enrollment,
                records: vec![record],
                payload,
            }
        }
        fn decision(&self) -> VerifiedDecision {
            VerifiedDecision::verify(&self.enrollment, &self.records, &self.payload).unwrap()
        }
        fn current(&self) -> Current {
            let decision = self.decision();
            let mut challenge = [0; 32];
            use rand_core::RngCore;
            rand_core::OsRng.fill_bytes(&mut challenge);
            let observations = self.providers.each_ref().map(|_| Vec::new());
            let mut observations = observations;
            for (domain, raw) in observations.iter_mut().enumerate() {
                *raw = sign(
                    &self.providers[domain],
                    authority::observation_body(
                        &self.enrollment,
                        domain,
                        challenge,
                        decision.floor().index,
                        decision.head(),
                    )
                    .unwrap(),
                );
            }
            Current::verify(
                &self.enrollment,
                None,
                challenge,
                [&observations[0], &observations[1]],
                &self.records,
                &self.payload,
            )
            .unwrap()
        }
        fn accept(&mut self, candidate: &StagedCandidate) -> VerifiedDecision {
            let previous = self.decision();
            let change = Change {
                lineage: candidate.lineage(),
                request: candidate.request(),
                command: candidate.command().unwrap(),
                predecessor: candidate.predecessor(),
                epoch: candidate.epoch(),
                before: candidate.before(),
                after: *candidate.after(),
                next_writer: previous.writer(),
                kind: authority::MUTATE,
            };
            change.check(&previous).unwrap();
            let authorization = sign(&self.peers[0], change.encode().unwrap());
            self.records.push(sign(
                &self.providers[0],
                Record::body(self.records.len() as u64, previous.head(), &authorization).unwrap(),
            ));
            self.payload = candidate.payload().to_vec();
            self.decision()
        }
    }

    struct AdoptionChild(std::process::Child);
    impl Drop for AdoptionChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn adoption_guard_child() {
        let Some(base) = std::env::var_os("CEC_S09_CATALOG_ADOPTION_CHILD") else {
            return;
        };
        let base = std::path::PathBuf::from(base);
        let original = Catalog::open(&base.join("live"), key(), scope(), None).unwrap();
        let authority = Authority::new(&original);
        fault::stop_after_adoption_guard(base.join("guard-durable.marker"));
        let _ = Catalog::adopt_current(
            &base.join("destination"),
            key(),
            scope(),
            &authority.current(),
        );
        panic!("adoption cut did not stop");
    }

    #[test]
    fn killed_partial_adoption_resumes_only_exact_original_decision() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let temp = Temp::new();
        let mut original = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let mut authority = Authority::new(&original);
        original.enroll_current(&authority.current()).unwrap();
        drop(original);
        let destination = temp.0.join("destination");
        let mut child = AdoptionChild(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "lineage::tests::adoption_guard_child",
                    "--nocapture",
                ])
                .env("CEC_S09_CATALOG_ADOPTION_CHILD", &temp.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !temp.0.join("guard-durable.marker").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child stopped before durable guard"
            );
            assert!(Instant::now() < deadline, "adoption guard deadline");
            std::thread::sleep(Duration::from_millis(20));
        }
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(destination.join(LINEAGE).exists());
        assert!(!destination.join(SELECTED).exists());
        let guard = files::read(&destination.join(LINEAGE)).unwrap();
        let original_current = authority.current();
        let mut source = Catalog::open(&temp.live(), key(), scope(), None).unwrap();
        let candidate = source
            .prepare_candidate(&allocate(&source, 101, 1), &authority.current())
            .unwrap();
        let selected = authority.accept(&candidate);
        source.commit_selected(&selected).unwrap();
        error(
            Catalog::adopt_current(&destination, key(), scope(), &authority.current()),
            Error::Conflict,
        );
        assert_eq!(files::read(&destination.join(LINEAGE)).unwrap(), guard);
        assert!(!destination.join(SELECTED).exists());
        let restored =
            Catalog::adopt_current(&destination, key(), scope(), &original_current).unwrap();
        assert_eq!(
            restored.selected_payload().unwrap(),
            original_current.decision().payload()
        );
        drop(restored);
        // Lost terminal reply: exact completion is idempotent.
        let mut restored =
            Catalog::adopt_current(&destination, key(), scope(), &original_current).unwrap();
        restored.adopt_selected(&authority.current()).unwrap();
        let latest = restored.selected_payload().unwrap();
        drop(restored);
        // The old original pin never permits replacing a later selected state.
        error(
            Catalog::adopt_current(&destination, key(), scope(), &original_current),
            Error::Conflict,
        );
        assert_eq!(files::read(&destination.join(SELECTED)).unwrap(), latest);
    }

    #[test]
    fn pending_enrollment_guard_blocks_local_mutation_before_remote_completion() {
        let temp = Temp::new();
        let mut catalog = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let authority = Authority::new(&catalog);
        let mut wrong = authority.enrollment.clone();
        wrong.scope[0] ^= 1;
        error(catalog.guard_enrollment(&wrong), Error::Conflict);
        assert!(catalog.lineage().unwrap().is_none());
        wrong = authority.enrollment.clone();
        wrong.initial.payload[0] ^= 1;
        error(catalog.guard_enrollment(&wrong), Error::Conflict);
        let original_payload = catalog.selected_payload().unwrap();
        catalog.guard_enrollment(&authority.enrollment).unwrap();
        let frozen = files::read(&temp.live().join(LINEAGE)).unwrap();
        catalog.guard_enrollment(&authority.enrollment).unwrap();
        assert_eq!(files::read(&temp.live().join(LINEAGE)).unwrap(), frozen);
        catalog.checkpoint(&temp.checkpoint()).unwrap();
        assert_ne!(catalog.selected_payload().unwrap(), original_payload);
        catalog
            .guard_enrollment_payload(&authority.enrollment, &original_payload)
            .unwrap();
        assert_eq!(files::read(&temp.live().join(LINEAGE)).unwrap(), frozen);
        let command = allocate(&catalog, 102, 1);
        error(catalog.execute(&command), Error::Stale);
        error(
            catalog.prepare_candidate(&command, &authority.current()),
            Error::Stale,
        );
        drop(catalog);
        // Remote ENROLL may be absent, accepted or its reply lost. The retained
        // pending marker blocks every direct semantic mutation after reopening.
        let mut reopened = Catalog::open(&temp.live(), key(), scope(), None).unwrap();
        error(reopened.execute(&command), Error::Stale);
        reopened.enroll_current(&authority.current()).unwrap();
        assert!(
            reopened.coverage().unwrap().metadata
                == crate::MetadataFreshness::CatalogMetadataChecked
        );
        assert!(reopened.stored.body.identity().unwrap() == catalog_identity(&authority));
        reopened
            .prepare_candidate(&command, &authority.current())
            .unwrap();
    }

    fn catalog_identity(authority: &Authority) -> Expectation {
        Expectation {
            scope: scope(),
            generation: authority.enrollment.initial.generation,
            digest: authority.enrollment.initial.digest,
        }
    }

    #[test]
    fn adoption_resumes_empty_and_lock_only_without_replacing_lock_inode() {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let temp = Temp::new();
        let catalog = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let authority = Authority::new(&catalog);
        let destination = temp.0.join("lease-cut");
        fault::fail(crate::fault::Point::AdoptionLeaseDurable, Error::Io);
        error(
            Catalog::adopt_current(&destination, key(), scope(), &authority.current()),
            Error::Io,
        );
        assert!(!destination.join(LINEAGE).exists());
        assert!(!destination.join(SELECTED).exists());
        let before = fs::metadata(destination.join(crate::files::LOCK)).unwrap();
        let adopted =
            Catalog::adopt_current(&destination, key(), scope(), &authority.current()).unwrap();
        let after = fs::metadata(destination.join(crate::files::LOCK)).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(adopted.selected_payload().unwrap(), authority.payload);
        let empty = temp.0.join("empty-cut");
        fs::DirBuilder::new().mode(0o700).create(&empty).unwrap();
        Catalog::adopt_current(&empty, key(), scope(), &authority.current()).unwrap();
        let occupied = temp.0.join("occupied");
        fs::DirBuilder::new().mode(0o700).create(&occupied).unwrap();
        fs::write(occupied.join("unrelated"), b"retained").unwrap();
        error(
            Catalog::adopt_current(&occupied, key(), scope(), &authority.current()),
            Error::Conflict,
        );
        assert_eq!(fs::read(occupied.join("unrelated")).unwrap(), b"retained");
        assert!(!occupied.join(crate::files::LOCK).exists());
    }

    #[test]
    fn durable_exact_candidate_remote_accepted_local_missing_and_stale_copy() {
        let temp = Temp::new();
        let mut original = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let mut authority = Authority::new(&original);
        original.enroll_current(&authority.current()).unwrap();
        let mut stale =
            Catalog::adopt_current(&temp.0.join("stale"), key(), scope(), &authority.current())
                .unwrap();
        let first = allocate(&original, 71, 7);
        error(original.execute(&first), Error::Stale);
        let staged = original
            .prepare_candidate(&first, &authority.current())
            .unwrap();
        let exact_bytes = staged.payload().to_vec();
        let selected = authority.accept(&staged);
        // The remote decision is durable but no local selection has occurred.
        drop(original);
        let mut reopened = Catalog::open(&temp.live(), key(), scope(), None).unwrap();
        let resumed = reopened.staged_candidate().unwrap().unwrap();
        assert_eq!(resumed.payload(), exact_bytes);
        assert_eq!(reopened.accounts().unwrap().len(), 0);
        // The newer current head excludes the stale copy across every action.
        let stale_command = allocate(&stale, 72, 7);
        error(stale.execute(&stale_command), Error::Stale);
        error(
            stale.prepare_candidate(&stale_command, &authority.current()),
            Error::Stale,
        );
        reopened.commit_selected(&selected).unwrap();
        assert_eq!(reopened.selected_payload().unwrap(), exact_bytes);
        assert_eq!(
            reopened
                .lookup_request(first.request_id)
                .unwrap()
                .unwrap()
                .path
                .account_index,
            0
        );
        assert!(reopened.staged_candidate().unwrap().is_none());
        // A lost terminal reply returns only the same historical result.
        reopened.commit_selected(&selected).unwrap();
        assert!(
            reopened.execute(&first).unwrap()
                == reopened
                    .lookup_request(first.request_id)
                    .unwrap()
                    .unwrap()
                    .clone()
        );
        let second = allocate(&reopened, 73, 7);
        let candidate = reopened
            .prepare_candidate(&second, &authority.current())
            .unwrap();
        let selected = authority.accept(&candidate);
        // Simulate a stop after selected file durability but before local cleanup.
        fault::fail(crate::fault::Point::AfterDurable, Error::Uncertain);
        error(reopened.commit_selected(&selected), Error::Uncertain);
        drop(reopened);
        let mut reopened = Catalog::open(&temp.live(), key(), scope(), None).unwrap();
        let pending = reopened.staged_candidate().unwrap().unwrap();
        assert_eq!(pending.payload(), candidate.payload());
        reopened.commit_selected(&selected).unwrap();
        assert_eq!(
            reopened
                .lookup_request(second.request_id)
                .unwrap()
                .unwrap()
                .path
                .account_index,
            1
        );
        assert_eq!(reopened.accounts().unwrap().len(), 2);
        error(
            reopened.execute(&crate::tests::command(
                &reopened,
                74,
                Action::Rename {
                    path: reopened.accounts().unwrap()[0].path,
                    label: "must go through lineage".into(),
                },
            )),
            Error::Stale,
        );
    }

    #[test]
    fn stale_pending_is_explicitly_reconciled_before_current_adoption_and_import() {
        let temp = Temp::new();
        let mut original = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let mut authority = Authority::new(&original);
        original.enroll_current(&authority.current()).unwrap();
        let mut stale =
            Catalog::adopt_current(&temp.0.join("stale"), key(), scope(), &authority.current())
                .unwrap();
        let stale_command = allocate(&stale, 91, 9);
        let rejected = stale
            .prepare_candidate(&stale_command, &authority.current())
            .unwrap();
        error(
            stale.reconcile_staged_current(&authority.current()),
            Error::Stale,
        );
        let accepted = original
            .prepare_candidate(&allocate(&original, 92, 9), &authority.current())
            .unwrap();
        let decision = authority.accept(&accepted);
        original.commit_selected(&decision).unwrap();
        error(stale.adopt_selected(&authority.current()), Error::Conflict);
        assert_eq!(
            stale
                .reconcile_staged_current(&authority.current())
                .unwrap(),
            StagedResolution::Rejected
        );
        let archived = temp.0.join("stale").join(format!(
            "reconciled-candidate-{}.enc",
            hex::encode(stale_command.request_id)
        ));
        assert_eq!(files::read(&archived).unwrap(), rejected.payload());
        // Reproduce a crash after durable intent removal but before candidate
        // cleanup. Its exact archived copy permits later narrow cleanup.
        files::publish(
            &temp.0.join("stale").join(CANDIDATE),
            rejected.payload(),
            false,
        )
        .unwrap();
        stale.adopt_selected(&authority.current()).unwrap();
        assert!(stale.identity().unwrap() == original.identity().unwrap());
        let import = ImportCommand {
            scope: scope(),
            request_id: [93; 32],
            expected_generation: stale.identity().unwrap().generation,
            metadata: crate::ImportMetadata {
                identity: crate::ImportedIdentity {
                    owner: [1; 32],
                    network: [2; 32],
                    configuration: [3; 32],
                    profile: [4; 32],
                    genesis: [5; 32],
                },
                origin: crate::ImportedOrigin::Viewing,
                authority_digest: [6; 32],
                scope_digest: [7; 32],
                material_id: [8; 32],
                coverage_digest: [9; 32],
            },
            approval_digest: [10; 32],
        };
        error(stale.execute_import(&import), Error::Stale);
        let candidate = stale
            .prepare_import_candidate(&import, &authority.current())
            .unwrap();
        let decision = authority.accept(&candidate);
        stale.commit_selected(&decision).unwrap();
        let historical = stale.execute_import(&import).unwrap();
        assert!(historical.command == import);
        assert_eq!(stale.accounts().unwrap().len(), 1);
        assert_eq!(stale.imports().unwrap().len(), 1);
        let next = stale
            .prepare_candidate(&allocate(&stale, 94, 9), &authority.current())
            .unwrap();
        let decision = authority.accept(&next);
        stale.commit_selected(&decision).unwrap();
        assert_eq!(
            stale
                .lookup_request([94; 32])
                .unwrap()
                .unwrap()
                .path
                .account_index,
            1
        );
    }

    #[test]
    fn current_adoption_full_replay_and_local_capture_do_not_change_semantic_head() {
        let temp = Temp::new();
        let mut original = Catalog::create_new(&temp.live(), key(), scope()).unwrap();
        let mut authority = Authority::new(&original);
        original.enroll_current(&authority.current()).unwrap();
        let command = allocate(&original, 81, 8);
        let candidate = original
            .prepare_candidate(&command, &authority.current())
            .unwrap();
        let decision = authority.accept(&candidate);
        original.commit_selected(&decision).unwrap();
        let mut peer =
            Catalog::adopt_current(&temp.0.join("peer"), key(), scope(), &authority.current())
                .unwrap();
        let before = original.identity().unwrap();
        original.checkpoint(&temp.checkpoint()).unwrap();
        let checked_payload = original.selected_payload().unwrap();
        original.adopt_selected(&authority.current()).unwrap();
        assert!(original.identity().unwrap() == before);
        assert!(
            original.coverage().unwrap().metadata
                == crate::MetadataFreshness::CatalogMetadataChecked
        );
        assert_eq!(original.selected_payload().unwrap(), checked_payload);
        // The peer selects a newer full body with no capture receipt. Its exact
        // ciphertext remains authoritative, while local receipt1 survives.
        let later = allocate(&peer, 82, 8);
        let candidate = peer
            .prepare_candidate(&later, &authority.current())
            .unwrap();
        let decision = authority.accept(&candidate);
        peer.commit_selected(&decision).unwrap();
        original.adopt_selected(&authority.current()).unwrap();
        assert!(original.identity().unwrap() == peer.identity().unwrap());
        assert!(original.coverage().unwrap().metadata == crate::MetadataFreshness::MetadataOlder);
        assert!(
            original.stored.checked == {
                let raw = envelope::open(&key(), scope(), Kind::Live, &checked_payload).unwrap();
                let checked: Stored = model::decode(&raw).unwrap();
                checked.checked
            }
        );
        assert_ne!(original.selected_payload().unwrap(), authority.payload);
        // The next exact mutation carries the retained receipt without adding a
        // semantic revision for capture bookkeeping.
        let next = allocate(&original, 83, 8);
        let candidate = original
            .prepare_candidate(&next, &authority.current())
            .unwrap();
        let decision = authority.accept(&candidate);
        original.commit_selected(&decision).unwrap();
        assert!(original.coverage().unwrap().metadata == crate::MetadataFreshness::MetadataOlder);
        original
            .checkpoint(&temp.0.join("latest-checkpoint.enc"))
            .unwrap();
        let latest = original.identity().unwrap();
        let local = original.selected_payload().unwrap();
        // Authority payload now contains an older capture receipt. Refresh keeps
        // the newer local successful capture and does not rewrite its envelope.
        original.adopt_selected(&authority.current()).unwrap();
        assert!(
            original.coverage().unwrap().metadata
                == crate::MetadataFreshness::CatalogMetadataChecked
        );
        assert_eq!(original.selected_payload().unwrap(), local);
        assert!(original.identity().unwrap() == latest);
        let adopted = Catalog::adopt_current(
            &temp.0.join("adopted"),
            key(),
            scope(),
            &authority.current(),
        )
        .unwrap();
        assert!(adopted.identity().unwrap() == latest);
        assert!(
            adopted.lookup_request(command.request_id).unwrap()
                == original.lookup_request(command.request_id).unwrap()
        );
        assert!(adopted.coverage().unwrap().metadata == crate::MetadataFreshness::MetadataOlder);
        let mut wrong_scope = scope();
        wrong_scope.root_ref[0] ^= 1;
        error(
            Catalog::adopt_current(
                &temp.0.join("wrong"),
                key(),
                wrong_scope,
                &authority.current(),
            ),
            Error::Authentication,
        );
        assert!(!temp.0.join("wrong").exists());
    }
}
