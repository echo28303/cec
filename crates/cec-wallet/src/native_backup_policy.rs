//! Native standing consent, one-original admission and bounded host turns.
//! No root, factor, automatic unlock, worker loop or portable policy is retained.
use super::*;
use crate::protected_setup::{
    BackupSourceWatch,
    backup_policy::{
        BackupPolicySnapshot, BackupPolicyStore, PolicyChange, PolicyMutation, RevisionOriginal,
    },
    copies::{CopyCapture, CopyChange},
};
use crate::wallet_recovery_package::{
    OfflineChecker, files,
    portable::{MethodDescriptor, MethodMaterial, PortablePlan},
};
use portable::{FrozenDestination, FrozenOperation, RecoveryAdmission, SavedCopyExpectation};
use serde::{Deserialize, Serialize};

pub struct BackupPolicy {
    store: BackupPolicyStore,
    snapshot: BackupPolicySnapshot,
    source: BackupSourceWatch,
    authority: Arc<InteractiveAuthority>,
    session: Session,
    latest: BackupTurnState,
    pending_write: Option<Id>,
    newer_source_pending: Option<bool>,
    source_refresh: ObservationState,
}
/// Native inputs for this bounded invocation only. These are never persisted.
pub struct BackupPasswords<'a> {
    pub sealing: &'a [u8],
    pub opening: &'a [u8],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum BackupTurnState {
    Unenrolled,
    Disabled,
    Unchanged,
    AwaitingFactor,
    NeedsReview,
    SourceUnavailable,
    CapacityDeferred,
    Prepared,
    VerifiedPendingSelection,
    Selected,
    Guarded,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BackupPolicyView {
    pub enabled: bool,
    pub revision: Option<Id>,
    pub pending_original: Option<Id>,
    pub pending_write: Option<Id>,
    pub newer_source_pending: Option<bool>,
    pub source_refresh: ObservationState,
    pub selected_original: Option<Id>,
    pub selected_copy: Option<Id>,
    pub latest: BackupTurnState,
    pub latest_copy: Option<Id>,
    pub last_verified: Option<CopyVerificationView>,
    pub root_bearing: bool,
    pub wallet_notes_only: bool,
    pub maximum_captures: usize,
    pub maximum_locations: usize,
    pub maximum_copy_operations: usize,
    pub maximum_policy_originals: usize,
    pub method: OpeningMethod,
    pub financial_adoption: MaterialState,
    pub complete_set: MaterialState,
    pub gaps: Vec<String>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    version: u8,
    custody_generation: u64,
    scope: Id,
    baseline_change: Id,
    base_copy: Id,
    base_verification: CopyVerificationViewData,
    base_expectations: Id,
    imports: Vec<crate::wallet_recovery_package::ImportedExpectation>,
    uncovered: Vec<([u8; 32], u32)>,
    directory: PathBuf,
    device: u64,
    inode: u64,
    slot: [u8; 16],
    salt: [u8; 16],
    credential: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyVerificationViewData {
    operation: Id,
    time: u64,
    slot: [u8; 16],
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenJoin {
    binding: Id,
    path: PathBuf,
    plan: Vec<u8>,
}
/// Exact native consent description, deliberately not a renderer/serde DTO.
/// Contexts and selected filesystem identity stay in this trusted native scope.
pub struct BackupPolicyConsent {
    pub root_bearing: bool,
    pub wallet_notes_only: bool,
    pub derived: Vec<cec_wallet_catalog::Account>,
    pub imported_contexts: Vec<(RecoveryOrigin, cec_wallet_catalog::ImportedIdentity)>,
    pub destination: PathBuf,
    pub method: OpeningMethod,
    pub maximum_captures: usize,
    pub maximum_locations: usize,
    pub maximum_copy_operations: usize,
    pub maximum_policy_originals: usize,
    pub copy_plaintext_bytes: usize,
    pub policy_plaintext_bytes: usize,
}
pub struct BackupPolicyEnrollment {
    consent: BackupPolicyConsent,
    session: Session,
    preview: ActionPreview,
    request: Id,
    policy: Id,
    parent: Id,
    terms: Vec<u8>,
    binding: Id,
}
impl BackupPolicyEnrollment {
    pub fn native_consent(&self) -> &BackupPolicyConsent {
        &self.consent
    }
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.preview
    }
}
macro_rules! redact { ($($t:ty),*) => {$ (impl std::fmt::Debug for $t {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}})*}; }
redact!(
    BackupPolicy,
    BackupPolicyEnrollment,
    BackupPolicyConsent,
    BackupPolicyView,
    BackupPasswords<'_>
);
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn hash(domain: &[u8], raw: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(raw);
    h.finalize().into()
}
fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| WalletError::Artifact)
}
fn tag(password: &[u8], salt: &[u8; 16]) -> Result<Id> {
    require(!password.is_empty() && password.len() <= 1024)?;
    let mut output = Zeroizing::new([0u8; 32]);
    // A verifier under master-private encryption, never a general opening secret.
    argon2::Argon2::default()
        .hash_password_into_with_memory(
            password,
            salt,
            output.as_mut(),
            &mut *Zeroizing::new(vec![argon2::Block::default(); 19456]),
        )
        .map_err(|_| WalletError::Crypto)?;
    Ok(*output)
}
fn terms(snapshot: &BackupPolicySnapshot) -> Result<Terms> {
    let raw = &snapshot.policy().ok_or(WalletError::RecoveryGuarded)?.terms;
    let t: Terms = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    require(t.version == 1 && encoded(&t)? == *raw)?;
    Ok(t)
}
fn uncovered(preview: &crate::wallet_recovery_package::RecoveryPreview) -> Vec<([u8; 32], u32)> {
    preview
        .known_uncovered
        .iter()
        .map(|p| (p.network_namespace, p.account_index))
        .collect()
}
fn destination(t: &Terms, package: Id) -> Result<FrozenDestination> {
    let d = FrozenDestination::capture(
        &t.directory
            .join(format!("backup-{}.cecrp", hex::encode(package))),
    )?;
    require(d.device == t.device && d.inode == t.inode)?;
    Ok(d)
}
fn destination_id(t: &Terms) -> Result<Id> {
    Ok(hash(
        b"CEC-S04-DESTINATION-v1\0",
        &encoded(&(t.directory.clone(), t.device, t.inode))?,
    ))
}
fn join(original: &RevisionOriginal) -> Result<FrozenJoin> {
    let j: FrozenJoin =
        serde_json::from_slice(&original.frozen).map_err(|_| WalletError::Artifact)?;
    require(j.plan == PortablePlan::decode(&j.plan)?.encode())?;
    Ok(j)
}
fn selection_operation(original: Id) -> Id {
    hash(b"CEC-S04-SELECT-v1\0", &original)
}

/// This capability is private, lexical, non-serializable and exact to one frozen
/// original. A standing policy is never passed as a RecoveryExport grant.
pub(super) struct RevisionAdmission<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    policy: &'a BackupPolicy,
    revision: Id,
    original: Id,
    binding: Id,
    pub(super) deadline: Instant,
}
impl RevisionAdmission<'_> {
    pub(super) fn check(&self) -> Result<()> {
        self.wallet.check_backup(self.session, self.policy)?;
        require(Instant::now() < self.deadline)?;
        let snapshot = self.policy.store.snapshot(|| {
            self.wallet
                .authority
                .check_session(self.session)
                .map_err(refused)
        })?;
        let p = snapshot.policy().ok_or(WalletError::RecoveryGuarded)?;
        require(p.enabled && p.id == self.revision)?;
        require(terms(&snapshot)?.custody_generation == self.wallet.configuration_generation)?;
        let o = snapshot.original(self.original)?;
        require(o.policy_revision == self.revision && join(o)?.binding == self.binding)
    }
    pub(super) fn bind(&self, binding: Id) -> Result<()> {
        require(binding == self.binding)?;
        self.check()
    }
    pub(super) fn commit(&self, effect: impl FnOnce() -> Result<()>) -> Result<()> {
        self.policy.store.with_enabled(
            self.revision,
            self.original,
            || {
                self.wallet
                    .authority
                    .check_session(self.session)
                    .map_err(refused)?;
                require(Instant::now() < self.deadline)
            },
            effect,
        )
    }
}
impl NativeWallet {
    pub(super) fn resume_backup_initialization(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let mut custody = ProtectedSetup::open_backup_policy_custody(
            directory,
            vault_id,
            borrow_credential(&current),
        )?;
        custody.resume_backup_policy(current)?;
        let generation = custody.generation();
        let protected = custody.is_protected()?;
        let check = custody.configuration_check()?;
        drop(custody);
        Self::from_authenticated(
            directory, vault_id, generation, protected, None, false, check,
        )
    }
    fn check_backup(&self, session: &Session, policy: &BackupPolicy) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        require(Arc::ptr_eq(&self.authority, &policy.authority))?;
        self.authority
            .check_session(&policy.session)
            .map_err(refused)
    }
    pub fn open_backup_policy(
        &mut self,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<BackupPolicy> {
        self.authority.check_session(session).map_err(refused)?;
        require(self.protected)?;
        let transition = self
            .authority
            .begin_configuration_transition(session)
            .map_err(refused)?;
        let mut custody = ProtectedSetup::open_backup_policy_custody(
            &self.directory,
            self.vault_id,
            borrow_credential(&current),
        )?;
        require(
            custody.generation() == self.configuration_generation
                && custody.is_protected()? == self.protected,
        )?;
        let store = custody.open_backup_policy(current)?;
        let generation = custody.generation();
        if generation != self.configuration_generation {
            self.authority
                .commit_configuration_transition(
                    transition,
                    configuration(generation),
                    custody.is_protected()?,
                    custody.configuration_check()?,
                )
                .map_err(refused)?;
            self.configuration_generation = generation;
        }
        let source = custody.backup_source_watch(None)?;
        let (snapshot, pending) = store.snapshot_for_reconciliation(|| {
            self.authority.check_session(session).map_err(refused)
        })?;
        let latest = match snapshot.policy() {
            Some(p) if !p.enabled => BackupTurnState::Disabled,
            Some(_) => BackupTurnState::Guarded,
            None => BackupTurnState::Unenrolled,
        };
        drop(custody);
        self.authority
            .publish_session(session, || BackupPolicy {
                store,
                snapshot,
                source,
                authority: self.authority.clone(),
                session: session.clone(),
                latest,
                pending_write: pending,
                newer_source_pending: None,
                source_refresh: ObservationState::RetainedLocal,
            })
            .map_err(refused)
    }
    fn backup_mutation(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        operation: Id,
        change: PolicyChange,
    ) -> Result<()> {
        self.check_backup(session, policy)?;
        let m = PolicyMutation {
            operation,
            expected_parent: policy
                .snapshot
                .operation_parent(operation)
                .unwrap_or(policy.snapshot.digest()),
            change,
        };
        let next = policy
            .store
            .mutate(&m, || self.check_backup(session, policy))?;
        self.authority
            .publish_session(session, || {
                policy.snapshot = next;
                policy.pending_write = None;
            })
            .map_err(refused)
    }
    /// Explicit native consent preview. The approved base must already have an
    /// owning saved-only receipt and the exact current full-root/personal cut.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_backup_policy(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        copies: &CopyRecords,
        request: Id,
        policy_id: Id,
        base_copy: Id,
        directory: &Path,
        password: &[u8],
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<BackupPolicyEnrollment> {
        self.check_backup(session, policy)?;
        self.check_copies(session, copies)?;
        require(request != [0; 32] && policy_id != [0; 32])?;
        let cut = policy.source.current()?;
        require(cut.personal_allowed)?;
        let row = copies.snapshot.copy(base_copy)?;
        let receipt = row
            .last_success
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let capture = copies.snapshot.capture(row.capture)?;
        let expected = SavedCopyExpectation::decode(&capture.expectations)?;
        require(
            expected.intended.catalog == cut.catalog
                && expected.intended.catalog.scope == policy.snapshot.scope()
                && expected.preview.personal.as_ref() == Some(&cut.personal),
        )?;
        let slot = match (
            expected.plan.methods().next(),
            expected.plan.methods().count(),
        ) {
            (Some(MethodDescriptor::Password { slot, .. }), 1) => *slot,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        require(
            receipt.method == crate::protected_setup::copies::CopyMethod::Password
                && receipt.slot == slot,
        )?;
        // Reopen the actual base with independently supplied native credentials.
        // The base's original expectation is retained independently of its bytes.
        let deadline = Instant::now() + Duration::from_secs(120);
        let check = || {
            self.check_backup(session, policy)?;
            require(Instant::now() < deadline)
        };
        let verified = crate::wallet_recovery_package::portable::import_file_with_imports(
            &row.path,
            &expected.plan,
            MethodMaterial::Password {
                slot,
                password: Zeroizing::new(password.to_vec()),
            },
            &expected.intended,
            &expected.preview,
            checker,
            helpers,
        )?;
        require(verified.ciphertext_digest() == receipt.digest)?;
        drop(verified);
        check()?;
        let frozen = FrozenDestination::capture(&directory.join("backup-policy-probe.cecrp"))?;
        let salt: [u8; 16] = random()?[..16]
            .try_into()
            .map_err(|_| WalletError::Crypto)?;
        let t = Terms {
            version: 1,
            custody_generation: self.configuration_generation,
            scope: cut.scope,
            baseline_change: cut.change,
            base_copy,
            base_verification: CopyVerificationViewData {
                operation: receipt.operation,
                time: receipt.verified_at_unix_ms,
                slot,
            },
            base_expectations: hash(b"CEC-S04-BASE-EXPECTATIONS-v1\0", &capture.expectations),
            imports: expected
                .intended
                .current
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .imports
                .clone(),
            uncovered: uncovered(&expected.preview),
            directory: directory.to_owned(),
            device: frozen.device,
            inode: frozen.inode,
            slot,
            salt,
            credential: tag(password, &salt)?,
        };
        let consent = BackupPolicyConsent {
            root_bearing: true,
            wallet_notes_only: true,
            derived: cut.accounts,
            imported_contexts: cut
                .origins
                .iter()
                .map(|r| {
                    (
                        match r.command.metadata.origin {
                            cec_wallet_catalog::ImportedOrigin::Viewing => {
                                RecoveryOrigin::ImportedViewing
                            }
                            cec_wallet_catalog::ImportedOrigin::Spending => {
                                RecoveryOrigin::ImportedSpending
                            }
                        },
                        r.command.metadata.identity,
                    )
                })
                .collect(),
            destination: directory.to_owned(),
            method: OpeningMethod::Password,
            maximum_captures: 4,
            maximum_locations: 32,
            maximum_copy_operations: 256,
            maximum_policy_originals: 4,
            copy_plaintext_bytes: 64 * 1024 * 1024,
            policy_plaintext_bytes: 16 * 1024 * 1024,
        };
        let raw = encoded(&t)?;
        let parent = policy.snapshot.digest();
        let binding = hash(
            b"CEC-S04-POLICY-APPROVAL-v1\0",
            &encoded(&(request, policy_id, parent, &raw))?,
        );
        let preview = self
            .authority
            .preview_local(session, LocalAction::BackupPolicy, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || BackupPolicyEnrollment {
                consent,
                session: session.clone(),
                preview,
                request,
                policy: policy_id,
                parent,
                terms: raw,
                binding,
            })
            .map_err(refused)
    }
    pub fn enroll_backup_policy(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        enrollment: &BackupPolicyEnrollment,
        grant: &WireAuthorization,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        self.authority
            .check_session(&enrollment.session)
            .map_err(refused)?;
        if policy
            .snapshot
            .operation_parent(enrollment.request)
            .is_none()
        {
            require(policy.snapshot.digest() == enrollment.parent)?;
            let t: Terms =
                serde_json::from_slice(&enrollment.terms).map_err(|_| WalletError::Artifact)?;
            let cut = policy.source.current()?;
            require(
                cut.scope == t.scope && cut.change == t.baseline_change && cut.personal_allowed,
            )?;
            destination(&t, [1; 32])?;
            self.authority
                .consume_local(grant, LocalAction::BackupPolicy, &enrollment.binding)
                .map_err(refused)?;
        }
        self.backup_mutation(
            session,
            policy,
            enrollment.request,
            PolicyChange::Approve {
                policy_id: enrollment.policy,
                approval: enrollment.binding,
                terms: enrollment.terms.clone(),
            },
        )?;
        policy.latest = BackupTurnState::Unchanged;
        self.backup_policy_view(session, policy)
    }
    pub fn disable_backup_policy(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        operation: Id,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        let (fresh, pending) = policy
            .store
            .snapshot_for_reconciliation(|| self.check_backup(session, policy))?;
        require(pending.is_none())?;
        policy.snapshot = fresh;
        self.backup_mutation(session, policy, operation, PolicyChange::Disable)?;
        policy.latest = BackupTurnState::Disabled;
        self.backup_policy_view(session, policy)
    }
    pub fn backup_policy_view(
        &self,
        session: &Session,
        policy: &BackupPolicy,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        let p = policy.snapshot.policy();
        let t = p.map(|_| terms(&policy.snapshot)).transpose()?;
        let d = t.as_ref().map(destination_id).transpose()?;
        let selected = d.and_then(|d| policy.snapshot.selected(d));
        let pending = policy
            .snapshot
            .originals()
            .iter()
            .find(|o| o.verified.is_none());
        let last = selected
            .and_then(|s| s.verified.as_ref())
            .map(|r| CopyVerificationView {
                operation: r.operation,
                observed_unix_ms: r.verified_at_unix_ms,
                method: OpeningMethod::Password,
                slot: r.slot,
            })
            .or_else(|| {
                t.as_ref().map(|t| CopyVerificationView {
                    operation: t.base_verification.operation,
                    observed_unix_ms: t.base_verification.time,
                    method: OpeningMethod::Password,
                    slot: t.base_verification.slot,
                })
            });
        self.authority
            .publish_session(session, || BackupPolicyView {
                enabled: p.is_some_and(|p| p.enabled),
                revision: p.map(|p| p.id),
                pending_original: pending.map(|o| o.id),
                pending_write: policy.pending_write,
                newer_source_pending: policy.newer_source_pending,
                source_refresh: policy.source_refresh,
                selected_original: selected.map(|o| o.id),
                selected_copy: selected
                    .map(|o| o.copy_id)
                    .or_else(|| t.as_ref().map(|t| t.base_copy)),
                latest: policy.latest,
                latest_copy: policy.snapshot.originals().last().map(|o| o.copy_id),
                last_verified: last,
                root_bearing: true,
                wallet_notes_only: true,
                maximum_captures: 4,
                maximum_locations: 32,
                maximum_copy_operations: 256,
                maximum_policy_originals: 4,
                method: OpeningMethod::Password,
                financial_adoption: MaterialState::Unsupported,
                complete_set: MaterialState::Unsupported,
                gaps: vec![
                    "uncovered derived material and external recovery dependencies remain".into(),
                    "services and independent survival unestablished".into(),
                    "finite no-prune storage; original financial factors require review".into(),
                    "local copied-history rollback has no independent anchor".into(),
                ],
            })
            .map_err(refused)
    }
}

impl NativeWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn backup_host_turn(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        copies: &mut CopyRecords,
        current: Option<Credential<'_>>,
        passwords: Option<BackupPasswords<'_>>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<BackupPolicyView> {
        // Missing inputs leave work unadmitted; the common path still owns
        // current policy/source checks and unchanged suppression.
        let current = if passwords.is_some() { current } else { None };
        self.backup_host_turn_with(
            session,
            policy,
            copies,
            current,
            checker,
            helpers,
            |_, check| {
                check()?;
                Ok(passwords)
            },
        )
    }
    /// One bounded native host activity. A genuine saved receipt is deliberately
    /// returned before policy selection, giving the host an explicit durable
    /// reconciliation boundary. No background thread or automatic factor prompt.
    #[allow(clippy::too_many_arguments)]
    pub fn backup_host_turn_with<'a>(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        copies: &mut CopyRecords,
        current: Option<Credential<'_>>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        acquire: impl FnOnce(Instant, &dyn Fn() -> Result<()>) -> Result<Option<BackupPasswords<'a>>>,
    ) -> Result<BackupPolicyView> {
        let result = self
            .backup_host_turn_inner(session, policy, copies, current, checker, helpers, acquire);
        if result.is_err() && self.check_backup(session, policy).is_ok() {
            policy.latest = BackupTurnState::Guarded;
        }
        result
    }
    #[allow(clippy::too_many_arguments)]
    fn backup_host_turn_inner<'a>(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        copies: &mut CopyRecords,
        current: Option<Credential<'_>>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        acquire: impl FnOnce(Instant, &dyn Fn() -> Result<()>) -> Result<Option<BackupPasswords<'a>>>,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        self.check_copies(session, copies)?;
        let (fresh, pending) = policy
            .store
            .snapshot_for_reconciliation(|| self.check_backup(session, policy))?;
        require(pending.is_none() && fresh.digest() == policy.snapshot.digest())?;
        let Some(p) = policy.snapshot.policy().cloned() else {
            policy.latest = BackupTurnState::Unenrolled;
            return self.backup_policy_view(session, policy);
        };
        if !p.enabled {
            policy.latest = BackupTurnState::Disabled;
            return self.backup_policy_view(session, policy);
        }
        let t = terms(&policy.snapshot)?;
        if t.custody_generation != self.configuration_generation {
            policy.latest = BackupTurnState::NeedsReview;
            return self.backup_policy_view(session, policy);
        }
        let active = policy
            .snapshot
            .originals()
            .iter()
            .find(|o| o.verified.is_none())
            .cloned();
        if let Some(o) = &active {
            // Original saved evidence is historical. Reconciliation neither
            // captures newer source nor rewrites the original verification time.
            if copies
                .snapshot
                .copy(o.copy_id)
                .is_ok_and(|c| c.last_success.is_some())
            {
                return self.reconcile_backup_policy(session, policy, copies, o.id);
            }
        }
        if let Some(o) = &active {
            let j = join(o)?;
            if files::exists(&j.path)? {
                destination(&t, o.package_id)?;
                require(j.path == destination(&t, o.package_id)?.path)?;
                let admission = RevisionAdmission {
                    wallet: self,
                    session,
                    policy,
                    revision: p.id,
                    original: o.id,
                    binding: j.binding,
                    deadline: Instant::now() + Duration::from_secs(120),
                };
                admission.check()?;
                let Some(passwords) = acquire(admission.deadline, &|| admission.check())? else {
                    policy.latest = BackupTurnState::AwaitingFactor;
                    return self.backup_policy_view(session, policy);
                };
                admission.check()?;
                require(tag(passwords.opening, &t.salt)? == t.credential)?;
                let raw = files::read(&j.path, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
                self.record_and_verify_backup(
                    session,
                    copies,
                    o,
                    &t,
                    &j.path,
                    Id::from(Sha256::digest(&raw)),
                    passwords,
                    &admission,
                    checker,
                    helpers,
                )?;
                policy.newer_source_pending = match policy.source.current() {
                    Ok(c) => {
                        policy.source_refresh = ObservationState::RetainedLocal;
                        Some(c.change != o.source_change)
                    }
                    Err(_) => {
                        policy.source_refresh = ObservationState::Unavailable;
                        None
                    }
                };
                policy.latest = BackupTurnState::VerifiedPendingSelection;
                return policy.store.with_enabled(
                    p.id,
                    o.id,
                    || self.check_backup(session, policy),
                    || self.backup_policy_view(session, policy),
                );
            }
        }
        let cut = match policy.source.current() {
            Ok(c) => c,
            Err(_) => {
                policy.source_refresh = ObservationState::Unavailable;
                policy.latest = BackupTurnState::SourceUnavailable;
                return self.backup_policy_view(session, policy);
            }
        };
        policy.source_refresh = ObservationState::RetainedLocal;
        policy.newer_source_pending = active.as_ref().map(|o| o.source_change != cut.change);
        if cut.scope != t.scope || !cut.personal_allowed {
            policy.latest = BackupTurnState::NeedsReview;
            return self.backup_policy_view(session, policy);
        }
        let d = destination_id(&t)?;
        // Retained owning expectations carry the floor across ordinary process
        // restart. A partial source rewind cannot create a new "fresh" revision.
        let floor_copy = active
            .as_ref()
            .filter(|o| copies.snapshot.copy(o.copy_id).is_ok())
            .map(|o| o.copy_id)
            .or_else(|| policy.snapshot.selected(d).map(|o| o.copy_id))
            .unwrap_or(t.base_copy);
        let floor_row = copies.snapshot.copy(floor_copy)?;
        let floor = SavedCopyExpectation::decode(
            &copies.snapshot.capture(floor_row.capture)?.expectations,
        )?;
        require(
            cut.catalog.generation >= floor.intended.catalog.generation
                && (cut.catalog.generation != floor.intended.catalog.generation
                    || cut.catalog == floor.intended.catalog),
        )?;
        let personal_floor = floor
            .intended
            .personal
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            cut.personal.scope == personal_floor.scope
                && cut.personal.snapshot.generation >= personal_floor.snapshot.generation
                && (cut.personal.snapshot.generation != personal_floor.snapshot.generation
                    || cut.personal == *personal_floor),
        )?;
        if active.is_none()
            && cut.change
                == policy
                    .snapshot
                    .selected(d)
                    .map(|o| o.source_change)
                    .unwrap_or(t.baseline_change)
        {
            policy.latest = BackupTurnState::Unchanged;
            return self.backup_policy_view(session, policy);
        }
        let Some(current) = current else {
            policy.latest = BackupTurnState::AwaitingFactor;
            return self.backup_policy_view(session, policy);
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        let (original, operation) = if let Some(o) = active {
            let j = join(&o)?;
            destination(&t, o.package_id)?;
            let operation = self.load_backup_operation(
                session,
                borrow_credential(&current),
                o.package_id,
                &t.directory,
            )?;
            require(
                operation.binding()? == j.binding
                    && operation.plan.encode() == j.plan
                    && operation.destination.path == j.path,
            )?;
            (o, operation)
        } else {
            let package = random()?;
            let original_id = random()?;
            let copy_id = random()?;
            let plan = PortablePlan::new(package, vec![MethodDescriptor::password(t.slot)?])?;
            let path = destination(&t, package)?.path;
            let before_parent = policy.snapshot.digest();
            let operation = self.freeze_recovery_inner(
                session,
                borrow_credential(&current),
                None,
                plan,
                &path,
                checker,
                Some(helpers),
                Some(&cut),
                |operation, _| {
                    self.check_backup(session, policy)?;
                    require(Instant::now() < deadline)?;
                    require(
                        operation
                            .intended
                            .current
                            .as_ref()
                            .is_some_and(|c| c.imports == t.imports)
                            && uncovered(&operation.preview) == t.uncovered
                            && operation.preview.personal.as_ref() == Some(&cut.personal),
                    )?;
                    let expected = SavedCopyExpectation {
                        plan: operation.plan.clone(),
                        intended: operation.intended.clone(),
                        preview: operation.preview.clone(),
                    };
                    let capture = CopyCapture::new(package, 3, expected.encode()?.to_vec())?;
                    copies.snapshot.ensure_backup_tail(
                        &capture,
                        copy_id,
                        &path,
                        "Automatic backup revision",
                    )?;
                    let original = RevisionOriginal {
                        id: original_id,
                        policy_revision: p.id,
                        destination: d,
                        source_change: cut.change,
                        package_id: package,
                        copy_id,
                        capture_id: capture.id(),
                        parent_selected: policy.snapshot.selected(d).map(|o| o.id),
                        frozen: encoded(&FrozenJoin {
                            binding: operation.binding()?,
                            path: path.clone(),
                            plan: operation.plan.encode(),
                        })?,
                        verified: None,
                    };
                    let next = policy.store.mutate(
                        &PolicyMutation {
                            operation: original_id,
                            expected_parent: before_parent,
                            change: PolicyChange::Prepare { original },
                        },
                        || self.check_backup(session, policy),
                    )?;
                    policy.snapshot = next;
                    Ok(())
                },
            );
            let operation = match operation {
                Ok(o) => o,
                Err(WalletError::Limit) => {
                    policy.latest = BackupTurnState::CapacityDeferred;
                    return self.backup_policy_view(session, policy);
                }
                Err(e) => {
                    policy.latest = BackupTurnState::Guarded;
                    return Err(e);
                }
            };
            let o = policy.snapshot.original(original_id)?.clone();
            (o, operation)
        };
        policy.latest = BackupTurnState::Prepared;
        let expected = SavedCopyExpectation {
            plan: operation.plan.clone(),
            intended: operation.intended.clone(),
            preview: operation.preview.clone(),
        };
        let capture = CopyCapture::new(original.package_id, 3, expected.encode()?.to_vec())?;
        if copies.snapshot.copy(original.copy_id).is_err() {
            self.mutate_copies(
                session,
                copies,
                original.id,
                CopyChange::Prepare {
                    capture,
                    copy_id: original.copy_id,
                    path: operation.destination.path.clone(),
                    label: "Automatic backup revision".into(),
                },
            )?;
        }
        let admission = RevisionAdmission {
            wallet: self,
            session,
            policy,
            revision: p.id,
            original: original.id,
            binding: operation.binding()?,
            deadline,
        };
        admission.check()?;
        let Some(passwords) = acquire(deadline, &|| admission.check())? else {
            policy.latest = BackupTurnState::AwaitingFactor;
            return self.backup_policy_view(session, policy);
        };
        admission.check()?;
        require(
            tag(passwords.sealing, &t.salt)? == t.credential
                && tag(passwords.opening, &t.salt)? == t.credential,
        )?;
        admission.check()?;
        let path = operation.destination.path.clone();
        let digest = self.export_frozen_inner(
            session,
            operation,
            admission.binding,
            current,
            None,
            checker,
            Some(helpers),
            RecoveryAdmission::Policy(&admission),
            |_, _, check| {
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: t.slot,
                    password: Zeroizing::new(passwords.sealing.to_vec()),
                }])
            },
        )?;
        admission.check()?;
        self.record_and_verify_backup(
            session, copies, &original, &t, &path, digest, passwords, &admission, checker, helpers,
        )?;
        policy.latest = BackupTurnState::VerifiedPendingSelection;
        policy.store.with_enabled(
            p.id,
            original.id,
            || self.check_backup(session, policy),
            || self.backup_policy_view(session, policy),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn record_and_verify_backup(
        &self,
        session: &Session,
        copies: &mut CopyRecords,
        original: &RevisionOriginal,
        t: &Terms,
        path: &Path,
        digest: Id,
        passwords: BackupPasswords<'_>,
        admission: &RevisionAdmission<'_>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<()> {
        let raw = files::read(&path, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
        require(Id::from(Sha256::digest(&raw)) == digest)?;
        self.mutate_copies(
            session,
            copies,
            hash(b"CEC-S04-SAVED-v1\0", &original.id),
            CopyChange::Saved {
                copy_id: original.copy_id,
                digest,
                len: raw.len() as u64,
            },
        )?;
        self.verify_saved_copy_with(
            session,
            copies,
            original.copy_id,
            hash(b"CEC-S04-VERIFY-v1\0", &original.id),
            checker,
            helpers,
            |_, check| {
                check()?;
                Ok(MethodMaterial::Password {
                    slot: t.slot,
                    password: Zeroizing::new(passwords.opening.to_vec()),
                })
            },
        )?;
        admission.check()
    }
    fn load_backup_operation(
        &self,
        session: &Session,
        current: Credential<'_>,
        package: Id,
        root: &Path,
    ) -> Result<FrozenOperation> {
        self.authority.check_session(session).map_err(refused)?;
        let custody = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        require(custody.generation() == self.configuration_generation)?;
        let records = custody
            .portable_import_record_key()?
            .portable_continuation(package, root)
            .map_err(refused)?;
        portable::read_frozen_backup(&records, package, root)
    }
    /// Resume an exact protected policy bookkeeping candidate after normal
    /// authentication. Selection candidates retain their saved-file owning path.
    pub fn reconcile_backup_policy_operation(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        operation: Id,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        let (_, pending) = policy
            .store
            .snapshot_for_reconciliation(|| self.check_backup(session, policy))?;
        require(
            pending == Some(operation)
                && !policy
                    .snapshot
                    .originals()
                    .iter()
                    .any(|o| selection_operation(o.id) == operation),
        )?;
        let next = policy
            .store
            .reconcile_checked(operation, || self.check_backup(session, policy), || Ok(()))?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || {
                policy.snapshot = next;
                policy.pending_write = None;
                policy.latest = BackupTurnState::Guarded;
            })
            .map_err(refused)?;
        self.backup_policy_view(session, policy)
    }
    /// Only a durable owning S03 receipt may complete this exact original join.
    /// Disabled consent remains disabled; this is historical bookkeeping only.
    pub fn reconcile_backup_policy(
        &self,
        session: &Session,
        policy: &mut BackupPolicy,
        copies: &mut CopyRecords,
        original: Id,
    ) -> Result<BackupPolicyView> {
        self.check_backup(session, policy)?;
        self.check_copies(session, copies)?;
        let (fresh, pending) = policy
            .store
            .snapshot_for_reconciliation(|| self.check_backup(session, policy))?;
        require(fresh.digest() == policy.snapshot.digest())?;
        let o = fresh.original(original)?.clone();
        self.refresh_copy_records(session, copies)?;
        let row = copies.snapshot.copy(o.copy_id)?;
        let fact = row
            .last_success
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        // Recheck only original ciphertext identity, never another KDF/time/cut.
        let j = join(&o)?;
        let original_terms: Terms = serde_json::from_slice(
            &policy
                .snapshot
                .revisions()
                .iter()
                .find(|p| p.id == o.policy_revision)
                .ok_or(WalletError::RecoveryGuarded)?
                .terms,
        )
        .map_err(|_| WalletError::Artifact)?;
        require(
            row.path == j.path && destination(&original_terms, o.package_id)?.path == row.path,
        )?;
        let raw = files::read(&row.path, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
        require(raw.len() as u64 == fact.len && Id::from(Sha256::digest(&raw)) == fact.digest)?;
        let before_select = || {
            require(destination(&original_terms, o.package_id)?.path == j.path)?;
            let bytes = files::read(&j.path, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
            require(
                bytes.len() as u64 == fact.len && Id::from(Sha256::digest(&bytes)) == fact.digest,
            )
        };
        if let Some(operation) = pending {
            require(operation == selection_operation(original))?;
            policy.snapshot = policy
                .store
                .reconcile_checked(
                    operation,
                    || self.check_backup(session, policy),
                    &before_select,
                )?
                .ok_or(WalletError::RecoveryGuarded)?;
            policy.pending_write = None;
        }
        let next = policy.store.select_verified_checked(
            selection_operation(original),
            policy
                .snapshot
                .operation_parent(selection_operation(original))
                .unwrap_or(policy.snapshot.digest()),
            original,
            &copies.snapshot,
            || self.check_backup(session, policy),
            &before_select,
        )?;
        self.authority
            .publish_session(session, || {
                policy.snapshot = next;
                policy.latest = match policy.snapshot.policy() {
                    Some(p)
                        if p.enabled
                            && p.id == o.policy_revision
                            && original_terms.custody_generation
                                == self.configuration_generation =>
                    {
                        BackupTurnState::Selected
                    }
                    Some(p) if p.enabled => BackupTurnState::NeedsReview,
                    _ => BackupTurnState::Disabled,
                };
            })
            .map_err(refused)?;
        self.backup_policy_view(session, policy)
    }
}

#[cfg(test)]
#[path = "native_backup_policy_tests.rs"]
mod tests;
