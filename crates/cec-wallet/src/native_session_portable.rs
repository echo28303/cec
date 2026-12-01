//! Exact portable recovery admission and immutable encrypted continuation.
//! The source coordinator never lends session authority to a package importer.
use super::*;
use crate::{
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    wallet_recovery_package::{
        IntendedCapture, OfflineChecker, RecoveryPreview, files,
        portable::{MethodMaterial, PortableCandidate, PortablePlan},
        records::{ApprovalRecord, IntendedRecord},
    },
};
use std::os::unix::{
    ffi::{OsStrExt, OsStringExt},
    fs::MetadataExt,
};

const PLAN_MAX: usize = crate::wallet_recovery_package::MAX_PLAINTEXT + 256 * 1024;
const CANDIDATE_MAX: usize = crate::wallet_recovery_package::MAX_CIPHERTEXT + 64;
const PATH_MAX: usize = 4096;
const CONTEXT_MAX: usize = 64 * 1024;

/// One native-selected immutable operation. It exposes no root, factor, package
/// key, method material or activation route. Re-entry creates a fresh preview.
pub struct PortableRecoveryAction {
    session: Session,
    approval: ActionPreview,
    operation: FrozenOperation,
    binding: Id,
    continuation_key: Option<SelectedRecordKey>,
}
impl PortableRecoveryAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn package_id(&self) -> Id {
        self.operation.plan.package_id()
    }
    /// Exact frozen destination for trusted native review only.
    pub fn destination(&self) -> &Path {
        &self.operation.destination.path
    }
    pub(crate) fn portable_plan(&self) -> &PortablePlan {
        &self.operation.plan
    }
    pub fn recovery_preview(&self) -> &RecoveryPreview {
        &self.operation.preview
    }
    pub fn intended_capture(&self) -> &IntendedCapture {
        &self.operation.intended
    }
}

// Copy facts reuse the current FullWallet expectation bundle. Exchange opening
// and sealing still explicitly require their one-password plan.
pub(super) type SavedCopyExpectation = FullWalletExchangeExpectation;

pub(crate) fn validate_copy_capture(
    raw: &[u8],
    package: Id,
    scope: cec_wallet_catalog::Scope,
    summary: Option<&RecoveryPreview>,
) -> Result<()> {
    let expected = SavedCopyExpectation::decode(raw)?;
    require(expected.plan.package_id() == package && expected.intended.catalog.scope == scope)?;
    if let Some(summary) = summary {
        require(&expected.preview == summary)?;
    }
    Ok(())
}

impl PortableRecoveryAction {
    pub(super) fn copy_expectation(&self) -> Result<SavedCopyExpectation> {
        Ok(SavedCopyExpectation {
            plan: PortablePlan::decode(&self.operation.plan.encode())?,
            intended: self.operation.intended.clone(),
            preview: self.operation.preview.clone(),
        })
    }
    pub(super) fn copy_destination(&self) -> &Path {
        self.destination()
    }
    pub(super) fn check_copy_session(&self, wallet: &NativeWallet) -> Result<()> {
        wallet
            .authority
            .check_session(&self.session)
            .map_err(refused)
    }
    pub(super) fn retain_copy_plan(&self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        let Some(records) = &self.continuation_key else {
            return Ok(());
        };
        wallet
            .authority
            .pending_sensitive_deadline(session, &self.approval)
            .map_err(refused)?;
        self.operation.destination.recheck()?;
        require(!files::exists(self.destination())?)?;
        self.operation.retain_plan(records)
    }
    pub(super) fn check_copy_resume_output(&self) -> Result<()> {
        self.operation.destination.recheck()?;
        let (plan, candidate) = self.operation.paths();
        if files::exists(self.destination())?
            || (!files::exists(&candidate)? && files::exists(&plan.with_extension("seal-attempt"))?)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(())
    }
}

pub(super) struct FrozenDestination {
    pub(super) path: PathBuf,
    pub(super) device: u64,
    pub(super) inode: u64,
}
impl FrozenDestination {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path.file_name().is_none()
            || path.as_os_str().as_bytes().len() > PATH_MAX
        {
            return Err(WalletError::Permissions);
        }
        let parent = path.parent().ok_or(WalletError::Permissions)?;
        setup::private_directory(parent)?;
        if std::fs::canonicalize(parent).map_err(|_| WalletError::Permissions)? != parent {
            return Err(WalletError::Permissions);
        }
        let m = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Permissions)?;
        Ok(Self {
            path: path.to_owned(),
            device: m.dev(),
            inode: m.ino(),
        })
    }
    pub(super) fn recheck(&self) -> Result<()> {
        let now = Self::capture(&self.path)?;
        require(now.device == self.device && now.inode == self.inode)
    }
}
pub(super) struct FrozenOperation {
    pub(super) plan: PortablePlan,
    pub(super) generation: u64,
    pub(super) source: Id,
    pub(super) destination: FrozenDestination,
    pub(super) body: Zeroizing<Vec<u8>>,
    pub(super) key: Zeroizing<Id>,
    pub(super) preview: RecoveryPreview,
    pub(super) intended: IntendedCapture,
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn append(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| WalletError::RecoveryGuarded)?;
    out.extend(len.to_le_bytes());
    out.extend(bytes);
    Ok(())
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        require(n <= self.0.len())?;
        let (next, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(next)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?
            .try_into()
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| WalletError::RecoveryGuarded)?,
        ))
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| WalletError::RecoveryGuarded)?,
        ) as usize;
        require(n <= max)?;
        self.take(n)
    }
}
impl FrozenOperation {
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(b"CECS05P1".to_vec());
        out.extend(self.generation.to_le_bytes());
        out.extend(self.source);
        out.extend(self.destination.device.to_le_bytes());
        out.extend(self.destination.inode.to_le_bytes());
        append(&mut out, self.destination.path.as_os_str().as_bytes())?;
        append(&mut out, &self.plan.encode())?;
        out.extend(self.key.as_slice());
        append(
            &mut out,
            &serde_json::to_vec(&ApprovalRecord::new(&self.preview))
                .map_err(|_| WalletError::Artifact)?,
        )?;
        append(
            &mut out,
            &serde_json::to_vec(&IntendedRecord::new(&self.intended))
                .map_err(|_| WalletError::Artifact)?,
        )?;
        append(&mut out, &self.body)?;
        require(out.len() <= PLAN_MAX)?;
        Ok(out)
    }
    pub(super) fn decode(raw: &[u8]) -> Result<Self> {
        require(raw.len() <= PLAN_MAX)?;
        let mut r = Reader(raw);
        require(r.take(8)? == b"CECS05P1")?;
        let generation = r.u64()?;
        let source = r.id()?;
        let device = r.u64()?;
        let inode = r.u64()?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(r.bytes(PATH_MAX)?.to_vec()));
        let plan = PortablePlan::decode(r.bytes(CONTEXT_MAX)?)?;
        let key = Zeroizing::new(r.id()?);
        require(*key != [0; 32])?;
        let preview: ApprovalRecord =
            serde_json::from_slice(r.bytes(CONTEXT_MAX)?).map_err(|_| WalletError::Artifact)?;
        let preview = preview.approval()?;
        let intended: IntendedRecord =
            serde_json::from_slice(r.bytes(CONTEXT_MAX)?).map_err(|_| WalletError::Artifact)?;
        let intended = intended.intended()?;
        let body = Zeroizing::new(
            r.bytes(crate::wallet_recovery_package::MAX_PLAINTEXT)?
                .to_vec(),
        );
        require(r.0.is_empty())?;
        let destination = FrozenDestination {
            path,
            device,
            inode,
        };
        destination.recheck()?;
        Ok(Self {
            plan,
            generation,
            source,
            destination,
            body,
            key,
            preview,
            intended,
        })
    }
    pub(super) fn binding(&self) -> Result<Id> {
        let mut h = Sha256::new();
        h.update(b"CEC-S05-NATIVE-PORTABLE-EXACT-v1");
        h.update(self.encode()?.as_slice());
        Ok(h.finalize().into())
    }
    pub(super) fn paths(&self) -> (PathBuf, PathBuf) {
        let root = self
            .destination
            .path
            .parent()
            .expect("captured destination parent");
        let stem = format!("portable-recovery-{}", hex::encode(self.plan.package_id()));
        (
            root.join(format!("{stem}.plan")),
            root.join(format!("{stem}.candidate")),
        )
    }
    fn continuation_key(&self, records: &SelectedRecordKey) -> Result<SelectedRecordKey> {
        let parent = self
            .destination
            .path
            .parent()
            .ok_or(WalletError::Permissions)?;
        records
            .portable_continuation(self.plan.package_id(), parent)
            .map_err(refused)
    }
    fn retain_plan(&self, key: &SelectedRecordKey) -> Result<()> {
        let (pending, _) = self.paths();
        retain_exact(key, &pending, &self.encode()?, PLAN_MAX)
    }
}
fn protected_read(
    records: &SelectedRecordKey,
    path: &Path,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted = files::read(path, max + OVERHEAD)?;
    records
        .open(path, RecordPurpose::RecoveryArtifact, &encrypted, max)
        .map_err(|_| WalletError::RecoveryGuarded)
}
fn original_candidate(
    records: &SelectedRecordKey,
    path: &Path,
    plan: &PortablePlan,
    binding: Id,
) -> Result<PortableCandidate> {
    let raw = protected_read(records, path, CANDIDATE_MAX)?;
    let mut r = Reader(&raw);
    require(r.take(8)? == b"CECS05C1" && r.id()? == binding)?;
    let candidate = PortableCandidate::from_retained(
        plan,
        r.bytes(crate::wallet_recovery_package::MAX_CIPHERTEXT)?,
    )?;
    require(r.0.is_empty())?;
    Ok(candidate)
}
fn retain_exact(records: &SelectedRecordKey, path: &Path, raw: &[u8], max: usize) -> Result<()> {
    if files::exists(path)? {
        require(protected_read(records, path, max)?.as_slice() == raw)?;
        let encrypted = files::read(path, max + OVERHEAD)?;
        return files::resync(path, &encrypted);
    }
    let encrypted = records
        .seal(path, RecordPurpose::RecoveryArtifact, raw, max)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    files::publish_new(path, &encrypted)?;
    require(protected_read(records, path, max)?.as_slice() == raw)
}

enum RecoverySourceCapture<'a> {
    Original(crate::protected_setup::ProtectedCapture<'a>),
    Composed(crate::protected_setup::ProtectedComposedCapture<'a>),
}
impl RecoverySourceCapture<'_> {
    pub(super) fn recheck(&self) -> Result<()> {
        match self {
            Self::Original(c) => c.recheck(),
            Self::Composed(c) => c.recheck(),
        }
    }
    fn body(&self) -> &[u8] {
        match self {
            Self::Original(c) => c.body(),
            Self::Composed(c) => c.body(),
        }
    }
    fn preview(&self) -> &RecoveryPreview {
        match self {
            Self::Original(c) => c.preview(),
            Self::Composed(c) => c.preview(),
        }
    }
    fn intended(&self) -> &IntendedCapture {
        match self {
            Self::Original(c) => c.intended(),
            Self::Composed(c) => c.intended(),
        }
    }
    fn record_key(&self) -> SelectedRecordKey {
        match self {
            Self::Original(c) => c.record_key(),
            Self::Composed(c) => c.record_key(),
        }
    }
    fn source_binding(&self) -> Id {
        match self {
            Self::Original(c) => c.source_binding(),
            Self::Composed(c) => c.source_binding(),
        }
    }
}
fn capture_source<'a>(
    custody: &'a ProtectedSetup,
    current: Credential<'_>,
    request: Option<&setup::CreateWallet>,
    context: Id,
    checker: &OfflineChecker,
    helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
) -> Result<RecoverySourceCapture<'a>> {
    match helpers {
        Some(helpers) => custody
            .capture_composed_recovery(current, request, context, checker, helpers)
            .map(RecoverySourceCapture::Composed),
        None => custody
            .capture_portable(
                current,
                request.ok_or(WalletError::RecoveryGuarded)?,
                context,
                checker,
            )
            .map(RecoverySourceCapture::Original),
    }
}

pub(super) fn read_frozen_backup(
    records: &SelectedRecordKey,
    package: Id,
    root: &Path,
) -> Result<FrozenOperation> {
    let operation = FrozenOperation::decode(&protected_read(
        records,
        &root.join(format!("portable-recovery-{}.plan", hex::encode(package))),
        PLAN_MAX,
    )?)?;
    require(
        operation.plan.package_id() == package && operation.destination.path.parent() == Some(root),
    )?;
    Ok(operation)
}

pub(super) enum RecoveryAdmission<'a> {
    Manual(&'a ActionPreview),
    Policy(&'a super::backup_policy::RevisionAdmission<'a>),
}
impl RecoveryAdmission<'_> {
    fn deadline(&self, wallet: &NativeWallet, session: &Session) -> Result<Instant> {
        match self {
            Self::Manual(preview) => wallet
                .authority
                .pending_sensitive_deadline(session, preview)
                .map_err(refused),
            Self::Policy(admission) => {
                admission.check()?;
                Ok(admission.deadline)
            }
        }
    }
    fn check(&self) -> Result<()> {
        match self {
            Self::Manual(_) => Ok(()),
            Self::Policy(a) => a.check(),
        }
    }
    fn consume(&self, wallet: &NativeWallet, session: &Session, binding: Id) -> Result<()> {
        match self {
            Self::Manual(preview) => {
                let grant = wallet
                    .authority
                    .approve_sensitive_authenticated(session, preview)
                    .map_err(refused)?;
                wallet
                    .authority
                    .consume_local(&grant, LocalAction::RecoveryExport, &binding)
                    .map_err(refused)
            }
            Self::Policy(a) => a.bind(binding),
        }
    }
    fn commit(&self, effect: impl FnOnce() -> Result<()>) -> Result<()> {
        match self {
            Self::Manual(_) => effect(),
            Self::Policy(a) => a.commit(effect),
        }
    }
}

impl NativeWallet {
    /// Read already published bytes against the retained frozen candidate.
    /// This never recaptures the source, enrolls a factor, seals or publishes.
    pub(super) fn readback_composed_saved(
        &self,
        session: &Session,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        path: &Path,
        expected: &SavedCopyExpectation,
    ) -> Result<(Id, u64)> {
        self.authority.check_session(session).map_err(refused)?;
        let destination = FrozenDestination::capture(path)?;
        require(!destination.path.starts_with(&self.directory))?;
        let parent = path.parent().ok_or(WalletError::Permissions)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        require(custody.generation() == self.configuration_generation)?;
        let records = custody
            .composed_source_records(current, own_original)?
            .portable_continuation(expected.plan.package_id(), parent)
            .map_err(refused)?;
        let retained_plan = parent.join(format!(
            "portable-recovery-{}.plan",
            hex::encode(expected.plan.package_id())
        ));
        let operation =
            FrozenOperation::decode(&protected_read(&records, &retained_plan, PLAN_MAX)?)?;
        require(
            operation.generation == custody.generation()
                && operation.destination.path.as_os_str() == path.as_os_str()
                && operation.destination.device == destination.device
                && operation.destination.inode == destination.inode
                && operation.plan.encode() == expected.plan.encode()
                && operation.preview == expected.preview
                && serde_json::to_vec(&IntendedRecord::new(&operation.intended)).map_err(refused)?
                    == serde_json::to_vec(&IntendedRecord::new(&expected.intended))
                        .map_err(refused)?,
        )?;
        let (_, retained_candidate) = operation.paths();
        let candidate = original_candidate(
            &records,
            &retained_candidate,
            &operation.plan,
            operation.binding()?,
        )?;
        self.authority.check_session(session).map_err(refused)?;
        files::resync_bound(
            path,
            candidate.as_bytes(),
            (destination.device, destination.inode),
        )?;
        let identity = (candidate.ciphertext_digest(), candidate.as_bytes().len() as u64);
        self.authority
            .publish_session(session, || identity)
            .map_err(refused)
    }

    /// The source remains inactive. This only captures and protects a frozen
    /// plan/body; no provider operation or destination publication occurs here.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_portable_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
    ) -> Result<PortableRecoveryAction> {
        self.prepare_recovery_inner(
            session,
            current,
            Some(request),
            plan,
            destination,
            checker,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_composed_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<PortableRecoveryAction> {
        self.prepare_recovery_inner(
            session,
            current,
            own_original,
            plan,
            destination,
            checker,
            Some(helpers),
        )
    }

    /// Prepare the native review for a manual copy without writing its private
    /// continuation before the caller's consent and copy registration.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_composed_saved_copy(
        &self,
        session: &Session,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<PortableRecoveryAction> {
        let (operation, key) = self.freeze_recovery(
            session,
            current,
            own_original,
            plan,
            destination,
            checker,
            Some(helpers),
            None,
            |operation, records| operation.continuation_key(records),
        )?;
        self.portable_action(session, operation, Some(key))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_recovery_inner(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
    ) -> Result<PortableRecoveryAction> {
        self.freeze_recovery_inner(
            session,
            current,
            request,
            plan,
            destination,
            checker,
            helpers,
            None,
            |_, _| Ok(()),
        )
        .and_then(|operation| self.portable_action(session, operation, None))
    }
    /// Shared source owner. Policy admission durably joins the exact original
    /// before the existing encrypted plan is retained; manual admission is unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn freeze_recovery_inner(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        backup_cut: Option<&crate::protected_setup::BackupSourceCut>,
        before_retain: impl FnOnce(&FrozenOperation, &SelectedRecordKey) -> Result<()>,
    ) -> Result<FrozenOperation> {
        self.freeze_recovery(
            session,
            current,
            request,
            plan,
            destination,
            checker,
            helpers,
            backup_cut,
            |operation, records| {
                before_retain(operation, records)?;
                self.authority.check_session(session).map_err(refused)?;
                operation.retain_plan(&operation.continuation_key(records)?)
            },
        )
        .map(|(operation, ())| operation)
    }

    #[allow(clippy::too_many_arguments)]
    fn freeze_recovery<T>(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        plan: PortablePlan,
        destination: &Path,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        backup_cut: Option<&crate::protected_setup::BackupSourceCut>,
        finish: impl FnOnce(&FrozenOperation, &SelectedRecordKey) -> Result<T>,
    ) -> Result<(FrozenOperation, T)> {
        self.authority.check_session(session).map_err(refused)?;
        let destination = FrozenDestination::capture(destination)?;
        require(!destination.path.starts_with(&self.directory))?;
        require(!files::exists(&destination.path)?)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        require(custody.generation() == self.configuration_generation)?;
        let capture = capture_source(
            &custody,
            borrow_credential(&current),
            request,
            plan.context_commitment(),
            checker,
            helpers,
        )?;
        if let Some(cut) = backup_cut {
            require(
                matches!(&capture, RecoverySourceCapture::Composed(c) if c.matches_backup_cut(cut)),
            )?;
        }
        let operation = FrozenOperation {
            plan,
            generation: custody.generation(),
            source: capture.source_binding(),
            destination,
            body: Zeroizing::new(capture.body().to_vec()),
            key: Zeroizing::new(random()?),
            preview: capture.preview().clone(),
            intended: capture.intended().clone(),
        };
        capture.recheck()?;
        let result = finish(&operation, &capture.record_key())?;
        capture.recheck()?;
        Ok((operation, result))
    }
    fn portable_action(
        &self,
        session: &Session,
        operation: FrozenOperation,
        continuation_key: Option<SelectedRecordKey>,
    ) -> Result<PortableRecoveryAction> {
        let binding = operation.binding()?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || PortableRecoveryAction {
                session: session.clone(),
                approval,
                operation,
                binding,
                continuation_key,
            })
            .map_err(refused)
    }
    /// Resume selects the original protected plan by exact package identity.
    /// It never generates a new package key, body, descriptor or destination.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resume_portable_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        package_id: Id,
        operation_root: &Path,
        checker: &OfflineChecker,
    ) -> Result<PortableRecoveryAction> {
        self.resume_recovery_inner(
            session,
            current,
            Some(request),
            package_id,
            operation_root,
            checker,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn resume_composed_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        package_id: Id,
        operation_root: &Path,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<PortableRecoveryAction> {
        self.resume_recovery_inner(
            session,
            current,
            own_original,
            package_id,
            operation_root,
            checker,
            Some(helpers),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn resume_recovery_inner(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        package_id: Id,
        operation_root: &Path,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
    ) -> Result<PortableRecoveryAction> {
        self.authority.check_session(session).map_err(refused)?;
        require(!operation_root.starts_with(&self.directory))?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        require(custody.generation() == self.configuration_generation)?;
        // Authenticate only to obtain the existing selected record capability;
        // source capture is rechecked under its full guard before admission.
        let source_records = match helpers {
            Some(_) => custody.composed_source_records(borrow_credential(&current), request)?,
            None => custody.portable_source_records(
                borrow_credential(&current),
                request.ok_or(WalletError::RecoveryGuarded)?,
            )?,
        };
        let records = source_records
            .portable_continuation(package_id, operation_root)
            .map_err(refused)?;
        let path = operation_root.join(format!(
            "portable-recovery-{}.plan",
            hex::encode(package_id)
        ));
        let operation = FrozenOperation::decode(&protected_read(&records, &path, PLAN_MAX)?)?;
        require(operation.destination.path.parent() == Some(operation_root))?;
        require(
            operation.plan.package_id() == package_id
                && operation.generation == custody.generation(),
        )?;
        require(
            operation
                .intended
                .current
                .as_ref()
                .is_none_or(|c| c.imports.is_empty())
                || helpers.is_some(),
        )?;
        let capture = capture_source(
            &custody,
            borrow_credential(&current),
            request,
            operation.plan.context_commitment(),
            checker,
            helpers,
        )?;
        require(capture.source_binding() == operation.source)?;
        capture.recheck()?;
        self.portable_action(session, operation, None)
    }
    /// Fresh CURRENT opens the source once. Provider output must arrive inside
    /// this preview's original 120-second deadline and live native interaction.
    /// After output acceptance, only this exact encrypted file job may finish.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn export_portable_recovery(
        &self,
        session: &Session,
        action: PortableRecoveryAction,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        checker: &OfflineChecker,
        acquire: impl FnOnce(
            &PortablePlan,
            Instant,
            &dyn Fn() -> Result<()>,
        ) -> Result<Vec<MethodMaterial>>,
    ) -> Result<Id> {
        self.export_recovery_inner(
            session,
            action,
            current,
            Some(request),
            checker,
            None,
            acquire,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn export_composed_recovery(
        &self,
        session: &Session,
        action: PortableRecoveryAction,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        acquire: impl FnOnce(
            &PortablePlan,
            Instant,
            &dyn Fn() -> Result<()>,
        ) -> Result<Vec<MethodMaterial>>,
    ) -> Result<Id> {
        self.export_recovery_inner(
            session,
            action,
            current,
            own_original,
            checker,
            Some(helpers),
            acquire,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn export_recovery_inner(
        &self,
        session: &Session,
        action: PortableRecoveryAction,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        acquire: impl FnOnce(
            &PortablePlan,
            Instant,
            &dyn Fn() -> Result<()>,
        ) -> Result<Vec<MethodMaterial>>,
    ) -> Result<Id> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.export_frozen_inner(
            session,
            action.operation,
            action.binding,
            current,
            request,
            checker,
            helpers,
            RecoveryAdmission::Manual(&action.approval),
            acquire,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn export_frozen_inner(
        &self,
        session: &Session,
        operation: FrozenOperation,
        binding: Id,
        current: Credential<'_>,
        request: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        admission: RecoveryAdmission<'_>,
        acquire: impl FnOnce(
            &PortablePlan,
            Instant,
            &dyn Fn() -> Result<()>,
        ) -> Result<Vec<MethodMaterial>>,
    ) -> Result<Id> {
        self.authority.check_session(session).map_err(refused)?;
        admission.check()?;
        let deadline = admission.deadline(self, session)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        require(
            custody.generation() == self.configuration_generation
                && custody.generation() == operation.generation,
        )?;
        require(
            operation
                .intended
                .current
                .as_ref()
                .is_none_or(|c| c.imports.is_empty())
                || helpers.is_some(),
        )?;
        let capture = capture_source(
            &custody,
            borrow_credential(&current),
            request,
            operation.plan.context_commitment(),
            checker,
            helpers,
        )?;
        require(capture.source_binding() == operation.source && operation.binding()? == binding)?;
        operation.destination.recheck()?;
        capture.recheck()?;
        let records = capture
            .record_key()
            .portable_continuation(
                operation.plan.package_id(),
                operation
                    .destination
                    .path
                    .parent()
                    .ok_or(WalletError::Permissions)?,
            )
            .map_err(refused)?;
        let (pending, retained) = operation.paths();
        require(
            protected_read(&records, &pending, PLAN_MAX)?.as_slice()
                == operation.encode()?.as_slice(),
        )?;
        admission.consume(self, session, binding)?;
        let candidate = if files::exists(&retained)? {
            original_candidate(&records, &retained, &operation.plan, binding)?
        } else {
            // A missing saved candidate after any destination publication is an
            // uncertain outcome, never permission to generate replacement bytes.
            require(!files::exists(&operation.destination.path)?)?;
            let attempted = pending.with_extension("seal-attempt");
            // A prior encryption may have consumed this key/nonce even when
            // its caller lost the candidate. Never repeat it with new AAD.
            require(!files::exists(&attempted)?)?;
            let check = || {
                hardware::admitted_check(&self.hardware_cancelled, deadline).map_err(refused)?;
                self.authority.check_session(session).map_err(refused)?;
                admission.check()
            };
            check()?;
            let materials = acquire(&operation.plan, deadline, &check)?;
            check()?;
            let prepared = PortableCandidate::prepare_methods(&operation.plan, materials)?;
            // Consume every method while the original action is live. Below
            // this final check only bounded, already-admitted ciphertext work
            // remains; expiry/Lock cannot admit another provider result.
            check()?;
            let mut marker = b"CECS05S1".to_vec();
            marker.extend(binding);
            admission.commit(|| retain_exact(&records, &attempted, &marker, 40))?;
            let candidate = PortableCandidate::seal_prepared(
                &operation.plan,
                &operation.body,
                prepared,
                Zeroizing::new(*operation.key),
            )?;
            let mut raw = Zeroizing::new(b"CECS05C1".to_vec());
            raw.extend(binding);
            append(&mut raw, candidate.as_bytes())?;
            retain_exact(&records, &retained, &raw, CANDIDATE_MAX)?;
            candidate
        };
        // No provider output or new interactive authority is admitted below.
        capture.recheck()?;
        operation.destination.recheck()?;
        candidate.publish_saved(&operation.destination.path)?;
        capture.recheck()?;
        Ok(Sha256::digest(candidate.as_bytes()).into())
    }
}

// The FullWallet expectation bundle shares the existing closed trust codecs.
// Its cumulative serialization budget is checked before issuing a preview.
// Uncovered imports are whole receipts with 13 byte-array fields each, so even
// their arrays alone can occupy over 6 MiB across 4096 receipts. The fixed 8 MiB
// exchange budget applies to the actual encoded inventory, with no truncation.
const FULL_WALLET_EXPECTATION_MAX: usize = 8 * 1024 * 1024;
const FULL_WALLET_EXPECTATION_MAGIC: &[u8; 8] = b"CECW07F2";

pub(crate) struct FullWalletExchangeExpectation {
    pub(super) plan: PortablePlan,
    pub(super) intended: IntendedCapture,
    pub(super) preview: RecoveryPreview,
}
impl FullWalletExchangeExpectation {
    fn validate(&self) -> Result<()> {
        require(
            self.intended.catalog == self.preview.catalog
                && self.intended.personal == self.preview.personal
                && self.intended.personal.is_some()
                && self.preview.recipient_commitment == self.plan.context_commitment(),
        )?;
        match (&self.intended.current, &self.preview.current) {
            (Some(intended), Some(preview)) => require(
                intended.root_binding == preview.root_binding
                    && intended.imports == preview.imports,
            ),
            (None, None) => Ok(()),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    fn password_slot(&self) -> Result<[u8; 16]> {
        let mut methods = self.plan.methods();
        match (methods.next(), methods.next()) {
            (
                Some(crate::wallet_recovery_package::portable::MethodDescriptor::Password {
                    slot,
                    ..
                }),
                None,
            ) => Ok(*slot),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let plan = self.plan.encode();
        let mut encoded = Zeroizing::new(FULL_WALLET_EXPECTATION_MAGIC.to_vec());
        append(&mut encoded, &plan)?;
        append_exchange_record(&mut encoded, &IntendedRecord::new(&self.intended))?;
        append_exchange_record(&mut encoded, &ApprovalRecord::new(&self.preview))?;
        Ok(encoded)
    }

    pub(crate) fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > FULL_WALLET_EXPECTATION_MAX {
            return Err(WalletError::Limit);
        }
        let mut r = Reader(raw);
        require(r.take(FULL_WALLET_EXPECTATION_MAGIC.len())? == FULL_WALLET_EXPECTATION_MAGIC)?;
        let plan = PortablePlan::decode(r.bytes(CONTEXT_MAX)?)?;
        let intended: IntendedRecord =
            serde_json::from_slice(r.bytes(FULL_WALLET_EXPECTATION_MAX)?)
                .map_err(|_| WalletError::Artifact)?;
        let preview: ApprovalRecord = serde_json::from_slice(r.bytes(FULL_WALLET_EXPECTATION_MAX)?)
            .map_err(|_| WalletError::Artifact)?;
        require(r.0.is_empty())?;
        let value = Self {
            plan,
            intended: intended.intended()?,
            preview: preview.approval()?,
        };
        require(value.encode()?.as_slice() == raw)?;
        Ok(value)
    }

    pub(crate) fn preview(&self) -> &RecoveryPreview {
        &self.preview
    }

    pub(crate) fn open(
        &self,
        inner: &[u8],
        opening: &[u8],
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
    ) -> Result<crate::wallet_recovery_package::portable::InactiveImport> {
        require(opening.len() == 32)?;
        // Only installation selects the checker and view helpers. Own-only
        // current captures do not require imported-view validators.
        let helpers = if self
            .intended
            .current
            .as_ref()
            .is_some_and(|c| !c.imports.is_empty())
        {
            Some(helpers.ok_or(WalletError::RecoveryGuarded)?)
        } else {
            None
        };
        crate::wallet_recovery_package::portable::import_bytes(
            inner,
            &self.plan,
            MethodMaterial::Password {
                slot: self.password_slot()?,
                password: Zeroizing::new(opening.to_vec()),
            },
            &self.intended,
            &self.preview,
            checker,
            helpers,
        )
    }
}

fn append_exchange_record(out: &mut Vec<u8>, record: &impl serde::Serialize) -> Result<()> {
    struct BudgetWriter<'a>(&'a mut Vec<u8>);
    impl std::io::Write for BudgetWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let limit = || std::io::Error::other("FullWallet exchange inventory limit");
            let next = self.0.len().checked_add(bytes.len()).ok_or_else(limit)?;
            if next > FULL_WALLET_EXPECTATION_MAX {
                return Err(limit());
            }
            let capacity = self.0.capacity();
            if next > capacity {
                let target = capacity
                    .saturating_mul(2)
                    .max(next)
                    .min(FULL_WALLET_EXPECTATION_MAX);
                self.0
                    .try_reserve_exact(target - self.0.len())
                    .map_err(|_| limit())?;
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let start = out.len();
    let mut writer = BudgetWriter(out);
    std::io::Write::write_all(&mut writer, &[0; 4]).map_err(|_| WalletError::Limit)?;
    serde_json::to_writer(writer, record).map_err(|error| {
        if error.is_io() {
            WalletError::Limit
        } else {
            WalletError::Artifact
        }
    })?;
    let len = u32::try_from(out.len() - start - 4).map_err(|_| WalletError::Limit)?;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

/// A source capture under its original recovery guards.
pub(crate) struct FullWalletExchangeCapture<'a> {
    capture: RecoverySourceCapture<'a>,
    expectation: FullWalletExchangeExpectation,
    encoded: Zeroizing<Vec<u8>>,
}

/// The native preview owns these already validated bytes until approval. The
/// body cannot be recaptured for sealing: a fresh Catalog checkpoint is
/// randomized even when the original authenticated source is unchanged.
pub(crate) struct FullWalletExchangeFrozen {
    body: Zeroizing<Vec<u8>>,
    expectation: FullWalletExchangeExpectation,
    encoded: Zeroizing<Vec<u8>>,
    source: Id,
}

pub(crate) struct FullWalletExchangeRecheck<'a>(RecoverySourceCapture<'a>);

impl FullWalletExchangeRecheck<'_> {
    pub(crate) fn recheck(&self) -> Result<()> {
        self.0.recheck()
    }
}

impl<'a> FullWalletExchangeCapture<'a> {
    pub(crate) fn capture(
        custody: &'a ProtectedSetup,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
    ) -> Result<Self> {
        use crate::wallet_recovery_package::portable::MethodDescriptor;

        let mut slot = [0; 16];
        OsRng
            .try_fill_bytes(&mut slot)
            .map_err(|_| WalletError::Entropy)?;
        let plan = PortablePlan::new(random()?, vec![MethodDescriptor::password(slot)?])?;
        let capture = capture_source(
            custody,
            current,
            own_original,
            plan.context_commitment(),
            checker,
            helpers,
        )?;
        let expectation = FullWalletExchangeExpectation {
            plan,
            intended: capture.intended().clone(),
            preview: capture.preview().clone(),
        };
        let encoded = expectation.encode()?;
        capture.recheck()?;
        Ok(Self {
            capture,
            expectation,
            encoded,
        })
    }

    pub(crate) fn freeze(self) -> FullWalletExchangeFrozen {
        FullWalletExchangeFrozen {
            body: Zeroizing::new(self.capture.body().to_vec()),
            source: self.capture.source_binding(),
            expectation: self.expectation,
            encoded: self.encoded,
        }
    }

    pub(crate) fn recapture(
        custody: &'a ProtectedSetup,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        source: Id,
        expectations: &[u8],
    ) -> Result<FullWalletExchangeRecheck<'a>> {
        let approved = FullWalletExchangeExpectation::decode(expectations)?;
        let capture = capture_source(
            custody,
            current,
            own_original,
            approved.plan.context_commitment(),
            checker,
            helpers,
        )?;
        require(capture.source_binding() == source)?;
        let mut preview = capture.preview().clone();
        // The original body remains the only eligible body. Check every
        // semantic expectation against this fully validated current source.
        preview.content_digest = approved.preview.content_digest;
        let current_expectations = FullWalletExchangeExpectation {
            plan: approved.plan,
            intended: capture.intended().clone(),
            preview,
        };
        require(current_expectations.encode()?.as_slice() == expectations)?;
        capture.recheck()?;
        Ok(FullWalletExchangeRecheck(capture))
    }
}

impl FullWalletExchangeFrozen {
    pub(crate) fn expectations(&self) -> &[u8] {
        &self.encoded
    }

    pub(crate) fn preview(&self) -> &RecoveryPreview {
        self.expectation.preview()
    }

    pub(crate) fn source_binding(&self) -> Id {
        self.source
    }

    /// Consumed only after exact source admission is durable. A retry uses
    /// the saved candidate, even if this function or a later reply was lost.
    pub(crate) fn seal(self) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<[u8; 32]>)> {
        let slot = self.expectation.password_slot()?;
        // The opening representation is exactly 32 raw random bytes, also
        // used byte-for-byte as the S05 Password input.
        let mut secret = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(&mut *secret)
            .map_err(|_| WalletError::Entropy)?;
        let candidate = PortableCandidate::seal_body(
            &self.expectation.plan,
            &self.body,
            vec![MethodMaterial::Password {
                slot,
                password: Zeroizing::new(secret.to_vec()),
            }],
        )?;
        Ok((candidate.into_bytes(), secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fn directory() -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("cec-s05-native-{}", hex::encode(random().unwrap())));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    }

    #[test]
    fn exchange_full_wallet_expectations_roundtrip_preserves_complete_inventory() {
        use crate::wallet_recovery_package::{
            CurrentInventoryExpectation, CurrentInventorySummary, ImportedExpectation,
            portable::MethodDescriptor,
        };
        use cec_wallet_catalog::{
            Expectation, ImportCommand, ImportMetadata, ImportReceipt, ImportedIdentity,
            ImportedOrigin, Scope,
        };

        let scope = Scope {
            wallet_id: [250; 32],
            root_ref: [251; 32],
        };
        let mut receipt = ImportReceipt {
            command: ImportCommand {
                scope,
                request_id: [252; 32],
                expected_generation: 1,
                metadata: ImportMetadata {
                    identity: ImportedIdentity {
                        owner: [253; 32],
                        network: [254; 32],
                        configuration: [255; 32],
                        profile: [249; 32],
                        genesis: [248; 32],
                    },
                    origin: ImportedOrigin::Viewing,
                    authority_digest: [247; 32],
                    scope_digest: [246; 32],
                    material_id: [245; 32],
                    coverage_digest: [244; 32],
                },
                approval_digest: [243; 32],
            },
            generation: 2,
        };
        let imports = vec![ImportedExpectation {
            receipt: receipt.clone(),
            minimum_required_until: 3,
        }];
        let uncovered: Vec<_> = (0..192)
            .map(|i| {
                receipt.command.request_id[0] = i;
                receipt.command.metadata.identity.owner[0] = i;
                receipt.clone()
            })
            .collect();
        let catalog = Expectation {
            scope,
            generation: 2,
            digest: [242; 32],
        };
        let plan =
            PortablePlan::new([3; 32], vec![MethodDescriptor::password([4; 16]).unwrap()]).unwrap();
        let personal = Some(
            crate::wallet_recovery_package::PersonalCaptureSummary::capture(
                scope,
                &crate::personal_records::PersonalSnapshot::empty(scope).unwrap(),
            ),
        );
        let mut expectation = FullWalletExchangeExpectation {
            intended: IntendedCapture {
                personal: personal.clone(),
                catalog: catalog.clone(),
                accounts: vec![],
                current: Some(CurrentInventoryExpectation {
                    root_binding: [5; 32],
                    imports: imports.clone(),
                }),
            },
            preview: RecoveryPreview {
                personal,
                catalog,
                accounts: vec![],
                content_digest: [6; 32],
                recipient_commitment: plan.context_commitment(),
                known_uncovered: vec![],
                current: Some(CurrentInventorySummary {
                    root_binding: [5; 32],
                    imports,
                    known_uncovered_imports: uncovered,
                }),
            },
            plan,
        };
        let mut encoded = expectation.encode().unwrap();
        assert!(encoded.len() > 256 * 1024);
        let opened = FullWalletExchangeExpectation::decode(&encoded).unwrap();
        assert!(opened.preview() == expectation.preview());
        encoded.push(0);
        assert!(FullWalletExchangeExpectation::decode(&encoded).is_err());
        assert!(matches!(
            FullWalletExchangeExpectation::decode(&vec![0; FULL_WALLET_EXPECTATION_MAX + 1]),
            Err(WalletError::Limit)
        ));
        // Copy expectations support enrolled alternatives through the same
        // codec; the exchange password-only opener keeps its narrower guard.
        let mut local_bytes =
            crate::native_hardware::HardwareDescriptor::test_fixture([8; 32], [9; 16], 10).encode();
        let key = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let at = local_bytes.len() - 64;
        local_bytes[at..]
            .copy_from_slice(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        let local = crate::native_hardware::HardwareDescriptor::decode(&local_bytes).unwrap();
        let hardware =
            crate::native_hardware::PackageHardwareDescriptor::reuse(&local, [3; 32], [10; 16])
                .unwrap();
        expectation.plan = PortablePlan::new(
            [3; 32],
            vec![
                MethodDescriptor::password([4; 16]).unwrap(),
                MethodDescriptor::Hardware(hardware),
            ],
        )
        .unwrap();
        expectation.preview.recipient_commitment = expectation.plan.context_commitment();
        let multi = FullWalletExchangeExpectation::decode(&expectation.encode().unwrap()).unwrap();
        assert_eq!(multi.plan.methods().count(), 2);
        assert!(multi.password_slot().is_err());
        expectation.preview.current.as_mut().unwrap().root_binding = [7; 32];
        assert!(expectation.encode().is_err());
    }

    #[test]
    fn continuation_key_is_package_and_destination_bound_without_source_writes() {
        let source = directory();
        let destination = directory();
        let original =
            SelectedRecordKey::from_persisted([1; 32], [2; 32], [3; 32], [4; 32], &source).unwrap();
        let key = original
            .portable_continuation([5; 32], &destination)
            .unwrap();
        let path = destination.join("original.plan");
        retain_exact(&key, &path, b"frozen private body and key", 128).unwrap();
        let reopened = original
            .portable_continuation([5; 32], &destination)
            .unwrap();
        assert_eq!(
            protected_read(&reopened, &path, 128).unwrap().as_slice(),
            b"frozen private body and key"
        );
        let wrong = original
            .portable_continuation([6; 32], &destination)
            .unwrap();
        assert!(protected_read(&wrong, &path, 128).is_err());
        assert!(
            key.seal(&path, RecordPurpose::Authority, b"forbidden", 128)
                .is_err()
        );
        assert!(key.portable_continuation([7; 32], &destination).is_err());
        assert_eq!(std::fs::read_dir(&source).unwrap().count(), 0);
        std::fs::remove_dir_all(source).unwrap();
        std::fs::remove_dir_all(destination).unwrap();
    }

    #[test]
    fn protected_continuation_retains_original_bytes_and_refuses_substitution() {
        let root = directory();
        let key =
            SelectedRecordKey::from_persisted([1; 32], [2; 32], [3; 32], [4; 32], &root).unwrap();
        let path = root.join("original.candidate");
        let original = b"immutable original protected candidate";
        retain_exact(&key, &path, original, 256).unwrap();
        let ciphertext = std::fs::read(&path).unwrap();
        // Re-entry after an interrupted caller has only this exact retained
        // candidate; neither a replacement nor an altered record can become it.
        retain_exact(&key, &path, original, 256).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), ciphertext);
        assert!(retain_exact(&key, &path, b"replacement", 256).is_err());
        assert_eq!(
            protected_read(&key, &path, 256).unwrap().as_slice(),
            original
        );
        assert!(protected_read(&key, &root.join("different.candidate"), 256).is_err());
        let mut corrupted = ciphertext;
        *corrupted.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &corrupted).unwrap();
        assert!(retain_exact(&key, &path, original, 256).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), corrupted);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn portable_destination_refuses_replaced_parent_and_nonprivate_file() {
        let root = directory();
        let parent = root.join("output");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let destination = FrozenDestination::capture(&parent.join("recovery.cec")).unwrap();
        std::fs::rename(&parent, root.join("retained-parent")).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        assert!(destination.recheck().is_err());
        let path = parent.join("recovery.cec");
        std::fs::write(&path, b"unrelated").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(files::exists(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"unrelated");
        std::fs::remove_dir_all(root).unwrap();
    }
}
