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
}
impl PortableRecoveryAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn package_id(&self) -> Id {
        self.operation.plan.package_id()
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

struct FrozenDestination {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl FrozenDestination {
    fn capture(path: &Path) -> Result<Self> {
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
    fn recheck(&self) -> Result<()> {
        let now = Self::capture(&self.path)?;
        require(now.device == self.device && now.inode == self.inode)
    }
}
struct FrozenOperation {
    plan: PortablePlan,
    generation: u64,
    source: Id,
    destination: FrozenDestination,
    body: Zeroizing<Vec<u8>>,
    key: Zeroizing<Id>,
    preview: RecoveryPreview,
    intended: IntendedCapture,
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
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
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
    fn decode(raw: &[u8]) -> Result<Self> {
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
    fn binding(&self) -> Result<Id> {
        let mut h = Sha256::new();
        h.update(b"CEC-S05-NATIVE-PORTABLE-EXACT-v1");
        h.update(self.encode()?.as_slice());
        Ok(h.finalize().into())
    }
    fn paths(&self) -> (PathBuf, PathBuf) {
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
    fn recheck(&self) -> Result<()> {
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

impl NativeWallet {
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
        let (pending, _) = operation.paths();
        retain_exact(&records, &pending, &operation.encode()?, PLAN_MAX)?;
        capture.recheck()?;
        self.portable_action(session, operation)
    }
    fn portable_action(
        &self,
        session: &Session,
        operation: FrozenOperation,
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
            Some(_) => custody.portable_import_record_key()?,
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
        require(operation.intended.current.is_some() == helpers.is_some())?;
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
        self.portable_action(session, operation)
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
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        require(
            custody.generation() == self.configuration_generation
                && custody.generation() == action.operation.generation,
        )?;
        require(action.operation.intended.current.is_some() == helpers.is_some())?;
        let capture = capture_source(
            &custody,
            borrow_credential(&current),
            request,
            action.operation.plan.context_commitment(),
            checker,
            helpers,
        )?;
        require(
            capture.source_binding() == action.operation.source
                && action.operation.binding()? == action.binding,
        )?;
        action.operation.destination.recheck()?;
        capture.recheck()?;
        let records = capture
            .record_key()
            .portable_continuation(
                action.operation.plan.package_id(),
                action
                    .operation
                    .destination
                    .path
                    .parent()
                    .ok_or(WalletError::Permissions)?,
            )
            .map_err(refused)?;
        let (pending, retained) = action.operation.paths();
        require(
            protected_read(&records, &pending, PLAN_MAX)?.as_slice()
                == action.operation.encode()?.as_slice(),
        )?;
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&grant, LocalAction::RecoveryExport, &action.binding)
            .map_err(refused)?;
        let candidate = if files::exists(&retained)? {
            let raw = protected_read(&records, &retained, CANDIDATE_MAX)?;
            let mut r = Reader(&raw);
            require(r.take(8)? == b"CECS05C1" && r.id()? == action.binding)?;
            let candidate = PortableCandidate::from_retained(
                &action.operation.plan,
                r.bytes(crate::wallet_recovery_package::MAX_CIPHERTEXT)?,
            )?;
            require(r.0.is_empty())?;
            candidate
        } else {
            // A missing saved candidate after any destination publication is an
            // uncertain outcome, never permission to generate replacement bytes.
            require(!files::exists(&action.operation.destination.path)?)?;
            let attempted = pending.with_extension("seal-attempt");
            // A prior encryption may have consumed this key/nonce even when
            // its caller lost the candidate. Never repeat it with new AAD.
            require(!files::exists(&attempted)?)?;
            let check = || {
                hardware::admitted_check(&self.hardware_cancelled, deadline).map_err(refused)?;
                self.authority.check_session(session).map_err(refused)
            };
            check()?;
            let materials = acquire(&action.operation.plan, deadline, &check)?;
            check()?;
            let prepared = PortableCandidate::prepare_methods(&action.operation.plan, materials)?;
            // Consume every method while the original action is live. Below
            // this final check only bounded, already-admitted ciphertext work
            // remains; expiry/Lock cannot admit another provider result.
            check()?;
            let mut marker = b"CECS05S1".to_vec();
            marker.extend(action.binding);
            retain_exact(&records, &attempted, &marker, 40)?;
            let candidate = PortableCandidate::seal_prepared(
                &action.operation.plan,
                &action.operation.body,
                prepared,
                Zeroizing::new(*action.operation.key),
            )?;
            let mut raw = Zeroizing::new(b"CECS05C1".to_vec());
            raw.extend(action.binding);
            append(&mut raw, candidate.as_bytes())?;
            retain_exact(&records, &retained, &raw, CANDIDATE_MAX)?;
            candidate
        };
        // No provider output or new interactive authority is admitted below.
        capture.recheck()?;
        action.operation.destination.recheck()?;
        candidate.publish_saved(&action.operation.destination.path)?;
        capture.recheck()?;
        Ok(Sha256::digest(candidate.as_bytes()).into())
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
