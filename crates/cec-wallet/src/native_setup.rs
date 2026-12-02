//! Small native onboarding composition. Setup records contain references and
//! advice, never roots, passwords, live grants or financial authority. Owners
//! still decide protection, import, saved-copy verification and currentness.
use crate::native_network::{AccountRoute, DraftMutation, NativeNetwork, NetworkConfiguration};
use crate::native_receiving::{OriginalSetup, PolicyValidity, ReceivingDetails};
use crate::native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore};
use crate::native_session::{
    CopyRecords, CopyRecordsView, ExchangeCheckers, ExchangeImportAction, ExchangeResult,
    NativeOpening, NativeSecretSink, NativeWallet, ObservationState, Session,
};
use crate::paired_exchange::{ExchangeKind, PairingRequest};
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::protected_setup::{Credential, ProtectedSetup, Protection};
use crate::wallet_accounts::{AccountBinding, AccountContext};
use crate::wallet_recovery_package::{
    OfflineChecker, files,
    portable::{MethodMaterial, random_package_id},
};
use crate::{Result, WalletError, pndr_owner_setup as setup};
#[cfg(feature = "pndr-local-network-candidate")]
use crate::{
    installed_setup::INSTALLED_PASSWORD_SLOT,
    native_session::{LocalProtection, MethodChangeError, MethodKind, MethodPreview},
    protected_setup::MethodChange,
};
use cec_core::Id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const MAX: usize = 16 * 1024;
const MAX_REVISIONS: u32 = 64;
// Authority envelopes authenticate the writer's exact bound, not merely a
// caller's larger read allowance. This is the original receiving writer's cap.
const RECEIVE_BUNDLE_MAX: usize = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64;
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
#[cfg(feature = "pndr-local-network-candidate")]
fn installed_password(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: INSTALLED_PASSWORD_SLOT,
        password,
    }
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value).map_err(refused)?;
    require(raw.len() <= MAX)?;
    Ok(raw)
}
fn path_check(path: &Path) -> Result<()> {
    require(
        path.is_absolute()
            && path.as_os_str().as_encoded_bytes().len() <= 4096
            && !path.components().any(|p| {
                matches!(
                    p,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            }),
    )?;
    let parent = path.parent().ok_or(WalletError::Permissions)?;
    setup::private_directory(parent)?;
    require(fs::canonicalize(parent).map_err(refused)? == parent)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionChoice {
    Unprotected,
    Password { slot: [u8; 16] },
    Passkey { slot: [u8; 16] },
    SecurityKey { slot: [u8; 16] },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    Create,
    Restore,
    AddViewing,
    AddSpending,
    AddFullWallet,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    network: Id,
    configuration: Id,
    profile: Id,
    genesis: Id,
}
impl From<AccountContext> for Context {
    fn from(c: AccountContext) -> Self {
        Self {
            network: c.network,
            configuration: c.configuration,
            profile: c.profile,
            genesis: c.genesis,
        }
    }
}
impl Context {
    fn validate(&self) -> Result<()> {
        require(![self.network, self.configuration, self.profile, self.genesis].contains(&[0; 32]))
    }
}
/// Actual adapter choices. Unsupported factors are absent rather than silently
/// substituted; acquiring a real platform factor still needs its owning adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupMethod {
    Unprotected,
    Password,
    Passkey,
    SecurityKey,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupCapabilities {
    pub create_methods: &'static [SetupMethod],
    pub restore_methods: &'static [SetupMethod],
    pub add_methods: &'static [SetupMethod],
    pub add_roles: &'static [Purpose],
}
pub fn capabilities() -> SetupCapabilities {
    SetupCapabilities {
        create_methods: &[
            SetupMethod::Unprotected,
            SetupMethod::Password,
            SetupMethod::Passkey,
            SetupMethod::SecurityKey,
        ],
        restore_methods: &[SetupMethod::Password],
        add_methods: &[SetupMethod::Password],
        add_roles: &[
            Purpose::AddViewing,
            Purpose::AddSpending,
            Purpose::AddFullWallet,
        ],
    }
}
/// Private native intent. Debug is deliberately redacted. The pre-custody
/// locator is bounded nonsecret intent, never an authenticated wallet claim.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupIntent {
    version: u8,
    id: Id,
    vault: Id,
    purpose: Purpose,
    destination: PathBuf,
    protection: ProtectionChoice,
    allocation: Option<Id>,
    namespace: Option<Id>,
    label: Option<Id>,
    #[serde(skip)]
    create_label: Option<String>,
    context: Option<Context>,
    operation: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installation: Option<Id>,
}
impl std::fmt::Debug for SetupIntent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupIntent([REDACTED])")
    }
}
impl SetupIntent {
    pub fn create(
        id: Id,
        vault: Id,
        allocation: Id,
        namespace: Id,
        destination: &Path,
        label: &str,
        protection: ProtectionChoice,
    ) -> Result<Self> {
        require(allocation != [0; 32] && namespace != [0; 32] && label.len() <= 256)?;
        let v = Self {
            version: 1,
            id,
            vault,
            purpose: Purpose::Create,
            destination: destination.into(),
            protection,
            allocation: Some(allocation),
            namespace: Some(namespace),
            label: Some(hash(label.as_bytes())),
            create_label: Some(label.into()),
            context: None,
            operation: None,
            installation: None,
        };
        v.validate()?;
        Ok(v)
    }
    pub fn restore(
        id: Id,
        vault: Id,
        operation: Id,
        destination: &Path,
        context: AccountContext,
        protection: ProtectionChoice,
    ) -> Result<Self> {
        require(matches!(protection, ProtectionChoice::Password { .. }))?;
        let v = Self {
            version: 1,
            id,
            vault,
            purpose: Purpose::Restore,
            destination: destination.into(),
            protection,
            allocation: None,
            namespace: None,
            label: None,
            create_label: None,
            context: Some(context.into()),
            operation: Some(operation),
            installation: None,
        };
        v.validate()?;
        Ok(v)
    }
    pub fn add(
        id: Id,
        vault: Id,
        destination: &Path,
        context: AccountContext,
        kind: ExchangeKind,
        protection: ProtectionChoice,
    ) -> Result<Self> {
        require(matches!(protection, ProtectionChoice::Password { .. }))?;
        let purpose = match kind {
            ExchangeKind::SelectedViewing => Purpose::AddViewing,
            ExchangeKind::SelectedSpending => Purpose::AddSpending,
            ExchangeKind::FullWallet => Purpose::AddFullWallet,
        };
        let v = Self {
            version: 1,
            id,
            vault,
            purpose,
            destination: destination.into(),
            protection,
            allocation: None,
            namespace: None,
            label: None,
            create_label: None,
            context: Some(context.into()),
            operation: None,
            installation: None,
        };
        v.validate()?;
        Ok(v)
    }
    fn validate(&self) -> Result<()> {
        require(self.version == 1 && self.id != [0; 32] && self.vault != [0; 32])?;
        path_check(&self.destination)?;
        if let Some(c) = &self.context {
            c.validate()?;
        }
        if let Some(installation) = self.installation {
            require(
                installation != [0; 32]
                    && self.purpose == Purpose::Create
                    && self.context.is_some()
                    && matches!(self.protection, ProtectionChoice::Password { .. }),
            )?;
        }
        require(
            self.purpose == Purpose::Create
                || matches!(self.protection, ProtectionChoice::Password { .. }),
        )?;
        require(match self.purpose {
            Purpose::Create => {
                self.allocation.is_some()
                    && self.namespace.is_some()
                    && self.label.is_some()
                    && self.operation.is_none()
                    && self.context.is_some() == self.installation.is_some()
            }
            Purpose::Restore => {
                self.context.is_some()
                    && self.operation.is_some_and(|v| v != [0; 32])
                    && self.allocation.is_none()
            }
            _ => self.context.is_some() && self.allocation.is_none(),
        })
    }
    fn digest(&self) -> Result<Id> {
        Ok(hash(&encode(self)?))
    }
    pub fn setup_id(&self) -> Id {
        self.id
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    ContextPending,
    Custody,
    Initialized,
    Enrolled,
    ProtectionChecked,
    Receiving,
    InactiveRestore,
    InactiveImport,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupAdvice {
    Unknown,
    Postponed,
    Saved,
    Verified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextAction {
    PrepareReceiving,
    ReviewInactiveDependencies,
}
/// Safe cached host output; it never includes private paths, root fingerprints,
/// trust records, raw packages, labels or a financial-ready flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupProgress {
    pub purpose: Purpose,
    pub stage: Stage,
    pub context_pending: bool,
    pub initial_allocated: bool,
    pub paused: bool,
    pub pending_original: bool,
    pub backup: BackupAdvice,
    pub next: Option<NextAction>,
    pub refresh_unavailable: bool,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    intent: Id,
    revision: u32,
    parent: Option<Id>,
    stage: Stage,
    paused: bool,
    context: Option<Context>,
    request: Option<Id>,
    allocation: Option<Id>,
    owner: Option<Id>,
    selected: Option<Id>,
    pairing: Option<Id>,
    result: Option<Id>,
    receipt: Option<Id>,
    pending: bool,
}
impl Record {
    fn initial(intent: Id) -> Self {
        Self {
            version: 1,
            intent,
            revision: 0,
            parent: None,
            stage: Stage::Custody,
            paused: false,
            context: None,
            request: None,
            allocation: None,
            owner: None,
            selected: None,
            pairing: None,
            result: None,
            receipt: None,
            pending: false,
        }
    }
}
/// This endpoint revokes only this setup interaction. It never resumes a
/// financial actor or reverses a durable owning effect.
#[derive(Clone)]
pub struct SetupLifecycle(Arc<Mutex<bool>>);
impl SetupLifecycle {
    pub fn lock(&self) {
        if let Ok(mut locked) = self.0.lock() {
            *locked = true;
        }
    }
    fn check(&self) -> Result<()> {
        require(!*self.0.lock().map_err(refused)?)
    }
    fn publish<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let locked = self.0.lock().map_err(refused)?;
        require(!*locked)?;
        work()
    }
}
enum Access {
    Native(
        Arc<crate::interactive_authority::InteractiveAuthority>,
        Session,
    ),
    Restore(crate::native_restore_staging::RestoreLifecycle),
    Unavailable,
}
impl Access {
    fn check(&self) -> Result<()> {
        match self {
            Self::Native(authority, session) => authority.check_session(session).map_err(refused),
            Self::Restore(life) => life.check(),
            Self::Unavailable => Err(WalletError::RecoveryGuarded),
        }
    }
    fn publish<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        match self {
            Self::Native(authority, session) => authority
                .publish_session_cached(session, work)
                .map_err(refused)?,
            Self::Restore(life) => life.publish(work)?,
            Self::Unavailable => Err(WalletError::RecoveryGuarded),
        }
    }
}
pub struct NativeSetup {
    intent: SetupIntent,
    locator: PathBuf,
    record: Option<Record>,
    key: Option<SelectedRecordKey>,
    life: SetupLifecycle,
    current: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    backup: BackupAdvice,
    unavailable: bool,
    access: Option<Access>,
}

/// Opened local owners for the original Derived account. No service or wallet
/// runtime is started. The caller must retain the registered opening lifecycle.
pub struct CreatedWallet {
    pub wallet: NativeWallet,
    pub session: Session,
    pub network: NativeNetwork,
    pub account: AccountRoute,
    pub copies: CopyRecords,
    pub recovered_draft: Option<DraftMutation>,
}
impl std::fmt::Debug for NativeSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeSetup([REDACTED])")
    }
}
#[cfg(feature = "local-fault-tests")]
static FAIL_CREATE: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "local-fault-tests")]
pub fn fail_after_next_create() {
    FAIL_CREATE.store(true, Ordering::SeqCst);
}
impl NativeSetup {
    /// Record one password Create against an independently selected context.
    /// This is an inert intent until the caller explicitly creates the root.
    pub fn begin_password_create(
        locator: &Path,
        destination: &Path,
        label: &str,
        slot: [u8; 16],
        context: AccountContext,
        installation: Id,
    ) -> Result<Self> {
        require(slot != [0; 16] && installation != [0; 32])?;
        let mut intent = SetupIntent::create(
            random_package_id()?,
            random_package_id()?,
            random_package_id()?,
            random_package_id()?,
            destination,
            label,
            ProtectionChoice::Password { slot },
        )?;
        intent.context = Some(context.into());
        intent.installation = Some(installation);
        ProtectedSetup::preflight_create(destination, intent.vault)?;
        Self::begin(locator, intent)
    }

    /// Re-select only the password Create for this installation and full
    /// operating context. Authentication of the retained root is separate.
    pub fn open_password_create(
        locator: &Path,
        destination: &Path,
        slot: [u8; 16],
        context: AccountContext,
        installation: Id,
    ) -> Result<Self> {
        let opened = Self::open(locator)?;
        require(
            opened.intent.purpose == Purpose::Create
                && opened.intent.destination == destination
                && opened.intent.protection == ProtectionChoice::Password { slot }
                && opened.intent.context == Some(context.into())
                && opened.intent.installation == Some(installation),
        )?;
        Ok(opened)
    }

    /// Stable native request/backend identities for this context-bound Create.
    /// The installed network supplies the actual binding and operating tuple.
    pub fn created_route_ids(&self) -> Result<([u8; 16], Id)> {
        self.life.check()?;
        require(self.intent.purpose == Purpose::Create && self.intent.installation.is_some())?;
        let id = |domain: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(domain);
            hash.update(self.intent.id);
            <Id>::from(hash.finalize())
        };
        Ok((
            id(b"CEC-NATIVE-PASSWORD-CREATE-COMMAND-v1")[..16]
                .try_into()
                .map_err(refused)?,
            id(b"CEC-NATIVE-PASSWORD-CREATE-BACKEND-v1"),
        ))
    }
    fn check_created_route(
        &self,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
    ) -> Result<()> {
        let (command, backend) = self.created_route_ids()?;
        require(
            self.intent.context == Some(binding.context.into())
                && request.directory == self.intent.destination.join("account")
                && request.command_id == command
                && request.transport == crate::pndr_recovery_kit::TransportMode::Off
                && binding.backend.opaque_id == backend
                && binding.backend.version == 1
                && binding.backend.configuration == binding.context.configuration
                && binding.backend.genesis == binding.context.genesis
                && binding.backend.profile == binding.context.profile,
        )
    }

    pub fn begin(locator: &Path, intent: SetupIntent) -> Result<Self> {
        path_check(locator)?;
        intent.validate()?;
        files::publish_new(locator, &encode(&intent)?)?;
        let mut opened = Self::open(locator)?;
        opened.intent.create_label = intent.create_label;
        Ok(opened)
    }
    pub fn open(locator: &Path) -> Result<Self> {
        path_check(locator)?;
        let raw = files::read(locator, MAX)?;
        let intent: SetupIntent = serde_json::from_slice(&raw).map_err(refused)?;
        intent.validate()?;
        require(encode(&intent)?.as_slice() == raw.as_slice())?;
        Ok(Self {
            intent,
            locator: locator.into(),
            record: None,
            key: None,
            life: SetupLifecycle(Arc::new(Mutex::new(false))),
            current: None,
            backup: BackupAdvice::Unknown,
            unavailable: false,
            access: None,
        })
    }
    pub fn resupply_creation_label(&mut self, label: &str) -> Result<()> {
        self.life.check()?;
        require(
            self.intent.purpose == Purpose::Create
                && label.len() <= 256
                && self.intent.label == Some(hash(label.as_bytes())),
        )?;
        self.intent.create_label = Some(label.into());
        Ok(())
    }
    pub fn intent(&self) -> &SetupIntent {
        &self.intent
    }
    pub fn lifecycle_handle(&self) -> SetupLifecycle {
        self.life.clone()
    }
    fn active(&self) -> Result<()> {
        self.life.check()?;
        require(self.current.as_ref().is_none_or(|c| c()))?;
        if let Some(access) = &self.access {
            access.check()?;
        }
        Ok(())
    }
    fn advancing(&self) -> Result<()> {
        self.active()?;
        require(!self.record.as_ref().is_some_and(|r| r.paused))
    }
    fn attempted(&self) -> PathBuf {
        self.locator.with_extension("setup-attempted-v1")
    }
    /// An absent marker is an inert intent only. Existing root custody or
    /// malformed marker bytes still refuse a new attempt at the owning gate.
    pub fn create_attempted(&self) -> Result<bool> {
        self.life.check()?;
        require(self.intent.purpose == Purpose::Create)?;
        let marker = self.attempted();
        if !files::exists(&marker)? {
            return Ok(false);
        }
        require(files::read(&marker, 32)?.as_slice() == self.intent.digest()?)?;
        Ok(true)
    }
    fn mark_attempted(&self) -> Result<()> {
        files::publish_new(&self.attempted(), &self.intent.digest()?)
    }
    fn record_path(&self, key: &SelectedRecordKey, revision: u32) -> PathBuf {
        key.root().join(format!(
            ".setup-v1-{}-{revision:02}",
            hex::encode(self.intent.id)
        ))
    }
    fn selected_path(&self, key: &SelectedRecordKey, revision: u32) -> PathBuf {
        key.root().join(format!(
            ".setup-v1-{}-{revision:02}.selected",
            hex::encode(self.intent.id)
        ))
    }
    fn lease(&self, key: &SelectedRecordKey, initial: bool) -> Result<File> {
        let path = key.root().join(".setup-v1.lock");
        let exists = files::exists(&path)?;
        if !exists {
            require(initial)?;
            // A missing stable lock is never recreated over any retained setup
            // history, including a detectable gap at revision zero.
            for entry in fs::read_dir(key.root()).map_err(refused)? {
                let entry = entry.map_err(refused)?;
                require(
                    !entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(b".setup-v1-"),
                )?;
            }
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(!exists)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(refused)?;
        let md = f.metadata().map_err(refused)?;
        require(
            md.is_file()
                && md.uid() == unsafe { libc::geteuid() }
                && md.mode() & 0o7777 == 0o600
                && md.nlink() == 1,
        )?;
        let named = fs::symlink_metadata(&path).map_err(refused)?;
        require(named.dev() == md.dev() && named.ino() == md.ino())?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(WalletError::Busy);
        }
        Ok(f)
    }
    fn read_record(&self, key: &SelectedRecordKey, revision: u32) -> Result<Record> {
        let path = self.record_path(key, revision);
        let cipher = files::read(&path, MAX + OVERHEAD)?;
        let raw = key
            .open(&path, RecordPurpose::Setup, &cipher, MAX)
            .map_err(refused)?;
        let record: Record = serde_json::from_slice(&raw).map_err(refused)?;
        require(
            record.version == 1
                && record.intent == self.intent.digest()?
                && record.revision == revision
                && encode(&record)?.as_slice() == raw.as_slice(),
        )?;
        Ok(record)
    }
    fn read_history(
        &self,
        key: &SelectedRecordKey,
        reconcile_references: bool,
    ) -> Result<Option<Record>> {
        let mut previous: Option<Record> = None;
        let mut ended = false;
        for revision in 0..MAX_REVISIONS {
            let path = self.record_path(key, revision);
            let selected = self.selected_path(key, revision);
            if !files::exists(&path)? {
                require(!files::exists(&selected)?)?;
                ended = true;
                continue;
            }
            require(!ended)?;
            let record = self.read_record(key, revision)?;
            require(
                record.parent
                    == previous
                        .as_ref()
                        .map(|r| hash(&encode(r).expect("bounded record"))),
            )?;
            // A durable candidate is a reference-only continuation. Reconcile
            // its exact bytes; owning effects are queried by their real owner.
            let digest = hash(&encode(&record)?);
            if files::exists(&selected)? {
                require(files::read(&selected, 32)?.as_slice() == digest)?;
            } else {
                require(reconcile_references)?;
                files::publish_new(&selected, &digest)?;
            }
            previous = Some(record);
        }
        Ok(previous)
    }

    fn acquire(&mut self, key: SelectedRecordKey, allow_initial: bool) -> Result<()> {
        self.life.check()?;
        let _lease = self.lease(&key, allow_initial)?;
        let mut previous = self.read_history(&key, true)?;
        if previous.is_none() {
            require(allow_initial)?;
            let record = Record::initial(self.intent.digest()?);
            self.write_candidate(&key, &record)?;
            previous = Some(record);
        }
        self.record = previous;
        self.key = Some(key);
        self.unavailable = false;
        Ok(())
    }
    fn write_candidate(&self, key: &SelectedRecordKey, record: &Record) -> Result<()> {
        let path = self.record_path(key, record.revision);
        let raw = encode(record)?;
        if files::exists(&path)? {
            require(encode(&self.read_record(key, record.revision)?)? == raw)?;
        } else {
            let cipher = key
                .seal(&path, RecordPurpose::Setup, &raw, MAX)
                .map_err(refused)?;
            files::publish_new(&path, &cipher)?;
        }
        let selected = self.selected_path(key, record.revision);
        let digest = hash(&raw);
        if files::exists(&selected)? {
            require(files::read(&selected, 32)?.as_slice() == digest)?;
        } else {
            files::publish_new(&selected, &digest)?;
        }
        Ok(())
    }
    fn update(&mut self, mut next: Record) -> Result<()> {
        self.active()?;
        let key = self.key.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let _lease = self.lease(key, false)?;
        let previous = self.record.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        require(self.read_record(key, previous.revision)? == *previous)?;
        if next == *previous {
            return Ok(());
        }
        next.parent = Some(hash(&encode(previous)?));
        next.revision = previous.revision.checked_add(1).ok_or(WalletError::Limit)?;
        require(next.revision < MAX_REVISIONS)?;
        self.write_candidate(key, &next)?;
        self.record = Some(next);
        Ok(())
    }
    fn exact_custody(&self, custody: &ProtectedSetup) -> Result<()> {
        let key = custody.exchange_record_key()?;
        require(key.root() == self.intent.destination && key.vault_id() == self.intent.vault)
    }
    fn check_context(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        authenticated_owner: Id,
    ) -> Result<()> {
        let r = self.state()?;
        require(
            r.context == Some(AccountContext::from_setup(env).into())
                && r.owner == Some(authenticated_owner)
                && r.request
                    == Some(hash(&setup::protected_request_bytes_for_owner(
                        request,
                        env,
                        authenticated_owner,
                    )?))
                && request.directory == self.intent.destination.join("account"),
        )
    }
    fn state(&self) -> Result<Record> {
        self.record.clone().ok_or(WalletError::RecoveryGuarded)
    }
    fn exact_native(&mut self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        self.life.check()?;
        require(
            wallet.directory == self.intent.destination && wallet.vault_id == self.intent.vault,
        )?;
        wallet.authority.check_session(session).map_err(refused)?;
        // A genuine same-original native opening may legitimately supersede a
        // prior custody cut (e.g. S03 initializes copy records). Authenticate
        // that CURRENT before replacing the earlier configuration pin.
        self.current = None;
        self.access = Some(Access::Native(wallet.authority.clone(), session.clone()));
        self.advancing()
    }
    /// Authenticate actual destination custody before loading private setup
    /// references. A missing record under an initialized anchor refuses.
    pub fn acquire_custody(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
    ) -> Result<()> {
        self.life.check()?;
        require(credential_matches(self.intent.protection, &current))?;
        require(
            custody.is_protected()?
                != matches!(self.intent.protection, ProtectionChoice::Unprotected),
        )?;
        let digest = self.intent.digest()?;
        let key = custody.exchange_record_key()?;
        require(key.root() == self.intent.destination && key.vault_id() == self.intent.vault)?;
        let anchor = custody.onboarding_anchor()?;
        require(anchor.is_none_or(|v| v == digest))?;
        self.acquire(key, anchor.is_none())?;
        custody.anchor_onboarding(&current, digest)?;
        self.current = Some(custody.configuration_check()?);
        self.access = None;
        self.active()
    }
    /// Reconcile and authenticate only the already attempted original. This
    /// entry point holds no protection material capable of creating custody.
    pub fn open_created_root(&mut self, current: Credential<'_>) -> Result<ProtectedSetup> {
        self.active()?;
        require(self.create_attempted()? && credential_matches(self.intent.protection, &current))?;
        let custody = ProtectedSetup::open_onboarding(
            &self.intent.destination,
            self.intent.vault,
            borrow(&current),
            self.intent.digest()?,
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        self.acquire_created_root(custody, current)
    }

    /// Reconcile only an authenticated, already approved local Catalog
    /// enrollment candidate. The locked host supplies a fresh password and a
    /// native review. Provider enrollment stays pending for the original.
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub fn resume_created_catalog_custody(
        &self,
        installed: &crate::installed_setup::InstalledSetup,
        current: Credential<'_>,
        approve: impl FnOnce(crate::native_catalog::SourceEnrollmentCustodyReview) -> Result<()>,
    ) -> Result<()> {
        require(
            installed.supports_financial_recovery()
                && installed.owner_directory() == self.intent.destination,
        )?;
        self.resume_created_catalog_custody_inner(
            installed.selection_digest(),
            AccountContext::from_setup(&installed.environment()),
            current,
            approve,
        )
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    fn resume_created_catalog_custody_inner(
        &self,
        installation: Id,
        context: AccountContext,
        current: Credential<'_>,
        approve: impl FnOnce(crate::native_catalog::SourceEnrollmentCustodyReview) -> Result<()>,
    ) -> Result<()> {
        self.active()?;
        require(
            self.create_attempted()?
                && self.intent.context == Some(context.into())
                && self.intent.installation == Some(installation)
                && self.intent.protection
                    == ProtectionChoice::Password {
                        slot: INSTALLED_PASSWORD_SLOT,
                    }
                && credential_matches(self.intent.protection, &current),
        )?;
        let mut custody = ProtectedSetup::open_catalog_resume(
            &self.intent.destination,
            self.intent.vault,
            borrow(&current),
        )?;
        self.exact_custody(&custody)?;
        custody.check_onboarding_create(
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        require(custody.onboarding_anchor()? == Some(self.intent.digest()?))?;
        let key = custody.exchange_record_key()?;
        let _lease = self.lease(&key, false)?;
        let record = self
            .read_history(&key, false)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            record.stage == Stage::Receiving
                && record.context == self.intent.context
                && record.owner == Some(custody.public_owner()?)
                && record.allocation.is_some()
                && !record.pending
                && !record.paused,
        )?;
        crate::native_catalog::NativeCatalog::resume_source_enrollment_candidate(
            &mut custody,
            &self.intent.destination,
            context.network,
            &current,
            |review| {
                self.life.check()?;
                approve(review)?;
                self.life.check()
            },
        )
    }
    pub fn create_root(
        &mut self,
        protection: Protection<'_>,
        current: Credential<'_>,
    ) -> Result<ProtectedSetup> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Create)?;
        require(
            protection_matches(self.intent.protection, &protection)
                && credential_matches(self.intent.protection, &current),
        )?;
        if self.create_attempted()? {
            return self.open_created_root(current);
        }
        {
            require(
                self.intent
                    .create_label
                    .as_ref()
                    .is_some_and(|label| self.intent.label == Some(hash(label.as_bytes()))),
            )?;
            // A refused preexisting target cannot manufacture authority to
            // adopt it on the next call. Factor registration prefixes retain
            // their existing owning preflight instead of requiring absence.
            if fs::symlink_metadata(&self.intent.destination).is_ok() {
                match &protection {
                    Protection::Hardware {
                        enrollment,
                        operation_id,
                        ..
                    } => {
                        let saved = ProtectedSetup::preflight_registered_hardware_create(
                            &self.intent.destination,
                            self.intent.vault,
                            enrollment.descriptor().slot_id(),
                            *operation_id,
                        )?;
                        require(&saved == enrollment.descriptor())?;
                    }
                    Protection::Passkey {
                        enrollment,
                        operation_id,
                        ..
                    } => {
                        let saved = ProtectedSetup::preflight_registered_passkey_create(
                            &self.intent.destination,
                            self.intent.vault,
                            enrollment.descriptor().slot_id(),
                            *operation_id,
                        )?;
                        require(&saved == enrollment.descriptor())?;
                    }
                    _ => ProtectedSetup::preflight_create(
                        &self.intent.destination,
                        self.intent.vault,
                    )?,
                }
            } else {
                ProtectedSetup::preflight_create(&self.intent.destination, self.intent.vault)?;
            }
        }
        self.mark_attempted()?;
        let custody = ProtectedSetup::create(
            &self.intent.destination,
            self.intent.vault,
            protection,
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent
                .create_label
                .as_deref()
                .ok_or(WalletError::RecoveryGuarded)?,
        )?;
        self.acquire_created_root(custody, current)
    }
    fn acquire_created_root(
        &mut self,
        mut custody: ProtectedSetup,
        current: Credential<'_>,
    ) -> Result<ProtectedSetup> {
        self.exact_custody(&custody)?;
        custody.check_onboarding_create(
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        #[cfg(feature = "local-fault-tests")]
        if FAIL_CREATE.swap(false, Ordering::SeqCst) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.acquire_custody(&mut custody, current)?;
        Ok(custody)
    }
    pub fn public_owner(&self, custody: &ProtectedSetup) -> Result<Id> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Create)?;
        let key = custody.exchange_record_key()?;
        require(key.root() == self.intent.destination && key.vault_id() == self.intent.vault)?;
        self.exact_custody(custody)?;
        custody.check_onboarding_create(
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        custody.public_owner()
    }
    pub fn allocate_initial(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
    ) -> Result<cec_wallet_catalog::Receipt> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Create)?;
        self.exact_custody(custody)?;
        custody.check_onboarding_create(
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        let mut record = self.state()?;
        if record.allocation.is_none() && !record.pending {
            record.pending = true;
            self.update(record.clone())?;
        }
        let receipt = custody.allocate_initial_catalog(current)?;
        self.current = Some(custody.configuration_check()?);
        self.access = None;
        let digest = hash(&serde_json::to_vec(&receipt).map_err(refused)?);
        let owner = custody.public_owner()?;
        if let Some(original) = record.allocation {
            require(original == digest && record.owner == Some(owner))?;
            self.active()?;
        } else {
            // Refresh the revision after persisting the attempted allocation.
            record = self.state()?;
            record.allocation = Some(digest);
            record.owner = Some(owner);
            record.pending = false;
            self.update(record)?;
        }
        Ok(receipt)
    }
    pub fn initialize(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<crate::protected_setup::Status> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Create)?;
        self.exact_custody(custody)?;
        custody.check_onboarding_create(
            self.intent.allocation.unwrap(),
            self.intent.namespace.unwrap(),
            self.intent.label.unwrap(),
        )?;
        self.bind_context(binding, request, env, custody.public_owner()?)?;
        self.allocate_initial(custody, borrow(&current))?;
        let mut pending = self.state()?;
        pending.pending = true;
        self.update(pending)?;
        let status = custody.initialize(current, binding, request, env)?;
        self.current = Some(custody.configuration_check()?);
        let mut r = self.state()?;
        if matches!(
            r.stage,
            Stage::ContextPending | Stage::Custody | Stage::Initialized
        ) {
            r.stage = Stage::Initialized;
        }
        r.selected = Some(status.selected_head);
        r.pending = false;
        self.update(r)?;
        Ok(status)
    }
    fn bind_context(
        &mut self,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        authenticated_owner: Id,
    ) -> Result<()> {
        require(
            binding.context == AccountContext::from_setup(env)
                && request.directory == self.intent.destination.join("account"),
        )?;
        let context: Context = binding.context.into();
        context.validate()?;
        if self.intent.context.is_some() {
            self.check_created_route(binding, request)?;
        }
        let request_hash = hash(&setup::protected_request_bytes_for_owner(
            request,
            env,
            authenticated_owner,
        )?);
        let mut r = self.state()?;
        require(
            r.context.as_ref().is_none_or(|old| *old == context)
                && r.request.is_none_or(|old| old == request_hash),
        )?;
        r.context = Some(context);
        r.request = Some(request_hash);
        r.pending = true;
        self.update(r)
    }
    pub fn enroll(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<()> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Create)?;
        self.exact_custody(custody)?;
        self.bind_context(binding, request, env, custody.public_owner()?)?;
        drop(custody.enroll(current, binding, request, env)?);
        self.current = Some(custody.configuration_check()?);
        let mut r = self.state()?;
        if matches!(
            r.stage,
            Stage::ContextPending | Stage::Custody | Stage::Initialized | Stage::Enrolled
        ) {
            r.stage = Stage::Enrolled;
        }
        r.pending = false;
        self.update(r)
    }
    pub fn advance_create(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SetupProgress> {
        self.life.check()?;
        require(self.intent.purpose == Purpose::Create)?;
        if self.state()?.paused {
            return self.progress();
        }
        match self.state()?.stage {
            Stage::Custody | Stage::ContextPending => {
                self.initialize(custody, current, binding, request, env)?;
            }
            Stage::Initialized => self.enroll(custody, current, binding, request, env)?,
            _ => {
                self.exact_custody(custody)?;
                self.check_context(request, env, custody.public_owner()?)?;
                self.active()?;
            }
        }
        self.progress()
    }

    /// The desktop registers this exact opening before acquiring a credential.
    pub fn begin_created_wallet_opening(&self) -> Result<NativeOpening> {
        require(self.create_attempted()? && self.intent.context.is_some())?;
        NativeWallet::begin_open(&self.intent.destination, self.intent.vault)
    }

    /// Attach the genuinely enrolled Derived owner and the installed wallet
    /// views. Only the optional installation-local view/copy owners initialize
    /// on their first open. No provider, signer or operation actor is started.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_created_wallet(
        &mut self,
        opening: NativeOpening,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        configuration: NetworkConfiguration,
    ) -> Result<CreatedWallet> {
        opening.check_target(&self.intent.destination, self.intent.vault)?;
        self.check_created_route(binding, request)?;
        require(
            binding.context == AccountContext::from_setup(env)
                && binding.context == configuration.default_context(),
        )?;
        let mut custody = self.open_created_root(borrow(&current))?;
        let record = self.state()?;
        require(
            !record.paused
                && !record.pending
                && record.allocation.is_some()
                && matches!(
                    record.stage,
                    Stage::Enrolled | Stage::ProtectionChecked | Stage::Receiving
                ),
        )?;
        self.check_context(request, env, custody.public_owner()?)?;
        // Install the two local views before issuing the wallet's CURRENT-bound
        // session. Their first initialization changes protected configuration.
        self.life.check()?;
        opening.check_target(&self.intent.destination, self.intent.vault)?;
        drop(custody.open_copy_records(borrow(&current))?);
        self.life.check()?;
        opening.check_target(&self.intent.destination, self.intent.vault)?;
        let network =
            match NativeNetwork::open(&mut custody, borrow(&current), configuration.clone()) {
                Ok(network) => Some(network),
                // The saved store recognizes exact admitted local changes for
                // the selected account. It preserves unverified candidates.
                Err(WalletError::PersistenceUncertain) if record.stage == Stage::Receiving => None,
                Err(error) => return Err(error),
            };
        let account = AccountRoute::authenticate(&custody, binding)?;
        drop(custody);
        self.life.check()?;
        let (mut wallet, session) = opening.open(borrow(&current), binding, request, env)?;
        let (mut network, recovered_draft) = match network {
            Some(network) => (network, None),
            None => {
                self.life.check()?;
                let expected_network = configuration.default_id();
                NativeNetwork::open_saved_recover_pending(
                    &self.intent.destination,
                    self.intent.vault,
                    borrow(&current),
                    configuration,
                    &wallet,
                    &session,
                    &account,
                    expected_network,
                    true,
                )?
            }
        };
        let copies = wallet.open_copy_records(&session, current)?;
        network.attach_native(&wallet, &session)?;
        network.receiving_binding(&wallet, &session, &account)?;
        self.record_copy_advice(&wallet, &session, &copies)?;
        self.life.publish(|| {
            Ok(CreatedWallet {
                wallet,
                session,
                network,
                account,
                copies,
                recovered_draft,
            })
        })
    }

    /// Check the live installed Derived owner eligible for its existing local
    /// password slot to be replaced. These checks do not start an owner runtime.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn check_created_password_change(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<()> {
        self.check_completed_installed_wallet(wallet, session)?;
        require(wallet.runtime_is_finished())
    }

    /// Bind an ordinary backup to the exact completed Create and its stopped
    /// selected owner. No current receiving policy or financial service is used.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn check_created_backup(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        request: &setup::CreateWallet,
    ) -> Result<()> {
        self.check_completed_installed_wallet(wallet, session)?;
        let (command, _) = self.created_route_ids()?;
        require(
            request.command_id == command
                && request.directory == self.intent.destination.join("account")
                && request.transport == crate::pndr_recovery_kit::TransportMode::Off,
        )?;
        wallet.check_backup_stopped()
    }

    /// Subscribe the Catalog opening to the exact installed wallet before
    /// prompting. Catalog takes its own exclusive Vault lease only on opening.
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub fn begin_created_backup_catalog(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        request: &setup::CreateWallet,
    ) -> Result<crate::native_catalog::CatalogOpening> {
        self.check_created_backup(wallet, session, request)?;
        let mut opening = crate::native_catalog::NativeCatalog::begin_opening();
        opening.bind_installed_source(wallet, session)?;
        Ok(opening)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn check_installed_managed_start(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        installation: Id,
        context: AccountContext,
    ) -> Result<()> {
        self.check_completed_installed_wallet(wallet, session)?;
        require(
            self.intent.installation == Some(installation)
                && self.intent.context == Some(context.into()),
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn check_completed_installed_wallet(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<()> {
        self.advancing()?;
        let record = self.record.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        require(
            self.intent.purpose == Purpose::Create
                && self.intent.installation.is_some()
                && self.intent.protection
                    == ProtectionChoice::Password {
                        slot: INSTALLED_PASSWORD_SLOT,
                    }
                && self.intent.context == record.context
                && record.stage == Stage::Receiving
                && record.allocation.is_some()
                && !record.pending
                && wallet.directory == self.intent.destination
                && wallet.vault_id == self.intent.vault
                && wallet.interaction_status().protection == LocalProtection::Protected
                && matches!(&self.access, Some(Access::Native(authority, _))
                    if Arc::ptr_eq(authority, &wallet.authority)),
        )?;
        let selected = wallet.selected(session)?;
        require(
            selected.directory() == self.intent.destination.join("account")
                && record.owner == Some(selected.public_owner()?),
        )
    }

    /// Authenticate the original CURRENT before prompting for a new password.
    /// Admission still verifies CURRENT again at the actual method change.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn authenticate_created_password(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        current: &[u8],
    ) -> Result<()> {
        self.check_created_password_change(wallet, session)?;
        let custody = ProtectedSetup::open(
            &self.intent.destination,
            self.intent.vault,
            installed_password(current),
        )?;
        if custody.generation() != wallet.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        require(custody.onboarding_anchor()? == Some(self.intent.digest()?))?;
        self.active()
    }

    /// Stage one exact replacement of the existing installed password slot. The
    /// mutation ID and both passwords stay with the trusted native caller.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn preview_created_password_change(
        &self,
        wallet: &mut NativeWallet,
        session: &Session,
        mutation: Id,
        password: &[u8],
    ) -> Result<MethodPreview> {
        self.check_created_password_change(wallet, session)?;
        require(mutation != [0; 32])?;
        wallet.preview_method(
            session,
            mutation,
            MethodChange::ReplacePassword {
                slot: INSTALLED_PASSWORD_SLOT,
                password,
            },
        )
    }

    /// Select only the exact installed-password review after the native caller's
    /// deliberate consent. The selected replacement retires this setup scope.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn change_created_password(
        &self,
        wallet: &mut NativeWallet,
        session: &Session,
        preview: &MethodPreview,
        current: &[u8],
        admit: impl FnOnce() -> Result<()>,
    ) -> std::result::Result<(), MethodChangeError> {
        let eligible = self.check_created_password_change(wallet, session).and_then(|()| {
            let description = wallet.method_display(session, preview)?;
            require(
                description.kind == MethodKind::ReplacePassword
                    && description.slot == Some(INSTALLED_PASSWORD_SLOT),
            )
        });
        if let Err(error) = eligible {
            let _ = wallet.discard_unattempted_method(preview);
            return Err(error.into());
        }
        wallet.change_method_current_with_admission(
            session,
            preview,
            installed_password(current),
            || {
                self.life.check()?;
                admit()
            },
        )?;
        self.life.lock();
        Ok(())
    }

    /// Acquire actual original receiving policy into the standard guarded
    /// native view. A completed kit, current signature and exact account are
    /// required before persisting the setup's receiving stage.
    pub fn acquire_created_receiving(
        &mut self,
        opened: &CreatedWallet,
    ) -> Result<ReceivingDetails> {
        let CreatedWallet {
            wallet,
            session,
            network,
            account,
            ..
        } = opened;
        self.exact_native(wallet, session)?;
        require(
            self.intent.purpose == Purpose::Create
                && self.intent.context == Some(account.context().into()),
        )?;
        let mut record = self.state()?;
        let details = wallet.acquire_receiving(session, network, account)?;
        let ready = details.publish(network, wallet, session, account, |view, package| {
            view.original_setup == OriginalSetup::Completed
                && view.original_protection_retained
                && view.policy_validity == PolicyValidity::ValidAtObservedTime
                && record.owner == Some(view.destination)
                && package.is_some()
        })?;
        require(ready)?;
        record.stage = Stage::Receiving;
        self.update(record)?;
        wallet
            .authority
            .publish_session(session, || self.life.publish(|| Ok(details)))
            .map_err(refused)?
    }

    pub fn protect(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: crate::pndr_owner_runtime::ServiceSettings,
        history: PathBuf,
    ) -> Result<setup::ProtectedEnrollment> {
        self.exact_native(wallet, session)?;
        require(self.intent.purpose == Purpose::Create)?;
        let selected = wallet.selected(session)?;
        self.check_context(request, env, selected.public_owner()?)?;
        let enrollment = selected.protect(request, env, settings, history)?;
        wallet.authority.check_session(session).map_err(refused)?;
        let mut r = self.state()?;
        if r.stage != Stage::Receiving {
            r.stage = Stage::ProtectionChecked;
        }
        r.pending = false;
        self.update(r)?;
        Ok(enrollment)
    }
    pub fn save_recovery(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        enrollment: &setup::ProtectedEnrollment,
        output: &Path,
        card: &Path,
    ) -> Result<crate::pndr_recovery_kit::BoundKitCheckReport> {
        self.exact_native(wallet, session)?;
        require(self.intent.purpose == Purpose::Create)?;
        let report = wallet
            .selected(session)?
            .save_recovery_guarded(enrollment, output, card, &|| self.active())?;
        wallet.authority.check_session(session).map_err(refused)?;
        self.active()?;
        Ok(report)
    }
    /// Real original protection and semantic saved kit/card checks remain
    /// mandatory. Portable FullWallet-copy advice is deliberately not consulted.
    pub fn receiving(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        enrollment: &setup::ProtectedEnrollment,
        sink: &dyn NativeSecretSink,
        operation: Id,
    ) -> Result<()> {
        self.exact_native(wallet, session)?;
        require(self.intent.purpose == Purpose::Create && operation != [0; 32])?;
        let selected = wallet.selected(session)?;
        require(
            selected.protection_status(enrollment)?.state == setup::SetupState::ReadyToReceive,
        )?;
        let bytes = selected.read(
            &selected.directory().join("receive-bundle"),
            RECEIVE_BUNDLE_MAX,
        )?;
        require(!bytes.is_empty())?;
        wallet
            .authority
            .publish_session(session, || {
                self.life
                    .publish(|| sink.reveal(operation, &bytes).map_err(refused))
            })
            .map_err(refused)??;
        let mut r = self.state()?;
        r.stage = Stage::Receiving;
        self.update(r)
    }
    pub fn postpone(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
    ) -> Result<()> {
        self.exact_native(wallet, session)?;
        let view = wallet.postpone_copy_verification(session, records, operation)?;
        require(view.postponed)?;
        self.apply_copy_advice(&view);
        Ok(())
    }
    /// Project the original owner's authenticated copy snapshot, preserving a
    /// guarded pending original for explicit reconciliation by its copy owner.
    pub fn record_copy_advice(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        records: &CopyRecords,
    ) -> Result<()> {
        self.exact_native(wallet, session)?;
        self.apply_copy_advice(&wallet.copy_list(session, records)?);
        Ok(())
    }
    pub fn refresh_copies(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        records: &mut CopyRecords,
    ) -> Result<()> {
        self.exact_native(wallet, session)?;
        let result = wallet.refresh_copy_records(session, records);
        if result.is_err() {
            self.unavailable = true;
            return result;
        }
        self.apply_copy_advice(&wallet.copy_list(session, records)?);
        Ok(())
    }
    fn apply_copy_advice(&mut self, view: &CopyRecordsView) {
        self.backup = if view.copies.iter().any(|r| r.last_success.is_some()) {
            BackupAdvice::Verified
        } else if view.copies.iter().any(|r| r.ciphertext_digest.is_some()) {
            BackupAdvice::Saved
        } else if view.postponed {
            BackupAdvice::Postponed
        } else {
            BackupAdvice::Unknown
        };
        self.unavailable = view.refresh != ObservationState::RetainedLocal;
    }
    pub fn set_paused(
        &mut self,
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        paused: bool,
    ) -> Result<()> {
        self.acquire_custody(custody, current)?;
        let mut r = self.state()?;
        r.paused = paused;
        self.update(r)
    }
    /// Native setup progress has no filesystem, helper, provider or effects.
    /// The host must explicitly refresh before claiming current usability.
    pub fn progress(&self) -> Result<SetupProgress> {
        let project = || {
            self.life.publish(|| {
                let r = self.record.as_ref();
                let stage = r.map_or(Stage::ContextPending, |r| r.stage);
                Ok(SetupProgress {
                    purpose: self.intent.purpose,
                    stage,
                    context_pending: self.intent.purpose == Purpose::Create
                        && matches!(stage, Stage::ContextPending | Stage::Custody),
                    initial_allocated: r.is_some_and(|r| r.allocation.is_some()),
                    paused: r.is_some_and(|r| r.paused),
                    pending_original: r.is_some_and(|r| r.pending),
                    backup: self.backup,
                    next: if r.is_some_and(|r| r.paused) {
                        None
                    } else {
                        match stage {
                            Stage::InactiveImport | Stage::InactiveRestore => {
                                Some(NextAction::ReviewInactiveDependencies)
                            }
                            Stage::Initialized | Stage::Enrolled => {
                                Some(NextAction::PrepareReceiving)
                            }
                            _ => None,
                        }
                    },
                    refresh_unavailable: self.unavailable,
                })
            })
        };
        match &self.access {
            Some(access) => access.publish(project),
            None => project(),
        }
    }
}
fn borrow<'a>(c: &'a Credential<'a>) -> Credential<'a> {
    match c {
        Credential::Unprotected => Credential::Unprotected,
        Credential::Password { slot, password } => Credential::Password {
            slot: *slot,
            password,
        },
        Credential::Hardware {
            material,
            operation_id,
        } => Credential::Hardware {
            material,
            operation_id: *operation_id,
        },
        Credential::Passkey {
            material,
            operation_id,
        } => Credential::Passkey {
            material,
            operation_id: *operation_id,
        },
    }
}
fn protection_matches(choice: ProtectionChoice, p: &Protection<'_>) -> bool {
    match (choice, p) {
        (ProtectionChoice::Unprotected, Protection::Unprotected) => true,
        (ProtectionChoice::Password { slot: a }, Protection::Password { slot: b, .. }) => a == *b,
        (ProtectionChoice::SecurityKey { slot }, Protection::Hardware { enrollment, .. }) => {
            slot == enrollment.descriptor().slot_id()
        }
        (ProtectionChoice::Passkey { slot }, Protection::Passkey { enrollment, .. }) => {
            slot == enrollment.descriptor().slot_id()
        }
        _ => false,
    }
}

/// Retains the actual inactive custody/lifecycle owner. Borrowing its staged
/// route does not promote a Catalog, install a current root or issue a writer.
pub struct SetupRestore {
    setup: NativeSetup,
    staged: StagedRestore,
}
impl std::fmt::Debug for SetupRestore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupRestore([REDACTED])")
    }
}
impl SetupRestore {
    pub fn staged(&self) -> &StagedRestore {
        &self.staged
    }
    pub fn staged_mut(&mut self) -> &mut StagedRestore {
        &mut self.staged
    }
    pub fn progress(&self) -> Result<SetupProgress> {
        self.staged.check_promotion_lifecycle()?;
        let staged = self.staged.progress()?;
        let mut progress = self.setup.progress()?;
        progress.paused = staged.paused;
        if progress.paused {
            progress.next = None;
        }
        Ok(progress)
    }
    pub fn setup(&self) -> &NativeSetup {
        &self.setup
    }
}
impl NativeSetup {
    fn check_intended_context(
        &self,
        intended: &crate::wallet_recovery_package::IntendedCapture,
    ) -> Result<()> {
        let c = self.intent.context.as_ref().ok_or(WalletError::Network)?;
        require(intended.includes_context([c.network, c.configuration, c.profile, c.genesis]))
    }
    fn check_preview_context(
        &self,
        preview: &crate::wallet_recovery_package::RecoveryPreview,
    ) -> Result<()> {
        let c = self.intent.context.as_ref().ok_or(WalletError::Network)?;
        require(
            preview
                .accounts
                .iter()
                .any(|a| a.native_context == [c.network, c.configuration, c.profile, c.genesis])
                || preview.current.as_ref().is_some_and(|current| {
                    current
                        .imports
                        .iter()
                        .any(|i| context_identity(&i.receipt.command.metadata.identity) == *c)
                }),
        )
    }
    fn check_exchange_context(
        &self,
        wallet: &NativeWallet,
        action: &ExchangeImportAction,
    ) -> Result<()> {
        use crate::native_session::{ExchangePreview, exchange_selected::SelectedExchangePreview};
        let c = self.intent.context.as_ref().ok_or(WalletError::Network)?;
        match wallet.exchange_import_scope(action)? {
            ExchangePreview::Selected(SelectedExchangePreview::Spending { identity, .. }) => {
                require(context_identity(identity) == *c)
            }
            ExchangePreview::Selected(SelectedExchangePreview::Viewing(preview)) => require(
                Context {
                    network: preview.context.network,
                    configuration: preview.context.configuration,
                    profile: preview.context.profile,
                    genesis: preview.context.genesis,
                } == *c,
            ),
            ExchangePreview::FullWallet(preview) => self.check_preview_context(preview),
        }
    }
    fn kind(&self) -> Result<ExchangeKind> {
        match self.intent.purpose {
            Purpose::AddViewing => Ok(ExchangeKind::SelectedViewing),
            Purpose::AddSpending => Ok(ExchangeKind::SelectedSpending),
            Purpose::AddFullWallet => Ok(ExchangeKind::FullWallet),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    pub fn add_request(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<PairingRequest> {
        self.exact_native(wallet, session)?;
        let kind = self.kind()?;
        let mut pending = self.state()?;
        let original = pending.pairing;
        pending.pending = true;
        self.update(pending)?;
        let request = wallet.create_exchange_request_for_setup(
            session,
            kind,
            current,
            self.intent.digest()?,
            original,
        )?;
        let mut r = self.state()?;
        r.pairing = Some(request.request_id());
        r.pending = true;
        self.update(r)?;
        Ok(request)
    }
    pub fn add_preview(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        qr2: &str,
        saved: &Path,
    ) -> Result<ExchangeImportAction> {
        self.exact_native(wallet, session)?;
        let action = wallet.preview_exchange_import(session, qr2, saved)?;
        self.check_exchange_context(wallet, &action)?;
        require(
            action.confirmation().kind() == self.kind()?
                && Some(action.request_id()) == self.state()?.pairing,
        )?;
        Ok(action)
    }
    pub fn add_reconcile(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        saved: &Path,
        current: Credential<'_>,
    ) -> Result<ExchangeImportAction> {
        self.exact_native(wallet, session)?;
        self.kind()?;
        let action = wallet.preview_exchange_reconcile(
            session,
            self.state()?.pairing.ok_or(WalletError::RecoveryGuarded)?,
            saved,
            current,
        )?;
        self.check_exchange_context(wallet, &action)?;
        require(action.confirmation().kind() == self.kind()?)?;
        Ok(action)
    }
    pub fn add_confirm(
        &mut self,
        wallet: &NativeWallet,
        action: &ExchangeImportAction,
        current: Credential<'_>,
        checks: ExchangeCheckers<'_>,
    ) -> Result<ExchangeResult> {
        self.advancing()?;
        let kind = self.kind()?;
        require(
            wallet.directory == self.intent.destination
                && wallet.vault_id == self.intent.vault
                && action.confirmation().kind() == kind
                && Some(action.request_id()) == self.state()?.pairing,
        )?;
        self.check_exchange_context(wallet, action)?;
        let result = wallet.confirm_exchange_import(action, current, checks)?;
        require(
            result.receipt().kind == kind
                && Some(result.receipt().request_id) == self.state()?.pairing,
        )?;
        // Import may advance CURRENT and retire its input session. The owner
        // has already performed final publication. Drop that stale snapshot;
        // callers authenticate the new CURRENT before acquiring setup again.
        self.current = None;
        self.access = None;
        let mut r = self.state()?;
        r.stage = Stage::InactiveImport;
        r.result = Some(result.receipt().result_id);
        r.receipt = Some(result.receipt().receipt_id);
        r.pending = false;
        let recorded = self.update(r);
        self.access = Some(Access::Unavailable);
        recorded?;
        self.life.check()?;
        Ok(result)
    }
    fn restore_opening(&self) -> Result<RestoreOpening> {
        self.advancing()?;
        require(self.intent.purpose == Purpose::Restore)?;
        RestoreOpening::begin(
            &self.intent.destination,
            self.intent.vault,
            self.intent.operation.ok_or(WalletError::RecoveryGuarded)?,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn restore_saved(
        self,
        path: &Path,
        expectations: RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        slot: [u8; 16],
        password: &[u8],
    ) -> Result<SetupRestore> {
        self.stage_saved(
            path,
            expectations,
            material,
            checker,
            helpers,
            slot,
            password,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn resume_saved(
        self,
        path: &Path,
        expectations: RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        slot: [u8; 16],
        password: &[u8],
    ) -> Result<SetupRestore> {
        self.stage_saved(
            path,
            expectations,
            material,
            checker,
            helpers,
            slot,
            password,
            true,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn stage_saved(
        mut self,
        path: &Path,
        expectations: RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        slot: [u8; 16],
        password: &[u8],
        resume: bool,
    ) -> Result<SetupRestore> {
        require(self.intent.protection == ProtectionChoice::Password { slot })?;
        let opening = self.restore_opening()?;
        self.check_intended_context(expectations.setup_intended())?;
        let attempted = files::exists(&self.attempted())?;
        require(attempted == resume)?;
        let preview = opening.prepare_saved(path, expectations, material, checker, helpers)?;
        self.mark_attempted()?;
        let staged = if resume {
            preview.resume_password(slot, password)?
        } else {
            preview.confirm_password(slot, password)?
        };
        self.attach_restore(staged, true, Some(Credential::Password { slot, password }))
    }
    pub fn open_restore(
        self,
        slot: [u8; 16],
        password: &[u8],
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<SetupRestore> {
        require(self.intent.protection == ProtectionChoice::Password { slot })?;
        let staged = self.restore_opening()?.open_password_for_setup(
            slot,
            password,
            checker,
            helpers,
            self.intent.digest()?,
        )?;
        self.attach_restore(staged, false, None)
    }
    fn attach_restore(
        mut self,
        mut staged: StagedRestore,
        initial: bool,
        current: Option<Credential<'_>>,
    ) -> Result<SetupRestore> {
        staged.check_promotion_lifecycle()?;
        self.check_intended_context(staged.captured_intended()?)?;
        let key = staged.onboarding_records()?;
        require(key.root() == self.intent.destination && key.vault_id() == self.intent.vault)?;
        let digest = self.intent.digest()?;
        let anchor = staged.onboarding_anchor()?;
        require(anchor.is_none_or(|v| v == digest))?;
        require(initial || anchor == Some(digest))?;
        self.acquire(key, initial && anchor.is_none())?;
        if let Some(current) = current {
            staged.anchor_onboarding(current, digest)?;
        }
        let life = staged.lifecycle_handle();
        self.access = Some(Access::Restore(life));
        let mut r = self.state()?;
        r.stage = Stage::InactiveRestore;
        r.context = self.intent.context.clone();
        r.pending = false;
        self.update(r)?;
        staged.check_promotion_lifecycle()?;
        Ok(SetupRestore {
            setup: self,
            staged,
        })
    }
}

fn context_identity(i: &cec_wallet_catalog::ImportedIdentity) -> Context {
    Context {
        network: i.network,
        configuration: i.configuration,
        profile: i.profile,
        genesis: i.genesis,
    }
}

#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
#[path = "installed_setup_audit.rs"]
mod installed_setup_audit;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn receiving_read_uses_original_authenticated_writer_bound() {
        let root = directory();
        let path = root.join("receive-bundle");
        let key =
            SelectedRecordKey::from_persisted([1; 32], [2; 32], [3; 32], [4; 32], &root).unwrap();
        let original = vec![0x35; cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64];
        crate::private_authority_store::accept_protected(
            &path,
            &original,
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
            &key,
            |_| Ok(()),
        )
        .unwrap();
        assert!(
            crate::private_authority_store::read_selected_protected(&path, 32768, &key).is_err()
        );
        assert_eq!(
            crate::private_authority_store::read_selected_protected(
                &path,
                RECEIVE_BUNDLE_MAX,
                &key
            )
            .unwrap()
            .unwrap(),
            original,
        );
        fs::remove_dir_all(root).unwrap();
    }
    fn directory() -> PathBuf {
        use rand_core::{OsRng, RngCore};
        let mut id = [0; 8];
        OsRng.fill_bytes(&mut id);
        let path = std::env::temp_dir().join(format!("cec-onboarding-{}", hex::encode(id)));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [7; 16],
            password: b"p",
        }
    }
    fn intent(path: &Path) -> SetupIntent {
        SetupIntent::create(
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            &path.join("custody"),
            "private-canary-S10",
            ProtectionChoice::Password { slot: [7; 16] },
        )
        .unwrap()
    }
    fn protection() -> Protection<'static> {
        Protection::Password {
            slot: [7; 16],
            password: b"p",
        }
    }
    #[test]
    fn context_bound_password_create_reauthenticates_only_the_committed_original() {
        let root = directory();
        let locator = root.join("setup");
        let destination = root.join("custody");
        let context = AccountContext {
            network: [11; 32],
            configuration: [12; 32],
            profile: [13; 32],
            genesis: [14; 32],
        };
        let installation = [16; 32];
        let select = || {
            NativeSetup::open_password_create(
                &locator,
                &destination,
                [7; 16],
                context,
                installation,
            )
        };
        let mut setup = NativeSetup::begin_password_create(
            &locator,
            &destination,
            "Wallet",
            [7; 16],
            context,
            installation,
        )
        .unwrap();
        let route_ids = setup.created_route_ids().unwrap();
        let initial = setup.progress().unwrap();
        assert!(initial.context_pending && !initial.initial_allocated);
        assert!(!setup.create_attempted().unwrap());
        assert!(setup.begin_created_wallet_opening().is_err());
        assert!(setup.open_created_root(credential()).is_err());
        assert!(!destination.exists());
        let changed = AccountContext {
            genesis: [15; 32],
            ..context
        };
        assert!(
            NativeSetup::open_password_create(
                &locator,
                &destination,
                [7; 16],
                changed,
                installation
            )
            .is_err()
        );
        assert!(
            NativeSetup::open_password_create(
                &locator,
                &destination,
                [8; 16],
                context,
                installation
            )
            .is_err()
        );
        assert!(
            NativeSetup::open_password_create(&locator, &destination, [7; 16], context, [17; 32])
                .is_err()
        );
        assert!(
            NativeSetup::open_password_create(
                &locator,
                &root.join("foreign"),
                [7; 16],
                context,
                installation
            )
            .is_err()
        );

        // The durable root outlives the creating interaction and an unreceived
        // acknowledgement. Restart authenticates the original before Allocate.
        let custody = setup.create_root(protection(), credential()).unwrap();
        let owner = setup.public_owner(&custody).unwrap();
        drop(custody);
        drop(setup);
        let mut setup = select().unwrap();
        assert!(setup.create_attempted().unwrap());
        assert_eq!(setup.created_route_ids().unwrap(), route_ids);
        assert!(
            setup
                .open_created_root(Credential::Password {
                    slot: [7; 16],
                    password: b"wrong",
                })
                .is_err()
        );
        let mut custody = setup.open_created_root(credential()).unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), owner);
        assert!(!setup.progress().unwrap().initial_allocated);
        let receipt = setup.allocate_initial(&mut custody, credential()).unwrap();
        assert!(setup.progress().unwrap().initial_allocated);
        // The same owning continuation also covers a lost first local copy
        // selection encountered before the interactive wallet is attached.
        crate::local_vault::fail_next_selection();
        assert!(custody.open_copy_records(credential()).is_err());
        drop(custody);
        drop(setup);

        let mut setup = select().unwrap();
        let mut custody = setup.open_created_root(credential()).unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), owner);
        assert!(setup.progress().unwrap().initial_allocated);
        assert!(setup.allocate_initial(&mut custody, credential()).unwrap() == receipt);
        assert!(custody.open_copy_records(credential()).is_ok());
        setup.lifecycle_handle().lock();
        assert!(setup.open_created_root(credential()).is_err());
        assert!(setup.begin_created_wallet_opening().is_err());
        drop(custody);
        drop(setup);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    #[test]
    fn installed_catalog_candidate_requires_exact_review_and_preserves_original() {
        use crate::native_catalog::{CatalogProviders, NativeCatalog, SourceEnrollment};
        use cec_core::pndr_catalog_authority::Provider;
        use ed25519_dalek::SigningKey;
        let root = directory();
        let locator = root.join("setup");
        let destination = root.join("custody");
        let context = AccountContext {
            network: [11; 32],
            configuration: [12; 32],
            profile: [13; 32],
            genesis: [14; 32],
        };
        let installation = [16; 32];
        let password = b"initial";
        let credential = || installed_password(password);
        let mut setup = NativeSetup::begin_password_create(
            &locator,
            &destination,
            "Wallet",
            INSTALLED_PASSWORD_SLOT,
            context,
            installation,
        )
        .unwrap();
        let vault = setup.intent.vault;
        let mut custody = setup
            .create_root(
                Protection::Password {
                    slot: INSTALLED_PASSWORD_SLOT,
                    password,
                },
                credential(),
            )
            .unwrap();
        let owner = setup.public_owner(&custody).unwrap();
        let allocation = setup.allocate_initial(&mut custody, credential()).unwrap();
        let base = custody.generation();
        // This component arranges the completed setup reference without a
        // financial actor or provider services. The Catalog candidate uses
        // the real authenticated Vault and ordinary Catalog enrollment.
        let mut completed = setup.state().unwrap();
        completed.stage = Stage::Receiving;
        completed.context = Some(context.into());
        completed.owner = Some(owner);
        setup.update(completed).unwrap();
        let setup_record = setup.state().unwrap();
        drop(custody);
        drop(setup);

        let endpoints = [root.join("unused-a"), root.join("unused-b")];
        let (mut catalog, session) = NativeCatalog::begin_opening()
            .open_source(&destination, vault, credential(), endpoints.clone())
            .unwrap();
        let peer = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        let providers = CatalogProviders {
            endpoints: endpoints.clone(),
            identities: [1, 2].map(|index| Provider {
                service: [index + 20; 32],
                key: SigningKey::from_bytes(&[index; 32])
                    .verifying_key()
                    .to_bytes(),
            }),
            network: context.network,
            capabilities: [Vec::new(), Vec::new()],
        };
        let original = catalog
            .preview_enrollment(&session, providers, peer)
            .unwrap();
        let (expected_generation, expected_digest) = original.initial_catalog().unwrap();
        crate::local_vault::fail_next_selection();
        assert!(
            catalog
                .enroll(&session, original, credential(), false)
                .is_err()
        );
        drop(catalog);

        let current = destination.join("vault-v1/CURRENT");
        let candidate = destination.join("vault-v1/CANDIDATE");
        let selected_before = fs::read(&current).unwrap();
        let retained_candidate = fs::read(&candidate).unwrap();
        let selected_setup = || {
            NativeSetup::open_password_create(
                &locator,
                &destination,
                INSTALLED_PASSWORD_SLOT,
                context,
                installation,
            )
            .unwrap()
        };
        assert!(selected_setup().open_created_root(credential()).is_err());
        let never_review = |_| panic!("must refuse before review");
        assert!(selected_setup().resume_created_catalog_custody_inner(
            [17; 32], context, credential(), never_review,
        ).is_err());
        assert!(
            selected_setup()
                .resume_created_catalog_custody_inner(
                    installation,
                    context,
                    installed_password(b"wrong"),
                    never_review,
                )
                .is_err()
        );
        fs::write(&candidate, b"damaged candidate").unwrap();
        assert!(
            selected_setup()
                .resume_created_catalog_custody_inner(
                    installation,
                    context,
                    credential(),
                    never_review,
                )
                .is_err()
        );
        assert_eq!(fs::read(&current).unwrap(), selected_before);
        fs::write(&candidate, &retained_candidate).unwrap();

        let cancelled = selected_setup().resume_created_catalog_custody_inner(
            installation,
            context,
            credential(),
            |review| {
                assert_eq!(
                    (review.catalog_generation, review.catalog_digest),
                    (expected_generation, expected_digest)
                );
                Err(WalletError::RecoveryGuarded)
            },
        );
        assert!(cancelled.is_err());
        assert_eq!(fs::read(&current).unwrap(), selected_before);
        assert_eq!(fs::read(&candidate).unwrap(), retained_candidate);
        let revoked = selected_setup();
        let life = revoked.lifecycle_handle();
        assert!(
            revoked
                .resume_created_catalog_custody_inner(installation, context, credential(), |_| {
                    life.lock();
                    Ok(())
                },)
                .is_err()
        );
        assert_eq!(fs::read(&current).unwrap(), selected_before);
        assert_eq!(fs::read(&candidate).unwrap(), retained_candidate);

        selected_setup()
            .resume_created_catalog_custody_inner(installation, context, credential(), |review| {
                assert_eq!(
                    (review.catalog_generation, review.catalog_digest),
                    (expected_generation, expected_digest)
                );
                Ok(())
            })
            .unwrap();
        assert!(!candidate.exists());
        assert_eq!(fs::read(&current).unwrap(), retained_candidate);
        assert!(
            selected_setup()
                .resume_created_catalog_custody_inner(
                    installation,
                    context,
                    credential(),
                    never_review,
                )
                .is_err()
        );
        let mut reopened = selected_setup();
        let custody = reopened.open_created_root(credential()).unwrap();
        assert_eq!(custody.generation(), base + 1);
        assert!(reopened.state().unwrap() == setup_record);
        assert_eq!(reopened.public_owner(&custody).unwrap(), owner);
        let catalog = custody.continuity_catalog().unwrap();
        let accounts = catalog.accounts().unwrap();
        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].path == allocation.path);
        assert!(catalog.recovery_allocation(allocation.path).unwrap() == Some(&allocation));
        drop(catalog);
        drop(custody);
        let (catalog, session) = NativeCatalog::begin_opening()
            .open_source(&destination, vault, credential(), endpoints)
            .unwrap();
        assert!(catalog.source_enrollment(&session).unwrap() == SourceEnrollment::ProvidersPending);
        drop(catalog);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn installed_password_interruption_preserves_exact_setup_and_fixed_slot() {
        let root = directory();
        let locator = root.join("setup");
        let destination = root.join("custody");
        let context = AccountContext {
            network: [11; 32],
            configuration: [12; 32],
            profile: [13; 32],
            genesis: [14; 32],
        };
        let installation = [16; 32];
        let mut setup = NativeSetup::begin_password_create(
            &locator,
            &destination,
            "Wallet",
            INSTALLED_PASSWORD_SLOT,
            context,
            installation,
        )
        .unwrap();
        let vault = setup.intent.vault;
        let old = b"initial";
        let replacement = b"replacement";
        let mut custody = setup
            .create_root(
                Protection::Password {
                    slot: INSTALLED_PASSWORD_SLOT,
                    password: old,
                },
                installed_password(old),
            )
            .unwrap();
        let allocation = setup
            .allocate_initial(&mut custody, installed_password(old))
            .unwrap();
        let setup_record = setup.state().unwrap();
        let anchor = custody.onboarding_anchor().unwrap();
        let recovery_scope = custody.recovery_scope().unwrap();
        let owner = setup.public_owner(&custody).unwrap();
        let generation = custody.generation();
        drop(custody);

        let change = |password| MethodChange::ReplacePassword {
            slot: INSTALLED_PASSWORD_SLOT,
            password,
        };
        let resume = |mutation, current, new| {
            NativeWallet::begin_open(&destination, vault)
                .unwrap()
                .resume_interrupted_method(
                    mutation,
                    generation,
                    installed_password(current),
                    change(new),
                )
        };
        let mutation = [17; 32];
        let current = destination.join("vault-v1/CURRENT");
        let candidate = destination.join("vault-v1/CANDIDATE");
        let original = fs::read(&current).unwrap();
        assert!(resume(mutation, old, replacement).is_err());
        assert!(!candidate.exists());
        assert!(fs::read(&current).unwrap() == original);

        let (mut wallet, session) = NativeWallet::begin_open(&destination, vault)
            .unwrap()
            .open_methods(installed_password(old))
            .unwrap();
        assert!(
            setup
                .check_created_password_change(&wallet, &session)
                .is_err()
        );
        let request = setup::CreateWallet {
            command_id: setup.created_route_ids().unwrap().0,
            directory: destination.join("account"),
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        assert!(setup.check_created_backup(&wallet, &session, &request).is_err());
        let (mut foreign, foreign_session) = NativeWallet::begin_open(&destination, vault)
            .unwrap()
            .open_methods(installed_password(old))
            .unwrap();
        let foreign_review = foreign
            .preview_method(&foreign_session, [18; 32], change(replacement))
            .unwrap();
        let review = wallet
            .preview_method(&session, mutation, change(replacement))
            .unwrap();
        assert!(
            wallet
                .change_method(&session, &foreign_review, installed_password(old))
                .is_err()
        );
        assert!(
            wallet
                .change_method(&foreign_session, &review, installed_password(old))
                .is_err()
        );
        assert!(matches!(
            wallet.change_method(&session, &review, installed_password(b"wrong")),
            Err(WalletError::Encryption)
        ));
        assert!(!candidate.exists());
        assert!(fs::read(&current).unwrap() == original);
        foreign.close().unwrap();

        crate::local_vault::fail_next_selection();
        assert!(
            wallet
                .change_method(&session, &review, installed_password(old))
                .is_err()
        );
        assert!(!wallet.interaction_status().active);
        wallet.close().unwrap();
        drop(setup);
        let pending = fs::read(&candidate).unwrap();
        assert!(fs::read(&current).unwrap() == original);

        let select = || {
            NativeSetup::open_password_create(
                &locator,
                &destination,
                INSTALLED_PASSWORD_SLOT,
                context,
                installation,
            )
            .unwrap()
        };
        assert!(select().open_created_root(installed_password(old)).is_err());
        assert!(
            select()
                .open_created_root(installed_password(replacement))
                .is_err()
        );
        #[cfg(target_os = "linux")]
        assert!(
            select()
                .resume_created_catalog_custody_inner(
                    installation,
                    context,
                    installed_password(old),
                    |_| panic!("an unrelated password candidate must refuse before Catalog review"),
                )
                .is_err()
        );
        assert!(resume([19; 32], old, replacement).is_err());
        assert!(resume(mutation, old, b"different replacement").is_err());
        assert!(resume(mutation, replacement, replacement).is_err());
        assert!(fs::read(&candidate).unwrap() == pending);
        fs::write(&candidate, b"damaged candidate").unwrap();
        assert!(resume(mutation, old, replacement).is_err());
        assert!(fs::read(&current).unwrap() == original);
        fs::write(&candidate, &pending).unwrap();

        resume(mutation, old, replacement)
            .unwrap()
            .0
            .close()
            .unwrap();
        assert!(!candidate.exists());
        assert!(fs::read(&current).unwrap() == pending);
        assert!(select().open_created_root(installed_password(old)).is_err());
        let mut reopened = select();
        let mut custody = reopened
            .open_created_root(installed_password(replacement))
            .unwrap();
        assert_eq!(custody.generation(), generation + 1);
        assert!(custody.onboarding_anchor().unwrap() == anchor);
        assert!(custody.recovery_scope().unwrap() == recovery_scope);
        assert!(reopened.state().unwrap() == setup_record);
        assert!(reopened.public_owner(&custody).unwrap() == owner);
        assert!(
            reopened
                .allocate_initial(&mut custody, installed_password(replacement))
                .unwrap()
                == allocation
        );
        drop(custody);
        drop(reopened);
        assert!(resume(mutation, old, replacement).is_err());
        assert!(fs::read(&current).unwrap() == pending);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exact_original_pause_corruption_pure_view_and_lock() {
        let root = directory();
        let locator = root.join("setup");
        let mut setup = NativeSetup::begin(&locator, intent(&root)).unwrap();
        let mut custody = setup.create_root(protection(), credential()).unwrap();
        let first = setup.public_owner(&custody).unwrap();
        let original = setup.allocate_initial(&mut custody, credential()).unwrap();
        setup.set_paused(&mut custody, credential(), true).unwrap();
        assert!(setup.public_owner(&custody).is_err());
        assert!(setup.progress().unwrap().paused);
        let key = custody.exchange_record_key().unwrap();
        let lease = setup.lease(&key, false).unwrap();
        let unchanged = setup.state().unwrap();
        assert!(matches!(setup.update(unchanged), Err(WalletError::Busy)));
        drop(lease);
        // Interrupt the final reference selection after its exact encrypted
        // candidate exists; reopening selects those same bytes, never a root.
        let revision = setup.state().unwrap().revision;
        fs::remove_file(setup.selected_path(&key, revision)).unwrap();
        drop(key);
        let debug = format!("{setup:?} {:?}", setup.progress().unwrap());
        assert!(!debug.contains("private-canary-S10") && !debug.contains(root.to_str().unwrap()));
        drop(custody);
        drop(setup);
        let mut setup = NativeSetup::open(&locator).unwrap();
        let mut custody = setup.create_root(protection(), credential()).unwrap();
        assert!(setup.progress().unwrap().paused);
        setup.set_paused(&mut custody, credential(), false).unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), first);
        assert!(custody.allocate_initial_catalog(credential()).unwrap() == original);
        // Another root cannot provide this setup's result, even with identical
        // caller-selected allocation IDs/namespace/label.
        let other_root = directory();
        let mut other = NativeSetup::begin(&other_root.join("setup"), intent(&other_root)).unwrap();
        let foreign = other.create_root(protection(), credential()).unwrap();
        assert!(setup.public_owner(&foreign).is_err());
        drop(foreign);
        drop(other);
        // Pure cached progress survives unavailable paths and cannot perform a
        // hidden refresh/KDF/helper/effect operation.
        let moved = root.with_extension("unavailable");
        fs::rename(&root, &moved).unwrap();
        assert_eq!(setup.progress().unwrap().stage, Stage::Custody);
        fs::rename(&moved, &root).unwrap();
        let life = setup.lifecycle_handle();
        life.lock();
        assert!(setup.progress().is_err());
        drop(custody);
        drop(setup);
        // Detect a missing initialized revision, without claiming full rollback
        // detection against deletion of every independent anchor.
        let mut setup = NativeSetup::open(&locator).unwrap();
        let mut custody = setup.create_root(protection(), credential()).unwrap();
        setup.set_paused(&mut custody, credential(), true).unwrap();
        let key = custody.exchange_record_key().unwrap();
        let path = setup.record_path(&key, 1);
        fs::remove_file(&path).unwrap();
        drop(custody);
        drop(setup);
        let mut setup = NativeSetup::open(&locator).unwrap();
        assert!(setup.create_root(protection(), credential()).is_err());
        drop(setup);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(other_root).unwrap();
    }
    #[test]
    fn exact_create_candidate_and_label_resupply_before_dispatch() {
        let root = directory();
        let locator = root.join("setup");
        drop(NativeSetup::begin(&locator, intent(&root)).unwrap());
        let mut setup = NativeSetup::open(&locator).unwrap();
        assert!(setup.create_root(protection(), credential()).is_err());
        assert!(!setup.attempted().exists() && !root.join("custody").exists());
        assert!(setup.resupply_creation_label("different label").is_err());
        setup.resupply_creation_label("private-canary-S10").unwrap();
        crate::local_vault::fail_next_selection();
        assert!(setup.create_root(protection(), credential()).is_err());
        assert!(
            root.join("custody")
                .join(cec_abci::local_custody::VAULT_DIRECTORY)
                .join("CANDIDATE")
                .exists()
        );
        drop(setup);
        let mut setup = NativeSetup::open(&locator).unwrap();
        let mut custody = setup.create_root(protection(), credential()).unwrap();
        let owner = setup.public_owner(&custody).unwrap();
        let receipt = setup.allocate_initial(&mut custody, credential()).unwrap();
        assert_eq!(receipt.command.request_id, [3; 32]);
        assert_eq!(setup.public_owner(&custody).unwrap(), owner);
        assert!(
            setup
                .acquire_custody(
                    &mut custody,
                    Credential::Password {
                        slot: [7; 16],
                        password: b"wrong"
                    }
                )
                .is_err()
        );
        drop(custody);
        drop(setup);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn uncertain_missing_root_and_conflicting_purpose_never_create() {
        let root = directory();
        let locator = root.join("setup");
        let mut setup = NativeSetup::begin(&locator, intent(&root)).unwrap();
        setup.mark_attempted().unwrap();
        assert!(setup.create_root(protection(), credential()).is_err());
        assert!(!root.join("custody").exists());
        let original = files::read(&locator, MAX).unwrap();
        assert!(NativeSetup::begin(&locator, intent(&root)).is_err());
        assert_eq!(
            files::read(&locator, MAX).unwrap().as_slice(),
            original.as_slice()
        );
        fs::remove_dir_all(root).unwrap();

        // Matching caller IDs do not make a preexisting, unanchored wallet
        // the result of this new Create. Both calls refuse before retry intent.
        let root = directory();
        let existing = ProtectedSetup::create(
            &root.join("custody"),
            [2; 32],
            protection(),
            [3; 32],
            [4; 32],
            "private-canary-S10",
        )
        .unwrap();
        let owner = existing.public_owner().unwrap();
        drop(existing);
        let mut setup = NativeSetup::begin(&root.join("setup"), intent(&root)).unwrap();
        for _ in 0..2 {
            assert!(setup.create_root(protection(), credential()).is_err());
            assert!(!setup.attempted().exists());
        }
        let existing = ProtectedSetup::open(&root.join("custody"), [2; 32], credential()).unwrap();
        assert_eq!(existing.public_owner().unwrap(), owner);
        drop(existing);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn changed_context_role_and_unavailable_method_refuse() {
        let options = capabilities();
        assert_eq!(options.restore_methods, &[SetupMethod::Password]);
        assert!(!options.add_methods.contains(&SetupMethod::Unprotected));
        assert_eq!(options.add_roles.len(), 3);
        let root = directory();
        let c = AccountContext {
            network: [11; 32],
            configuration: [12; 32],
            profile: [13; 32],
            genesis: [14; 32],
        };
        let i = SetupIntent::add(
            [1; 32],
            [2; 32],
            &root.join("custody"),
            c,
            ExchangeKind::SelectedViewing,
            ProtectionChoice::Password { slot: [7; 16] },
        )
        .unwrap();
        let mut setup = NativeSetup::begin(&root.join("setup"), i).unwrap();
        assert_eq!(setup.kind().unwrap(), ExchangeKind::SelectedViewing);
        assert!(setup.create_root(protection(), credential()).is_err());
        let mut bad = Context::from(c);
        bad.genesis = [0; 32];
        assert!(bad.validate().is_err());
        assert!(!protection_matches(
            ProtectionChoice::SecurityKey { slot: [7; 16] },
            &protection()
        ));
        let progress = setup.progress().unwrap();
        assert_eq!(progress.purpose, Purpose::AddViewing);
        assert!(progress.next.is_none());
        fs::remove_dir_all(root).unwrap();
    }
}

fn credential_matches(choice: ProtectionChoice, c: &Credential<'_>) -> bool {
    match (choice, c) {
        (ProtectionChoice::Unprotected, Credential::Unprotected) => true,
        (ProtectionChoice::Password { slot: a }, Credential::Password { slot: b, .. }) => a == *b,
        (ProtectionChoice::Passkey { slot }, Credential::Passkey { material, .. }) => {
            slot == material.descriptor().slot_id()
        }
        (ProtectionChoice::SecurityKey { slot }, Credential::Hardware { material, .. }) => {
            slot == material.descriptor().slot_id()
        }
        _ => false,
    }
}
