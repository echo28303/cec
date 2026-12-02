//! Resumable owner-private enrollment before the sole wallet actor starts.
//!
//! Setup owns no financial database: it creates the existing native wallet and
//! retains only the original command and enrollment factors. Provider readiness
//! is a separate authenticated transition; creating an identity is not Ready.
use crate::{
    Result, WalletError,
    pndr_import_history::{self, HistoryPaths},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    wallet_store::pndr_recovery::{self, Original, PinnedArchiveWorker},
};
use cec_abci::genesis::ApplicationGenesis;
use cec_core::Id;
use cec_crypto::{
    pndr_contacts::{ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial},
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

/// Ephemeral trusted bridge input. It carries one terminal leaf, never a root.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) struct DerivedSetupIdentity<'a> {
    pub leaf: &'a cec_wallet_keys::NamAccountSeed,
    /// Exact selected account setup destination; runtime service scope may enclose it.
    pub directory: &'a Path,
    pub association: Id,
    pub request_digest: Id,
}

#[derive(Clone, Copy)]
pub(crate) enum SetupIdentity<'a> {
    Legacy,
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    Derived(&'a DerivedSetupIdentity<'a>),
    #[doc(hidden)]
    _Lifetime(std::marker::PhantomData<&'a ()>),
}
const DERIVED_BINDING: &str = "derived-account-binding";
const DERIVED_TAG: &[u8] = b"CEC-W03-SETUP\x01";

pub(crate) fn refuse_derived(root: &Path) -> Result<()> {
    if !absent(&root.join(DERIVED_BINDING))? {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn no_identity_selected(root: &Path) -> Result<()> {
    // A missing factor is never permission to replace an already selected
    // identity. Only these durable pre-identity records may precede secrets.
    for entry in fs::read_dir(root).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        if !matches!(
            entry.file_name().to_str(),
            Some("setup.lock" | "setup-command" | DERIVED_BINDING)
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
fn derived_binding(_root: &Path, identity: &DerivedSetupIdentity<'_>) -> Result<Vec<u8>> {
    if identity.association == [0; 32] {
        return Err(WalletError::Request);
    }
    let mut bytes = DERIVED_TAG.to_vec();
    bytes.extend(identity.association);
    bytes.extend(crate::nam_owner_from_seed(identity.leaf.borrow_for_nam())?);
    bytes.extend(identity.request_digest);
    Ok(bytes)
}

pub(crate) fn check_identity_locked(
    root: &Path,
    identity: SetupIdentity<'_>,
    initialize: bool,
) -> Result<()> {
    match identity {
        SetupIdentity::Legacy => refuse_derived(root),
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        SetupIdentity::Derived(expected) => {
            if root != expected.directory {
                return Err(WalletError::RecoveryGuarded);
            }
            let binding = derived_binding(root, expected)?;
            let path = root.join(DERIVED_BINDING);
            if absent(&path)? {
                if !initialize {
                    return Err(WalletError::RecoveryGuarded);
                }
                no_identity_selected(root)?;
                if !absent(&root.join("setup-command"))? {
                    return Err(WalletError::RecoveryGuarded);
                }
                write_new(&path, &binding)?;
            } else if read(&path, DERIVED_TAG.len() + 96)?.as_slice() != binding {
                return Err(WalletError::RecoveryGuarded);
            }
            if absent(&root.join("setup-command"))? {
                if !initialize {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else if <Id>::from(Sha256::digest(&*read(
                &root.join("setup-command"),
                SETUP_REQUEST_CAP,
            )?)) != expected.request_digest
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if !absent(&root.join("setup-secrets"))? {
                let secrets = read(&root.join("setup-secrets"), 224)?;
                if secrets.len() != 224 || &secrets[..32] != expected.leaf.borrow_for_nam() {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                no_identity_selected(root)?;
                if !initialize {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            Ok(())
        }
        SetupIdentity::_Lifetime(_) => Err(WalletError::Request),
    }
}

pub(crate) fn check_store_identity(
    store: &mut crate::wallet_store::WalletStore,
    identity: SetupIdentity<'_>,
) -> Result<()> {
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    if let SetupIdentity::Derived(expected) = identity {
        let seed = store.seed_copy()?;
        if seed.as_slice() != expected.leaf.borrow_for_nam()
            || crate::nam_owner_from_seed(&seed)?
                != crate::nam_owner_from_seed(expected.leaf.borrow_for_nam())?
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let _ = (store, identity);
    Ok(())
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
fn check_derived_native(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    expected: &DerivedSetupIdentity<'_>,
    settings: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<()> {
    let root = &request.directory;
    if absent(&root.join("wallet"))? && absent(&root.join("keyring"))? {
        if !absent(&root.join("original"))? || !absent(&root.join("identity-ready"))? {
            return Err(WalletError::RecoveryGuarded);
        }
        return Ok(());
    }
    // The caller selects the existing published opener by supplying its
    // original authority. The unpublished opener itself refuses publication
    // markers; an opening failure never triggers fallback to another mode.
    let (mut wallet, _view) = if let Some(settings) = settings {
        if settings.original.path != root.join("original")
            || settings.recovery_backend.path != root.join("recovery-backend")
        {
            return Err(WalletError::Request);
        }
        let original = read(&root.join("original"), 160)?;
        if original.len() != 160 {
            return Err(WalletError::Artifact);
        }
        let wallet = original[128..]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        setup_services(root, env, settings)?.reopen_published(
            &root.join("wallet/indexed-objects-v2"),
            &root.join("keyring"),
            wallet,
            None,
        )?
    } else {
        pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &env.genesis,
            &root.join("public-pages"),
        )?
    };
    check_store_identity(&mut wallet.store, SetupIdentity::Derived(expected))
}

/// Read-only selection check before declaring a backend in the catalog.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn validate_derived_destination(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    expected: &DerivedSetupIdentity<'_>,
    settings: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<()> {
    let _lease = lock(&request.directory)?;
    if derived_request_digest(request, env)? != expected.request_digest
        || expected.association == [0; 32]
    {
        return Err(WalletError::Request);
    }
    if absent(&request.directory.join(DERIVED_BINDING))? {
        no_identity_selected(&request.directory)?;
        if !absent(&request.directory.join("setup-command"))? {
            return Err(WalletError::RecoveryGuarded);
        }
        return Ok(());
    }
    if read(
        &request.directory.join(DERIVED_BINDING),
        DERIVED_TAG.len() + 96,
    )?
    .as_slice()
        != derived_binding(&request.directory, expected)?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if absent(&request.directory.join("setup-command"))? {
        no_identity_selected(&request.directory)?;
        return Ok(());
    }
    check_setup_request(request, env, false)?;
    // A binding alone may precede identity generation. No unrelated evidence
    // can authorize recreating missing independent factors.
    if absent(&request.directory.join("setup-secrets"))? {
        no_identity_selected(&request.directory)?;
        return Ok(());
    }
    check_identity_locked(&request.directory, SetupIdentity::Derived(expected), false)?;
    check_derived_native(request, env, expected, settings)
}

pub(crate) fn runtime_setup_lease(root: &Path, identity: SetupIdentity<'_>) -> Result<File> {
    let lease = lock(root)?;
    check_runtime_setup_locked(root, identity)?;
    Ok(lease)
}

/// Offline projection must never manufacture a missing setup lock or identity.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn account_view_setup_lease(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: &DerivedSetupIdentity<'_>,
) -> Result<File> {
    let lease = lock_inner(&request.directory, false)?;
    if request.transport != TransportMode::Off {
        return Err(WalletError::Request);
    }
    check_setup_request(request, env, false)?;
    check_runtime_setup_locked(&request.directory, SetupIdentity::Derived(identity))?;
    Ok(lease)
}

fn check_runtime_setup_locked(root: &Path, identity: SetupIdentity<'_>) -> Result<()> {
    check_identity_locked(root, identity, false)?;
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    if matches!(identity, SetupIdentity::Derived(_))
        && status_locked(root, TransportMode::Off, None)?.state != SetupState::ReadyToReceive
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// Operator-selected immutable public history and worker roles. These are not
/// user-supplied grants, funding credentials, private expected answers or seeds.
pub struct SetupEnvironment<'a> {
    pub genesis: std::sync::Arc<ApplicationGenesis>,
    pub history_helper: &'a Path,
    pub engine_genesis: &'a Path,
    pub history_blocks: &'a Path,
    pub original_height: u64,
    pub archive_worker: ArchiveWorkerPin,
}
pub struct CreateWallet {
    pub command_id: [u8; 16],
    pub directory: PathBuf,
    pub transport: TransportMode,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupState {
    AwaitingServiceProtection,
    SaveRecoveryKit,
    CheckSavedKit,
    ReadyToReceive,
    ServiceUnavailable,
    MissingRecoveryFactor,
    RecoveryNeedsAttention,
}
pub struct SetupStatus {
    pub state: SetupState,
    pub directory: PathBuf,
    pub transport: TransportMode,
    /// True only for the provider challenges completed by this protection call.
    /// It does not promise the service will remain available afterward.
    pub service_protection_verified: bool,
}

pub(crate) fn private_directory(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
        || path.canonicalize().map_err(|_| WalletError::Permissions)? != path
    {
        return Err(WalletError::Permissions);
    }
    let m = fs::symlink_metadata(path).map_err(|_| WalletError::Permissions)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o700 {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
pub(crate) fn new_directory(path: &Path) -> Result<()> {
    private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
pub(crate) fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    crate::secret_store::refuse_managed(path)?;
    private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
    let m = fs::symlink_metadata(path).map_err(|_| WalletError::Permissions)?;
    if !m.is_file() || m.file_type().is_symlink() || m.nlink() != 1 {
        return Err(WalletError::Permissions);
    }
    Ok(Zeroizing::new(crate::secret_store::read_private(
        path, cap,
    )?))
}
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| WalletError::Crypto)?;
    let temporary = path
        .parent()
        .ok_or(WalletError::Permissions)?
        .join(format!(".setup-write-{}", hex::encode(nonce)));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| WalletError::Io)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| WalletError::Io)?;
    // Publish only the complete synchronized record. Interrupted temporary
    // records remain private evidence and cannot become a command or identity.
    let from = std::ffi::CString::new(temporary.as_os_str().as_encoded_bytes())
        .map_err(|_| WalletError::Permissions)?;
    let to = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| WalletError::Permissions)?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(WalletError::Io);
    }
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
fn retain(path: &Path, bytes: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) if read(path, bytes.len())?.as_slice() == bytes => Ok(()),
        Ok(_) => Err(WalletError::Request),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => write_new(path, bytes),
        Err(_) => Err(WalletError::Io),
    }
}
fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(WalletError::Io),
    }
}
fn lock(root: &Path) -> Result<File> {
    lock_inner(root, true)
}
/// Offline recovery capture keeps the original setup guard without creating a
/// missing lock, opening financial state, or reconciling services.
#[cfg(target_os = "linux")]
pub(crate) fn recovery_capture_lease(root: &Path) -> Result<File> {
    lock_inner(root, false)
}
fn lock_inner(root: &Path, create: bool) -> Result<File> {
    crate::secret_store::refuse_managed(root)?;
    setup_lock(root, create)
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn protected_setup_lease(root: &Path, vault_id: Id) -> Result<File> {
    if cec_abci::local_custody::read_marker(root).map_err(|_| WalletError::RecoveryGuarded)?
        != Some(vault_id)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    setup_lock(root, false)
}

fn setup_lock(root: &Path, create: bool) -> Result<File> {
    private_directory(root)?;
    let f = OpenOptions::new()
        .read(true)
        // Linux flock remains exclusive on a read-only existing descriptor.
        // Creation and the existing non-Linux behavior keep write access.
        .write(create || !cfg!(target_os = "linux"))
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("setup.lock"))
        .map_err(|_| WalletError::Io)?;
    let m = f.metadata().map_err(|_| WalletError::Io)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(f)
}
#[cfg(feature = "pndr-local-network-candidate")]
fn setup_identity_owner(root: &Path) -> Result<Id> {
    let secrets = read(&root.join("setup-secrets"), 224)?;
    if secrets.len() != 224 {
        return Err(WalletError::Artifact);
    }
    let seed = secrets[..32]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let secret = crate::nam_spending_secret(seed)?;
    Ok(cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    )
    .bytes())
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn derived_request_digest(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
) -> Result<Id> {
    Ok(Sha256::digest(request_bytes(request, env)?).into())
}

fn request_bytes(request: &CreateWallet, env: &SetupEnvironment<'_>) -> Result<Vec<u8>> {
    request_bytes_with_archive(request, env, &env.archive_worker)
}
fn request_bytes_with_archive(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    archive: &ArchiveWorkerPin,
) -> Result<Vec<u8>> {
    if request.command_id == [0; 16] || env.original_height == 0 {
        return Err(WalletError::Request);
    }
    encode_setup_request(request, env, archive, b"CEC-PNDR-SETUP\x01", None)
}

/// A distinct pre-recovery request can select genuine genesis-only bootstrap.
/// Full owner setup retains its nonzero-height and recovery requirements.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn protected_request_bytes(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
) -> Result<Vec<u8>> {
    if request.command_id == [0; 16] {
        return Err(WalletError::Request);
    }
    encode_setup_request(
        request,
        env,
        &env.archive_worker,
        b"CEC-PNDR-PROTECTED-INITIALIZATION\x01",
        None,
    )
}

/// The current allocated/selected account supplies its authenticated public
/// financial owner. This changes admission only; the canonical request bytes
/// and domain are identical to the ordinary protected initialization request.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn protected_request_bytes_for_owner(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    authenticated_owner: Id,
) -> Result<Vec<u8>> {
    if request.command_id == [0; 16] {
        return Err(WalletError::Request);
    }
    encode_setup_request(
        request,
        env,
        &env.archive_worker,
        b"CEC-PNDR-PROTECTED-INITIALIZATION\x01",
        Some(authenticated_owner),
    )
}

fn encode_setup_request(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    archive: &ArchiveWorkerPin,
    tag: &[u8],
    authenticated_owner: Option<Id>,
) -> Result<Vec<u8>> {
    #[cfg(feature = "pndr-local-network-candidate")]
    if env.genesis.ledger().descriptor().swaps_local() {
        let permit = env
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = if env.genesis.ledger().descriptor().swaps_s18_local() {
            cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
        } else if env.genesis.ledger().descriptor().swaps_s08_local() {
            cec_core::pndr_swaps_s08_binding::verify(&permit.manifest()["pndr_binding"])
        } else if env.genesis.ledger().descriptor().swaps_s09_local() {
            cec_core::pndr_swaps_s09_binding::verify(&permit.manifest()["pndr_binding"])
        } else if env.genesis.ledger().descriptor().swaps_s07_local() {
            cec_core::pndr_swaps_s07_binding::verify(&permit.manifest()["pndr_binding"])
        } else if env.genesis.ledger().descriptor().swaps_s06_local() {
            cec_core::pndr_swaps_s06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if env.genesis.ledger().descriptor().swaps_s05_local() {
            cec_core::pndr_swaps_s05_binding::verify(&permit.manifest()["pndr_binding"])
        } else {
            cec_core::pndr_swaps_s04_binding::verify(&permit.manifest()["pndr_binding"])
        }
        .map_err(|_| WalletError::Network)?;
        let owner = binding
            .owners
            .iter()
            .find(|owner| owner.owner_root == request.directory)
            .ok_or(WalletError::Network)?;
        let expected = &binding.workers["archive"];
        if archive.path != expected.path
            || archive.sha256 != expected.sha256
            || request.transport != TransportMode::Off
            || match authenticated_owner {
                Some(owner) => owner,
                None => setup_identity_owner(&request.directory)?,
            } != owner.owner_key
        {
            return Err(WalletError::Network);
        }
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let _ = authenticated_owner;
    let c = env.genesis.ledger().context();
    let mut out = tag.to_vec();
    out.extend(request.command_id);
    out.push(match request.transport {
        TransportMode::Off => 0,
        TransportMode::Tor => 1,
    });
    for id in [
        c.network,
        c.config,
        c.profile,
        env.genesis.ledger().genesis_hash(),
        env.genesis.engine_sha256(),
        archive.sha256,
    ] {
        out.extend(id);
    }
    out.extend(env.original_height.to_be_bytes());
    for path in [
        &request.directory,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        &archive.path,
    ] {
        let bytes = path.as_os_str().as_encoded_bytes();
        if !path.is_absolute() || bytes.len() > 4096 {
            return Err(WalletError::Request);
        }
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    }
    Ok(out)
}

const ARCHIVE_SELECTION_TAG: &[u8] = b"CEC-PNDR-SETUP-ARCHIVE-SELECTION\x01";
const SETUP_REQUEST_CAP: usize = 32768;
#[derive(Clone, PartialEq, Eq)]
struct SetupArchiveSelection {
    prior: Id,
    current: Id,
    original: [u8; 160],
    head: Id,
    generation: u64,
}
impl SetupArchiveSelection {
    fn encode(&self) -> Vec<u8> {
        let mut out = ARCHIVE_SELECTION_TAG.to_vec();
        out.extend(self.prior);
        out.extend(self.current);
        out.extend(self.original);
        out.extend(self.head);
        out.extend(self.generation.to_be_bytes());
        out
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        let mut d = pndr_recovery::Decoder::new(raw);
        if d.take(ARCHIVE_SELECTION_TAG.len())? != ARCHIVE_SELECTION_TAG {
            return Err(WalletError::Artifact);
        }
        let row = Self {
            prior: d.array()?,
            current: d.array()?,
            original: d.array()?,
            head: d.array()?,
            generation: d.u64()?,
        };
        d.end()?;
        if row.prior == row.current || row.head == [0; 32] {
            return Err(WalletError::Artifact);
        }
        Ok(row)
    }
}
fn archive_selection(root: &Path) -> Result<Option<SetupArchiveSelection>> {
    let path = root.join("setup-archive-selection");
    if absent(&path)? {
        Ok(None)
    } else {
        Ok(Some(SetupArchiveSelection::decode(&read(&path, 512)?)?))
    }
}
fn check_setup_request(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    create: bool,
) -> Result<()> {
    let expected = request_bytes(request, env)?;
    let path = request.directory.join("setup-command");
    if let Some(selected) = archive_selection(&request.directory)? {
        check_selected_setup_request(&request.directory, &expected, &selected)
    } else if create {
        retain(&path, &expected)
    } else if read(&path, expected.len())?.as_slice() == expected {
        Ok(())
    } else {
        Err(WalletError::Request)
    }
}
fn check_selected_setup_request(
    root: &Path,
    expected: &[u8],
    selected: &SetupArchiveSelection,
) -> Result<()> {
    if <Id>::from(Sha256::digest(&*read(
        &root.join("setup-command"),
        SETUP_REQUEST_CAP,
    )?)) != selected.prior
        || <Id>::from(Sha256::digest(expected)) != selected.current
        || read(&root.join("original"), 160)?.as_slice() != selected.original
    {
        return Err(WalletError::Request);
    }
    Ok(())
}
fn check_pre_enrollment_files(root: &Path) -> Result<()> {
    for name in [
        "recovery-backend",
        "identity-ready",
        "receive-key.cipher",
        "change-key.cipher",
        "owner-authorities",
        "receive-bundle",
        "change-bundle",
        "protection-context",
        "protection-ready",
        "protection-context-before-first-kit-history",
        "saved-kit-exported",
        "saved-kit-checked",
        "saved-kit-replacement-binding",
        "enrollment",
        "own-receive-enrollment",
        "writer-context",
    ] {
        if !absent(&root.join(name))? {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}
struct PreEnrollmentWallet {
    store: crate::wallet_store::WalletStore,
    original: [u8; 160],
    head: Id,
    generation: u64,
}
fn pre_enrollment_wallet(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
) -> Result<PreEnrollmentWallet> {
    use crate::wallet_store::WalletStore;
    use cec_abci::joint_head::{Context as JointContext, OpenedJointHead};
    check_pre_enrollment_files(&request.directory)?;
    let original: [u8; 160] = read(&request.directory.join("original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let c = env.genesis.ledger().context();
    let expected = JointContext {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: env.genesis.ledger().genesis_hash(),
    };
    let wallet = original[128..]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let indexed = request.directory.join("wallet/indexed-objects-v2");
    let head = OpenedJointHead::open(
        &request.directory.join("keyring"),
        &indexed.join("objects"),
        expected,
        wallet,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?;
    if head.requires_publication_archive()
        || head.replay_height().map_err(|_| WalletError::History)? != env.original_height
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let selected = head.selection_hash().map_err(|_| WalletError::History)?;
    let generation = head.generation().map_err(|_| WalletError::History)?;
    let mut store = WalletStore::open_joint(&indexed, head)?;
    let secrets = read(&request.directory.join("setup-secrets"), 224)?;
    if secrets.len() != 224
        || store.seed_copy()?.as_slice() != &secrets[..32]
        || pndr_recovery::joint_enrollment(&mut store)?.0 != original
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let m = store.metadata()?;
    if m.intent_count != 0
        || m.operation_count != 0
        || m.receipt_count != 0
        || m.active_ordinary != 0
        || m.seed_only_guard
        || m.contradiction_guard
        || m.completion.ordinary_open != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if store.nam_authority_state_present()?
        || !store.pndr_workflow_operations(None, 1)?.is_empty()
        || !store.pndr_send_commands(1)?.is_empty()
        || !store.inspection_locks()?.is_empty()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if store
        .joint_head()?
        .selection_hash()
        .map_err(|_| WalletError::History)?
        != selected
        || store.generation() != generation
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(PreEnrollmentWallet {
        store,
        original,
        head: selected,
        generation,
    })
}
fn retain_archive_selection(root: &Path, selection: &SetupArchiveSelection) -> Result<()> {
    if let Some(old) = archive_selection(root)? {
        if old != *selection {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    } else {
        write_new(&root.join("setup-archive-selection"), &selection.encode())
    }
}
/// Select one corrected immutable archive executable after a refused initial
/// enrollment. The exact original command, identity and selected wallet remain;
/// any backend, receiving/protection artifact or financial dispatch forbids it.
pub fn select_pre_enrollment_archive_worker(
    request: &CreateWallet,
    previous: &SetupEnvironment<'_>,
    corrected: &ArchiveWorkerPin,
) -> Result<()> {
    let _lock = lock(&request.directory)?;
    refuse_derived(&request.directory)?;
    if request.transport != TransportMode::Off {
        return Err(WalletError::RecoveryGuarded);
    }
    let prior = request_bytes(request, previous)?;
    if read(&request.directory.join("setup-command"), SETUP_REQUEST_CAP)?.as_slice() != prior {
        return Err(WalletError::Request);
    }
    PinnedArchiveWorker::pin(
        &previous.archive_worker.path,
        previous.archive_worker.sha256,
    )?;
    PinnedArchiveWorker::pin(&corrected.path, corrected.sha256)?;
    if previous.archive_worker.sha256 == corrected.sha256 {
        return Err(WalletError::Request);
    }
    let current = request_bytes_with_archive(request, previous, corrected)?;
    let checked = pre_enrollment_wallet(request, previous)?;
    let selection = SetupArchiveSelection {
        prior: Sha256::digest(&prior).into(),
        current: Sha256::digest(&current).into(),
        original: checked.original,
        head: checked.head,
        generation: checked.generation,
    };
    // One atomic selection, retained beside the immutable original command.
    // Keeping the wallet lease alive prevents a concurrent financial turn.
    check_pre_enrollment_files(&request.directory)?;
    if checked
        .store
        .joint_head()?
        .selection_hash()
        .map_err(|_| WalletError::JournalRollback)?
        != checked.head
    {
        return Err(WalletError::JournalRollback);
    }
    retain_archive_selection(&request.directory, &selection)?;
    Ok(())
}

fn status_locked(
    root: &Path,
    transport: TransportMode,
    live_context: Option<Id>,
) -> Result<SetupStatus> {
    let status = |state| SetupStatus {
        state,
        directory: root.to_path_buf(),
        transport,
        service_protection_verified: false,
    };
    if absent(&root.join("identity-ready"))? {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    let original = read(&root.join("original"), 160)?;
    if original.len() != 160
        || read(&root.join("identity-ready"), 32)?.as_slice()
            != Sha256::digest(original.as_slice()).as_slice()
    {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    if absent(&root.join("recovery-backend"))? {
        return Ok(status(SetupState::MissingRecoveryFactor));
    }
    if read(&root.join("recovery-backend"), 234)?.len() != 234 {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    if absent(&root.join("protection-ready"))? {
        return Ok(status(SetupState::AwaitingServiceProtection));
    }
    if read(&root.join("protection-ready"), 32)?.as_slice()
        != Sha256::digest(original.as_slice()).as_slice()
    {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    if absent(&root.join("protection-context"))? {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    let context: Id = read(&root.join("protection-context"), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    for name in ["receive-bundle", "change-bundle"] {
        if absent(&root.join(name))? {
            return Ok(status(SetupState::RecoveryNeedsAttention));
        }
    }
    let exported = root.join("saved-kit-exported");
    if absent(&exported)? {
        return Ok(status(SetupState::SaveRecoveryKit));
    }
    if read(&exported, 32)?.as_slice() != context.as_slice() {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    let checked = root.join("saved-kit-checked");
    if absent(&checked)? {
        return Ok(status(SetupState::CheckSavedKit));
    }
    if read(&checked, 32)?.as_slice() != context.as_slice() {
        return Ok(status(SetupState::RecoveryNeedsAttention));
    }
    Ok(SetupStatus {
        state: SetupState::ReadyToReceive,
        directory: root.to_path_buf(),
        transport,
        service_protection_verified: live_context == Some(context),
    })
}

/// Read the retained transition without creating a wallet or claiming current
/// provider availability. Ready means setup previously completed; only a live
/// protection handle reports a successful provider challenge from its call.
pub fn query_status(request: &CreateWallet, env: &SetupEnvironment<'_>) -> Result<SetupStatus> {
    query_status_inner(request, env, SetupIdentity::Legacy)
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn query_derived_status(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: &DerivedSetupIdentity<'_>,
    services: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<SetupStatus> {
    let _lock = lock(&request.directory)?;
    check_setup_request(request, env, false)?;
    check_identity_locked(&request.directory, SetupIdentity::Derived(identity), false)?;
    check_derived_native(request, env, identity, services)?;
    status_locked(&request.directory, request.transport, None)
}
fn query_status_inner(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: SetupIdentity<'_>,
) -> Result<SetupStatus> {
    let _lock = lock(&request.directory)?;
    check_identity_locked(&request.directory, identity, false)?;
    check_setup_request(request, env, false)?;
    status_locked(&request.directory, request.transport, None)
}

fn put_path(out: &mut Vec<u8>, path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute() || bytes.len() > 4096 {
        return Err(WalletError::Request);
    }
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
    Ok(())
}

fn put_pin(out: &mut Vec<u8>, pin: &crate::pndr_owner_runtime::PinnedFile) -> Result<()> {
    put_path(out, &pin.path)?;
    let hash: Id = hex::decode(&pin.sha256_hex)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    out.extend(hash);
    Ok(())
}

/// Exact replay identity is durable before bootstrap/provider operations. The
/// value commits authenticated enrollment and the selected local deployment;
/// it contains no secret bytes or mutable clock value.
pub(crate) fn protection_context(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
    history_trust: &Path,
    original: &Original,
    enrollment: &[u8],
) -> Result<Id> {
    // Preserve the original raw-reader checks and their refusal order.
    let request_digest = Sha256::digest(request_bytes(request, env)?).into();
    let prefix = protection_context_prefix(
        env,
        settings,
        history_trust,
        original,
        enrollment,
        request_digest,
    )?;
    let history_digest = Sha256::digest(read(history_trust, 262_144)?.as_slice()).into();
    let helper_digest =
        Sha256::digest(fs::read(env.history_helper).map_err(|_| WalletError::Io)?).into();
    protection_context_finish(prefix, settings, history_digest, helper_digest)
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
fn selected_protection_context(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
    history_trust: &Path,
    original: &Original,
    enrollment: &[u8],
    selected: &crate::protected_setup::SelectedOwner,
) -> Result<Id> {
    if request.command_id == [0; 16] || env.original_height == 0 {
        return Err(WalletError::Request);
    }
    // The protection context always committed the STANDARD setup tag, even
    // for selected custody. Only its owning reads change here, never the bytes.
    let request_digest = Sha256::digest(encode_setup_request(
        request,
        env,
        &env.archive_worker,
        b"CEC-PNDR-SETUP\x01",
        Some(selected.public_owner()?),
    )?)
    .into();
    let prefix = protection_context_prefix(
        env,
        settings,
        history_trust,
        original,
        enrollment,
        request_digest,
    )?;
    let history_digest = Sha256::digest(
        ProtectionCustody::Selected(selected)
            .read(&request.directory, history_trust, 262_144)?
            .as_slice(),
    )
    .into();
    let helper_digest =
        Sha256::digest(fs::read(env.history_helper).map_err(|_| WalletError::Io)?).into();
    protection_context_finish(prefix, settings, history_digest, helper_digest)
}

fn protection_context_prefix(
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
    history_trust: &Path,
    original: &Original,
    enrollment: &[u8],
    request_digest: Id,
) -> Result<Vec<u8>> {
    use crate::pndr_owner_runtime::ArchiveCodecSettings;
    let mut raw = b"CEC-S26-PROTECTION-CONTEXT\x01".to_vec();
    raw.extend(request_digest);
    raw.extend(Sha256::digest(original.0));
    raw.extend(Sha256::digest(enrollment));
    raw.extend(settings.required_until.to_be_bytes());
    raw.push(match settings.archive_codec {
        ArchiveCodecSettings::S28LocalV1 => 0x28,
        ArchiveCodecSettings::DposI5LocalV1 => 7,
    });
    for path in [
        &settings.endpoint_root,
        &settings.clock,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        history_trust,
    ] {
        put_path(&mut raw, path)?;
    }
    Ok(raw)
}

fn protection_context_finish(
    mut raw: Vec<u8>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
    history_digest: Id,
    helper_digest: Id,
) -> Result<Id> {
    raw.extend(history_digest);
    raw.extend(helper_digest);
    for pin in [
        &settings.enrollment,
        &settings.receive_enrollment,
        &settings.writer_context,
        &settings.original,
        &settings.recovery_backend,
        &settings.sender_key_cipher,
        &settings.discovery_original,
        &settings.discovery_key_cipher,
        &settings.archive_worker,
        &settings.archive_verifier,
        &settings.envelope_worker,
        &settings.provider_worker,
    ] {
        put_pin(&mut raw, pin)?;
    }
    raw.extend((settings.recipients.len() as u16).to_be_bytes());
    for (route, recipient) in &settings.recipients {
        raw.extend(route.as_bytes());
        put_pin(&mut raw, &recipient.enrollment)?;
        put_pin(&mut raw, &recipient.key_cipher)?;
    }
    Ok(Sha256::digest(&raw).into())
}

/// Prepare a fresh retained identity before public genesis allocation selection.
/// The public owner commitment conveys no wallet balance or spend authority.
pub fn prepare_wallet_identity(root: &Path) -> Result<Id> {
    let _lock = lock(root)?;
    refuse_derived(root)?;
    prepare_identity_locked(root, SetupIdentity::Legacy)?;
    let secrets = read(&root.join("setup-secrets"), 224)?;
    let seed: &[u8; 32] = secrets[..32]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let secret = crate::nam_spending_secret(seed)?;
    Ok(cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    )
    .bytes())
}
fn prepare_identity_locked(root: &Path, identity: SetupIdentity<'_>) -> Result<()> {
    check_identity_locked(root, identity, true)?;
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    if matches!(identity, SetupIdentity::Derived(_)) && absent(&root.join("setup-command"))? {
        return Err(WalletError::RecoveryGuarded);
    }
    let secrets_path = root.join("setup-secrets");
    if absent(&secrets_path)? {
        no_identity_selected(root)?;
        let leaf = match identity {
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            SetupIdentity::Derived(expected) => Some(expected.leaf.borrow_for_nam()),
            _ => None,
        };
        let secrets = generate_setup_secrets(leaf)?;
        write_new(&secrets_path, &secrets)?;
    }
    if read(&secrets_path, 224)?.len() != 224 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// One existing full setup aggregate; caller durably custodies it before use.
pub(crate) fn generate_setup_secrets(leaf: Option<&[u8; 32]>) -> Result<Zeroizing<Vec<u8>>> {
    let mut secrets = Zeroizing::new(vec![0; 96]);
    if let Some(leaf) = leaf {
        secrets[..32].copy_from_slice(leaf);
    }
    OsRng
        .try_fill_bytes(&mut secrets[if leaf.is_some() { 32 } else { 0 }..])
        .map_err(|_| WalletError::Crypto)?;
    for _ in 0..2 {
        let issuer = ContactIssuer::generate().map_err(|_| WalletError::Crypto)?;
        secrets.extend(issuer.export_owner_recovery().owner_recovery_bytes());
        secrets.extend(issuer.public_key().contact_exchange_bytes());
    }
    Ok(secrets)
}

/// Existing financial initialization through the chosen exact custody route.
/// No worker enrollment, retained plaintext original or owner readiness occurs.
pub(crate) fn initialize_financial(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    secrets: &[u8],
    identity: SetupIdentity<'_>,
    wrapping: Option<&age::x25519::Identity>,
) -> Result<(
    crate::wallet_v2::WalletV2,
    cec_abci::incremental::VerifiedIncremental,
    Original,
)> {
    if secrets.len() != 224 || request.transport != TransportMode::Off {
        return Err(WalletError::Request);
    }
    let wallet_dir = request.directory.join("wallet");
    let keyring = request.directory.join("keyring");
    let pages = request.directory.join("public-pages");
    if absent(&pages)? {
        new_directory(&pages)?;
    }
    let seed = Zeroizing::new(
        secrets[..32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    let paths = HistoryPaths {
        helper: env.history_helper,
        engine_genesis: env.engine_genesis,
        blocks: env.history_blocks,
        pages: &pages,
    };
    let (mut wallet, view) = if let Some(wrapping) = wrapping {
        pndr_import_history::create_or_resume_fresh_enrollment_with_identity(
            &wallet_dir,
            &keyring,
            seed,
            &env.genesis,
            &paths,
            env.original_height,
            wrapping,
        )?
    } else {
        pndr_import_history::create_or_resume_fresh_enrollment(
            &wallet_dir,
            &keyring,
            seed,
            &env.genesis,
            &paths,
            env.original_height,
        )?
    };
    if wallet.store.seed_copy()?.as_slice() != &secrets[..32] {
        return Err(WalletError::RecoveryGuarded);
    }
    check_store_identity(&mut wallet.store, identity)?;
    let original = pndr_recovery::joint_enrollment(&mut wallet.store)?;
    Ok((wallet, view, original))
}

/// Repeat the exact retained command after a lost reply/client reopen. A
/// changed command or context refuses; missing native state never creates a
/// replacement wallet. The local carrier cannot satisfy an explicit Tor choice.
pub fn create_wallet(request: &CreateWallet, env: &SetupEnvironment<'_>) -> Result<SetupStatus> {
    create_wallet_inner(request, env, SetupIdentity::Legacy)
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn create_derived_wallet(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: &DerivedSetupIdentity<'_>,
    services: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<SetupStatus> {
    create_wallet_with_services(request, env, SetupIdentity::Derived(identity), services)
}
fn create_wallet_inner(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: SetupIdentity<'_>,
) -> Result<SetupStatus> {
    create_wallet_with_services(request, env, identity, None)
}
fn create_wallet_with_services(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: SetupIdentity<'_>,
    _services: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<SetupStatus> {
    let _lock = lock(&request.directory)?;
    if matches!(identity, SetupIdentity::Legacy) {
        refuse_derived(&request.directory)?;
    }
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    if let SetupIdentity::Derived(expected) = identity {
        if derived_request_digest(request, env)? != expected.request_digest {
            return Err(WalletError::Request);
        }
        // Publish derived mode before even the setup command: every partial
        // derived state is already recognizable to legacy entrypoints.
        check_identity_locked(&request.directory, identity, true)?;
    }
    check_setup_request(request, env, true)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=REQUEST class={error}"))?;
    check_identity_locked(&request.directory, identity, true)?;
    if request.transport == TransportMode::Tor {
        return Err(WalletError::RecoveryGuarded);
    }
    if !absent(&request.directory.join("identity-ready"))? {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if let SetupIdentity::Derived(expected) = identity {
            check_derived_native(request, env, expected, _services)?;
        }
        return status_locked(&request.directory, request.transport, None);
    }
    let worker = PinnedArchiveWorker::pin(&env.archive_worker.path, env.archive_worker.sha256)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=PIN class={error}"))?;
    if let Some(selected) = archive_selection(&request.directory)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=SELECTION_RECORD class={error}"))?
    {
        if absent(&request.directory.join("recovery-backend"))? {
            let current = pre_enrollment_wallet(request, env).inspect_err(|error| {
                eprintln!("PNDR_SETUP_CREATE stage=PRE_ENROLLMENT_STATE class={error}")
            })?;
            if current.original != selected.original
                || current.head != selected.head
                || current.generation != selected.generation
            {
                eprintln!(
                    "PNDR_SETUP_CREATE stage=SELECTED_HEAD class={}",
                    WalletError::JournalRollback
                );
                return Err(WalletError::JournalRollback);
            }
        }
    }
    let root = &request.directory;
    prepare_identity_locked(root, identity)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=PREPARE_IDENTITY class={error}"))?;
    let secrets_path = root.join("setup-secrets");
    let secrets = read(&secrets_path, 224)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=READ_IDENTITY class={error}"))?;
    if secrets.len() != 224 {
        return Err(WalletError::RecoveryGuarded);
    }
    let (mut wallet, mut view, original) =
        initialize_financial(request, env, &secrets, identity, None).inspect_err(|error| {
            eprintln!("PNDR_SETUP_CREATE stage=OPEN_OR_RESUME class={error}")
        })?;
    retain(&root.join("original"), &original.0)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=RETAIN_ORIGINAL class={error}"))?;
    enroll_original_records(
        request,
        env,
        &mut wallet,
        &mut view,
        &original,
        &secrets,
        &worker,
        &ProtectionCustody::Legacy(identity),
    )?;
    status_locked(root, request.transport, None)
}

fn enroll_original_records(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    original: &Original,
    secrets: &[u8],
    worker: &PinnedArchiveWorker,
    custody: &ProtectionCustody<'_>,
) -> Result<()> {
    if secrets.len() != 224 {
        return Err(WalletError::Artifact);
    }
    let root = &request.directory;
    let backend = root.join("recovery-backend");
    if matches!(custody, ProtectionCustody::Legacy(_)) && absent(&backend)? {
        worker
            .enroll_original(original, &backend, root)
            .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=ENROLL class={error}"))?;
    }
    worker
        .recovery_public_key(original, &backend, root)
        .inspect_err(|error| eprintln!("PNDR_SETUP_CREATE stage=VERIFY_BACKEND class={error}"))?;
    let c = env.genesis.ledger().context();
    for role in 1..=2u8 {
        let context = |purpose| {
            Context::new(
                c.network,
                c.config,
                c.profile,
                env.genesis.ledger().genesis_hash(),
                purpose,
                role,
                1,
            )
            .map_err(|_| WalletError::Artifact)
        };
        let at = role as usize * 32;
        let seed = Zeroizing::new(
            <[u8; 32]>::try_from(&secrets[at..at + 32]).map_err(|_| WalletError::Artifact)?,
        );
        let cipher_path = root.join(if role == 1 {
            "receive-key.cipher"
        } else {
            "change-key.cipher"
        });
        if !custody.has(root, &cipher_path)? {
            let protected = worker.protect_delivery_key(
                original,
                &backend,
                &context(Purpose::Delivery)?,
                wallet.nam_owner()?.bytes(),
                &seed,
                root,
            )?;
            custody.retain(root, &cipher_path, protected.ciphertext(), 65536)?;
        }
        let cipher = custody.read(root, &cipher_path, 65536)?;
        let recovered = worker.recover_delivery_key(original, &backend, &cipher, root)?;
        let grant = recovered.grant();
        if grant.seed_copy().as_slice() != seed.as_slice()
            || grant.context() != &context(Purpose::Delivery)?
            || grant.association().recipient != wallet.nam_owner()?.bytes()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.pndr_enroll_delivery(view, &grant)?;
    }
    // Authenticated current genesis may already fund this fresh identity.
    // Enrollment never manufactures credit and cannot adopt outgoing locks.
    let locks = wallet.store.inspection_locks()?;
    if !locks.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut authorities = Zeroizing::new(b"CEC-S26-OWNER-AUTHORITIES\x01".to_vec());
    authorities.extend(original.0);
    authorities.extend(&secrets[96..]);
    let authority_path = root.join("owner-authorities");
    if !custody.has(root, &authority_path)? {
        let cipher = worker.protect_owner_record(original, &backend, &authorities, root)?;
        custody.retain(root, &authority_path, &cipher, 65536)?;
    }
    if worker
        .open_owner_record(
            original,
            &backend,
            &custody.read(root, &authority_path, 65536)?,
            root,
        )?
        .as_slice()
        != authorities.as_slice()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    custody.retain(
        root,
        &root.join("identity-ready"),
        &Sha256::digest(original.0),
        32,
    )
}

/// Continue original enrollment only with already retained independent backend
/// custody. No software identity is generated or read from the account tree.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn enroll_selected(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    selected: &crate::protected_setup::SelectedOwner,
) -> Result<()> {
    if request.directory != selected.directory()
        || request.transport != TransportMode::Off
        || env.original_height == 0
        || selected.secrets().len() != 224
    {
        return Err(WalletError::Request);
    }
    let _lease = selected.setup_lease()?;
    let root = &request.directory;
    let original = selected.original()?;
    let (mut wallet, mut view) = pndr_import_history::reopen_with_identity(
        &root.join("wallet"),
        &root.join("keyring"),
        &env.genesis,
        &root.join("public-pages"),
        selected.identity(),
    )?;
    selected.check_store(&mut wallet.store)?;
    if pndr_recovery::joint_enrollment(&mut wallet.store)?.0 != original.0 {
        return Err(WalletError::RecoveryGuarded);
    }
    selected.retain(&root.join("original"), &original.0, 160)?;
    let worker = selected.worker(&env.archive_worker)?;
    enroll_original_records(
        request,
        env,
        &mut wallet,
        &mut view,
        &original,
        selected.secrets(),
        &worker,
        &ProtectionCustody::Selected(selected),
    )
}

/// Contact authority is recovered only through the original software route.
/// Login or a replacement root cannot substitute for the saved scalar.
pub(crate) fn contact_issuers(original: &Original, plain: &[u8]) -> Result<[ContactIssuer; 2]> {
    let tag = b"CEC-S26-OWNER-AUTHORITIES\x01";
    if plain.len() != tag.len() + 160 + 128
        || !plain.starts_with(tag)
        || plain[tag.len()..tag.len() + 160] != original.0
    {
        return Err(WalletError::Artifact);
    }
    let read_issuer = |at: usize| -> Result<ContactIssuer> {
        let secret = plain[at..at + 32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let public = plain[at + 32..at + 64]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        ContactIssuer::import_owner_recovery(
            OwnerRecoveryMaterial::from_owner_recovery_bytes(secret),
            ContactPublicKey::parse(public).map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    };
    let at = tag.len() + 160;
    Ok([read_issuer(at)?, read_issuer(at + 64)?])
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
#[derive(Clone, Copy)]
enum S18ContactRole {
    InstalledChange,
    InstalledReceiving,
    PeerReceiving,
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
struct S18OwnedContact<'a> {
    selected: &'a crate::protected_setup::SelectedOwner,
    original: Original,
    context: Context,
    root: Id,
    bundle: Zeroizing<Vec<u8>>,
    archive: ArchiveWorkerPin,
    contact: cec_core::pndr_dpos_s06_binding::Worker,
    role: S18ContactRole,
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
impl<'a> S18OwnedContact<'a> {
    fn open(
        selected: &'a crate::protected_setup::SelectedOwner,
        genesis: &ApplicationGenesis,
        role: S18ContactRole,
    ) -> Result<Self> {
        use cec_core::pndr_dpos_s06_binding as route;

        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.dpos_s06_local()
                    && descriptor.network_admission_allowed()
                    && (permit.manifest()["schema_version"] == route::GUI_S18_AUTHORIZATION_SCHEMA
                        && permit.manifest()["pndr_binding"]["schema_version"] == route::GUI_S18_R1_BINDING_SCHEMA
                        || cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest()).is_ok())
            })
            .ok_or(WalletError::Network)?;
        let binding =
            route::verify(&permit.manifest()["pndr_binding"]).map_err(|_| WalletError::Network)?;
        let (owner_index, delivery_role, record, contact_offset) = match role {
            S18ContactRole::InstalledChange => (1, 2, "change-bundle", 192),
            S18ContactRole::InstalledReceiving => (1, 1, "receive-bundle", 128),
            S18ContactRole::PeerReceiving => (0, 1, "receive-bundle", 128),
        };
        let owner = &binding.owners[owner_index];
        if selected.directory() != owner.owner_root || selected.public_owner()? != owner.owner_key {
            return Err(WalletError::RecoveryGuarded);
        }
        let context = ledger.context();
        let context = Context::new(
            context.network,
            context.config,
            context.profile,
            ledger.genesis_hash(),
            Purpose::Delivery,
            delivery_role,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        let root: Id = selected.secrets()[contact_offset..contact_offset + 32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let bundle = selected.read(
            &selected.directory().join(record),
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )?;
        let archive = &binding.workers["archive"];
        Ok(Self {
            selected,
            original: selected.original()?,
            context,
            root,
            bundle,
            archive: ArchiveWorkerPin {
                path: archive.path.clone(),
                sha256: archive.sha256,
            },
            contact: binding.workers["contact"].clone(),
            role,
        })
    }

    fn issuer(&self) -> Result<ContactIssuer> {
        let archive = self.selected.worker(&self.archive)?;
        let directory = self.selected.directory();
        let authority = archive.open_owner_record(
            &self.original,
            &directory.join("recovery-backend"),
            &self
                .selected
                .read(&directory.join("owner-authorities"), 65536)?,
            directory,
        )?;
        let [receiving, change] = contact_issuers(&self.original, &authority)?;
        let issuer = match self.role {
            S18ContactRole::InstalledChange => change,
            S18ContactRole::InstalledReceiving | S18ContactRole::PeerReceiving => receiving,
        };
        if issuer.public_key().contact_exchange_bytes() != self.root {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(issuer)
    }
}

/// Sign the exact role-1 successor for the admitted installed owner.
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub(crate) fn sign_s22_installed_receiving(
    selected: &crate::protected_setup::SelectedOwner,
    genesis: &ApplicationGenesis,
    original_bundle: &[u8],
    body: &[u8],
    admit: impl FnOnce() -> Result<()>,
) -> Result<[u8; 64]> {
    let contact = S18OwnedContact::open(selected, genesis, S18ContactRole::InstalledReceiving)?;
    if contact.bundle.as_slice() != original_bundle {
        return Err(WalletError::RecoveryGuarded);
    }
    let issuer = contact.issuer()?;
    admit()?;
    issuer.sign_bundle(body).map_err(|_| WalletError::Crypto)
}

/// Extend only q's own change policy in the existing protected actor writer.
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub(crate) fn retain_s18_change_successor(
    selected: &crate::protected_setup::SelectedOwner,
    wallet: &mut crate::wallet_v2::WalletV2,
    genesis: &ApplicationGenesis,
    not_before: u64,
    valid_until: u64,
    trusted_now: u64,
    admit: impl Fn() -> Result<()>,
) -> Result<()> {
    let contact = S18OwnedContact::open(selected, genesis, S18ContactRole::InstalledChange)?;
    selected.check_store(&mut wallet.store)?;
    let worker = crate::pndr_send_contact::PinnedContactWorker::pin(
        &contact.contact.path,
        contact.contact.sha256,
    )?;
    wallet.pndr_retain_s18_owned_contact_successor(
        &worker,
        contact.root,
        &contact.context,
        &contact.bundle,
        not_before,
        valid_until,
        trusted_now,
        || contact.issuer(),
        admit,
    )
}

/// Issue the independently authenticated p owner's new receiving policy
/// under its stopped setup lease. It needs no financial writer or actor.
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub(crate) fn retain_s18_peer_receiving_successor(
    selected: &crate::protected_setup::SelectedOwner,
    genesis: &ApplicationGenesis,
    review: &crate::installed_setup::ManagedSuccessorView,
    trusted_now: u64,
    admit: impl Fn() -> Result<()>,
) -> Result<Vec<u8>> {
    let _lease = selected.setup_lease()?;
    s18_peer_receiving_successor(selected, genesis, review, trusted_now, Some(&admit))
}

/// The caller holds the protected setup lease. Intake may only use an
/// already issued, authenticated contact successor belonging to this peer.
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub(crate) fn read_s18_peer_receiving_successor(
    selected: &crate::protected_setup::SelectedOwner,
    genesis: &ApplicationGenesis,
    review: &crate::installed_setup::ManagedSuccessorView,
    trusted_now: u64,
) -> Result<()> {
    s18_peer_receiving_successor(selected, genesis, review, trusted_now, None).map(|_| ())
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
fn s18_peer_receiving_successor(
    selected: &crate::protected_setup::SelectedOwner,
    genesis: &ApplicationGenesis,
    review: &crate::installed_setup::ManagedSuccessorView,
    trusted_now: u64,
    admit_issuance: Option<&dyn Fn() -> Result<()>>,
) -> Result<Vec<u8>> {
    use crate::pndr_send_contact::CheckedReceivingPolicy;
    use crate::receiving_package::{ReceivingPackage, encode_history};
    use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;

    const TAG: &[u8] = b"CEC-GUI-S18-PEER-RECEIVE-SUCCESSOR\x01";
    const MAX: usize = TAG.len() + 32 + BUNDLE_BODY_LEN + 64;
    let contact = S18OwnedContact::open(selected, genesis, S18ContactRole::PeerReceiving)?;
    let prior = CheckedReceivingPolicy::verify_archival_original(
        &contact.bundle,
        contact.root,
        &contact.context,
    )?;
    let owner = selected.public_owner()?;
    if prior.destination() != owner
        || trusted_now < review.not_before
        || trusted_now >= review.valid_until
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let body = prior.s18_successor_body(review.not_before, review.valid_until)?;
    let mut header = TAG.to_vec();
    header.extend(review.proposal_sha256);
    let path = selected.directory().join("s18-peer-receiving-successor");
    let package = |record: &[u8]| {
        let signed = record
            .strip_prefix(header.as_slice())
            .ok_or(WalletError::RecoveryGuarded)?;
        if signed.get(..BUNDLE_BODY_LEN) != Some(body.as_slice()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let package = encode_history(&[contact.bundle.to_vec(), signed.to_vec()])?;
        ReceivingPackage::verify(
            &package,
            ContactPublicKey::parse(contact.root).map_err(|_| WalletError::Artifact)?,
            &contact.context,
            owner,
            trusted_now,
        )?;
        Ok(package)
    };
    if let Some(admit) = admit_issuance {
        admit()?;
    }
    if selected.has_record(&path)? {
        return package(&selected.read(&path, MAX)?);
    }
    let admit = admit_issuance.ok_or(WalletError::RecoveryGuarded)?;
    let issuer = contact.issuer()?;
    admit()?;
    let signature = issuer.sign_bundle(&body).map_err(|_| WalletError::Crypto)?;
    let mut record = header.clone();
    record.extend(&body);
    record.extend(signature);
    let output = package(&record)?;
    admit()?;
    selected.retain(&path, &record, MAX)?;
    Ok(output)
}

/// Only the funded-completion transition calls this. A signed receiving bundle
/// binds the actual provider arrangement, original spending address and recovery
/// locator. It is not returned by create_wallet before protection succeeds.
pub(crate) fn receiving_bundle(
    original: &Original,
    seed: &[u8],
    issuer: &ContactIssuer,
    role: u8,
    delivery: &[u8],
    recovery: &[u8],
    locator: Id,
    refs: crate::pndr_send_protection::EnrolledContactReferences,
    now: u64,
    until: u64,
) -> Result<Vec<u8>> {
    let b = receiving_bundle_body(
        original, seed, issuer, role, delivery, recovery, locator, refs, now, until,
    )?;
    let mut signed = b.clone();
    signed.extend(issuer.sign_bundle(&b).map_err(|_| WalletError::Crypto)?);
    Ok(signed)
}

pub(crate) fn receiving_bundle_body(
    original: &Original,
    seed: &[u8],
    issuer: &ContactIssuer,
    role: u8,
    delivery: &[u8],
    recovery: &[u8],
    locator: Id,
    refs: crate::pndr_send_protection::EnrolledContactReferences,
    now: u64,
    until: u64,
) -> Result<Vec<u8>> {
    use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
    if !matches!(role, 1 | 2)
        || delivery.len() != 1216
        || recovery.len() != 1216
        || now >= until
        || [refs.directory, refs.arrangement, refs.policy, locator].contains(&[0; 32])
    {
        return Err(WalletError::Request);
    }
    let seed: &[u8; 32] = seed.try_into().map_err(|_| WalletError::Artifact)?;
    let secret = crate::nam_spending_secret(seed)?;
    let owner = cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    );
    let mut b = b"PNDRS08B\x02".to_vec();
    b.extend(1u16.to_be_bytes());
    b.extend(issuer.public_key().contact_exchange_bytes());
    b.extend(&original.0[..128]);
    b.extend(1u64.to_be_bytes());
    b.extend([0; 32]);
    b.extend(now.to_be_bytes());
    b.extend(until.to_be_bytes());
    b.push(4);
    b.extend(owner.bytes());
    b.extend(1u64.to_be_bytes());
    b.extend(delivery);
    b.extend(1u64.to_be_bytes());
    b.extend(recovery);
    b.push(0);
    for suite in [0x647au16, 1, 3] {
        b.extend(suite.to_be_bytes());
    }
    for value in [refs.directory, refs.arrangement, refs.policy, locator] {
        b.extend(value);
    }
    b.push(1);
    if b.len() != BUNDLE_BODY_LEN {
        return Err(WalletError::Artifact);
    }
    Ok(b)
}

fn verify_retained_bundle(
    path: &Path,
    original: &Original,
    seed: &[u8],
    issuer: &ContactIssuer,
    role: u8,
    delivery: &[u8],
    recovery: &[u8],
    locator: Id,
    refs: crate::pndr_send_protection::EnrolledContactReferences,
    now: u64,
    until: u64,
) -> Result<()> {
    let retained = read(path, cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64)?;
    verify_retained_bundle_bytes(
        &retained, original, seed, issuer, role, delivery, recovery, locator, refs, now, until,
    )
}
fn verify_retained_bundle_bytes(
    retained: &[u8],
    original: &Original,
    seed: &[u8],
    issuer: &ContactIssuer,
    role: u8,
    delivery: &[u8],
    recovery: &[u8],
    locator: Id,
    refs: crate::pndr_send_protection::EnrolledContactReferences,
    now: u64,
    until: u64,
) -> Result<()> {
    use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
    if retained.len() != BUNDLE_BODY_LEN + 64 {
        return Err(WalletError::RecoveryGuarded);
    }
    let issued = u64::from_be_bytes(
        retained[211..219]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    if issued > now {
        return Err(WalletError::RecoveryGuarded);
    }
    let expected = receiving_bundle_body(
        original, seed, issuer, role, delivery, recovery, locator, refs, issued, until,
    )?;
    let signature: [u8; 64] = retained[BUNDLE_BODY_LEN..]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if &retained[..BUNDLE_BODY_LEN] != expected.as_slice()
        || issuer
            .public_key()
            .verify_bundle(&retained[..BUNDLE_BODY_LEN], &signature)
            .is_err()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// Created only after genuine native publication and challenged provider
/// receipts. It contains original artifact locations, never exportable keys.
pub struct ProtectedEnrollment {
    pub(crate) directory: PathBuf,
    pub(crate) trust: crate::pndr_recovery_kit::KitTrust,
    pub(crate) files: Vec<crate::pndr_recovery_kit::KitFileSource>,
    pub(crate) worker: ArchiveWorkerPin,
    pub(crate) context: Id,
}
fn mapped<T>(value: std::result::Result<T, impl Sized>) -> Result<T> {
    value.map_err(|_| WalletError::RecoveryGuarded)
}
fn work(root: &Path, label: &str) -> Result<PathBuf> {
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| WalletError::Crypto)?;
    Ok(root.join(format!("{label}-{}", hex::encode(nonce))))
}

/// Explicit trusted selected custody is distinct from every legacy setup path.
/// This enum is internal and never deserialized from operator configuration.
enum ProtectionCustody<'a> {
    Legacy(SetupIdentity<'a>),
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    Selected(&'a crate::protected_setup::SelectedOwner),
}
impl ProtectionCustody<'_> {
    fn read(&self, root: &Path, path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Legacy(_) => read(path, maximum),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            Self::Selected(selected) => {
                if path.starts_with(root) {
                    selected.read(path, maximum)
                } else {
                    if !crate::pndr_owner_services::installed_provider_projection(root, path) {
                        crate::protected_worker::require_tmpfs(
                            path.parent().ok_or(WalletError::Permissions)?,
                        )?;
                    }
                    read(path, maximum)
                }
            }
        }
    }
    fn pin(
        &self,
        root: &Path,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        maximum: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if matches!(self, Self::Legacy(_)) {
            return mapped(pin.private_bytes(maximum));
        }
        let bytes = self.read(root, &pin.path, maximum)?;
        if hex::encode(Sha256::digest(bytes.as_slice())) != pin.sha256_hex {
            return Err(WalletError::Artifact);
        }
        Ok(bytes)
    }
    fn has(&self, root: &Path, path: &Path) -> Result<bool> {
        match self {
            Self::Legacy(_) => Ok(!absent(path)?),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            Self::Selected(selected) => {
                if !path.starts_with(root) {
                    return Err(WalletError::Permissions);
                }
                selected.has_record(path)
            }
        }
    }
    fn retain(&self, root: &Path, path: &Path, bytes: &[u8], maximum: usize) -> Result<()> {
        match self {
            Self::Legacy(_) => retain(path, bytes),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            Self::Selected(selected) => {
                if !path.starts_with(root) {
                    return Err(WalletError::Permissions);
                }
                selected.retain(path, bytes, maximum)
            }
        }
    }
}

fn setup_services(
    root: &Path,
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
) -> Result<crate::pndr_owner_services::PndrOwnerServices> {
    setup_services_with_custody(
        root,
        env,
        settings,
        &ProtectionCustody::Legacy(SetupIdentity::Legacy),
    )
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn selected_services(
    selected: &crate::protected_setup::SelectedOwner,
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
) -> Result<crate::pndr_owner_services::PndrOwnerServices> {
    setup_services_with_custody(
        selected.directory(),
        env,
        settings,
        &ProtectionCustody::Selected(selected),
    )
}
fn setup_services_with_custody(
    root: &Path,
    env: &SetupEnvironment<'_>,
    settings: &crate::pndr_owner_runtime::ServiceSettings,
    custody: &ProtectionCustody<'_>,
) -> Result<crate::pndr_owner_services::PndrOwnerServices> {
    use crate::pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices, WorkerPin};
    let config = OwnerServiceConfig {
        current_local_plan: settings.current_local_plan.clone(),
        replacement_bootstrap: settings
            .replacement_bootstrap
            .as_ref()
            .map(|p| p.path.clone()),
        archive_codec: settings.archive_codec.into(),
        owner_root: root.to_path_buf(),
        original: settings.original.path.clone(),
        receive_enrollment: settings.receive_enrollment.path.clone(),
        recovery_backend: root.join("recovery-backend"),
        endpoint_root: settings.endpoint_root.clone(),
        writer_context: settings.writer_context.path.clone(),
        clock: settings.clock.clone(),
        recipients: settings
            .recipients
            .iter()
            .map(|(route, value)| {
                let id = hex::decode(route)
                    .map_err(|_| WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                custody.pin(root, &value.enrollment, 16384)?;
                custody.pin(root, &value.key_cipher, 65536)?;
                Ok((
                    id,
                    crate::pndr_owner_services::RecipientServiceConfig {
                        enrollment: value.enrollment.path.clone(),
                        key_cipher: value.key_cipher.path.clone(),
                    },
                ))
            })
            .collect::<Result<_>>()?,
        sender_key_cipher: settings.sender_key_cipher.path.clone(),
        discovery_original: settings.discovery_original.path.clone(),
        discovery_key_cipher: settings.discovery_key_cipher.path.clone(),
        archive_worker: mapped(settings.archive_worker.worker()).inspect_err(|error| {
            eprintln!("PNDR_SETUP_PROTECT stage=ARCHIVE_WORKER_PIN class={error}")
        })?,
        archive_verifier: mapped(settings.archive_verifier.worker()).inspect_err(|error| {
            eprintln!("PNDR_SETUP_PROTECT stage=ARCHIVE_VERIFIER_PIN class={error}")
        })?,
        envelope_worker: mapped(settings.envelope_worker.worker()).inspect_err(|error| {
            eprintln!("PNDR_SETUP_PROTECT stage=ENVELOPE_WORKER_PIN class={error}")
        })?,
        provider_worker: mapped(settings.provider_worker.worker()).inspect_err(|error| {
            eprintln!("PNDR_SETUP_PROTECT stage=PROVIDER_WORKER_PIN class={error}")
        })?,
        directory_floor: (settings.replacement_bootstrap.is_some()
            && settings.current_discovery_worker.is_some())
        .then(|| {
            root.join("keyring")
                .join(crate::pndr_owner_replacement::DIRECTORY_FLOOR)
        }),
        current_discovery_worker: settings
            .current_discovery_worker
            .as_ref()
            .map(|p| mapped(p.worker()))
            .transpose()?,
        history_helper: WorkerPin {
            path: env.history_helper.to_path_buf(),
            sha256: Sha256::digest(fs::read(env.history_helper).map_err(|_| WalletError::Io)?)
                .into(),
        },
        engine_genesis: env.engine_genesis.to_path_buf(),
        history_blocks: env.history_blocks.to_path_buf(),
        public_pages: root.join("public-pages"),
        required_until: settings.required_until,
    };
    match custody {
        ProtectionCustody::Legacy(_) => PndrOwnerServices::new(config, env.genesis.clone()),
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => PndrOwnerServices::new_protected(
            config,
            env.genesis.clone(),
            selected.service_custody(settings)?,
        ),
    }
}

/// Public identifiers of checked retained material; no secret or path escapes.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) struct CheckedDerivedMaterial {
    pub delivery: [Id; 2],
    pub contact: [Id; 2],
    pub recovery: Id,
    pub provider: Vec<Id>,
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn checked_derived_material(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    expected: &DerivedSetupIdentity<'_>,
    settings: Option<&crate::pndr_owner_runtime::ServiceSettings>,
) -> Result<CheckedDerivedMaterial> {
    let root = &request.directory;
    let _lease = lock(root)?;
    check_setup_request(request, env, false)?;
    check_identity_locked(root, SetupIdentity::Derived(expected), false)?;
    check_derived_native(request, env, expected, settings)?;
    if absent(&root.join("identity-ready"))? {
        return Err(WalletError::RecoveryGuarded);
    }
    let original = Original(
        read(&root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    if read(&root.join("identity-ready"), 32)?.as_slice() != Sha256::digest(original.0).as_slice() {
        return Err(WalletError::RecoveryGuarded);
    }
    let backend = root.join("recovery-backend");
    let archive = PinnedArchiveWorker::pin(&env.archive_worker.path, env.archive_worker.sha256)?;
    let recovery_public = archive.recovery_public_key(&original, &backend, root)?;
    let plain = archive.open_owner_record(
        &original,
        &backend,
        &read(&root.join("owner-authorities"), 65536)?,
        root,
    )?;
    let contacts = contact_issuers(&original, &plain)?;
    let secrets = read(&root.join("setup-secrets"), 224)?;
    let mut canonical = Zeroizing::new(b"CEC-S26-OWNER-AUTHORITIES\x01".to_vec());
    canonical.extend(original.0);
    canonical.extend(&secrets[96..]);
    if plain.as_slice() != canonical.as_slice() {
        return Err(WalletError::RecoveryGuarded);
    }
    let hash = |role: &[u8], bytes: &[u8]| -> Id {
        let mut hash = Sha256::new();
        hash.update(b"CEC-W03-CHECKED-MATERIAL\x01");
        hash.update(expected.association);
        hash.update((role.len() as u32).to_be_bytes());
        hash.update(role);
        hash.update(bytes);
        hash.finalize().into()
    };
    let mut delivery = [[0; 32]; 2];
    for (index, name) in ["receive-key.cipher", "change-key.cipher"]
        .into_iter()
        .enumerate()
    {
        let cipher = read(&root.join(name), 65536)?;
        let recovered = archive.recover_delivery_key(&original, &backend, &cipher, root)?;
        let grant = recovered.grant();
        let c = env.genesis.ledger().context();
        let context = Context::new(
            c.network,
            c.config,
            c.profile,
            env.genesis.ledger().genesis_hash(),
            Purpose::Delivery,
            index as u8 + 1,
            1,
        )
        .map_err(|_| WalletError::Artifact)?;
        if grant.seed_copy().as_slice() != &secrets[(index + 1) * 32..(index + 2) * 32]
            || grant.context() != &context
            || grant.association().recipient
                != crate::nam_owner_from_seed(expected.leaf.borrow_for_nam())?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        delivery[index] = hash(name.as_bytes(), &cipher);
    }
    let contact = [
        hash(
            b"receive-contact",
            &contacts[0].public_key().contact_exchange_bytes(),
        ),
        hash(
            b"change-contact",
            &contacts[1].public_key().contact_exchange_bytes(),
        ),
    ];
    let mut provider = Vec::new();
    if let Some(settings) = settings {
        // Reuse checked original provider authority, without a protection
        // challenge or any new readiness claim.
        setup_services(root, env, settings)?.connect()?;
        // The same production parser authenticates role/context references;
        // declarations do not supply service liveness or protection readiness.
        for pin in [&settings.enrollment, &settings.receive_enrollment] {
            let bytes = mapped(pin.private_bytes(16384))?;
            let (pair, receive, change) =
                mapped(crate::pndr_send_protection::enrollment_context(&bytes))?;
            if pair.original != original.0 {
                return Err(WalletError::Network);
            }
            for refs in [receive, change] {
                let mut ids = Vec::new();
                ids.extend(refs.directory);
                ids.extend(refs.arrangement);
                ids.extend(refs.policy);
                provider.push(hash(b"provider-context", &ids));
            }
        }
        provider.sort();
        provider.dedup();
    }
    Ok(CheckedDerivedMaterial {
        delivery,
        contact,
        recovery: hash(b"original-recovery", &recovery_public),
        provider,
    })
}

/// Complete the operator-sponsored setup through actual services. The operator
/// supplies enrolled paths/worker pins; normal users never supply grants or
/// choose replicas. Native CEC balance does not fund these service units.
pub fn protect_wallet(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: crate::pndr_owner_runtime::ServiceSettings,
    history_trust: PathBuf,
) -> Result<ProtectedEnrollment> {
    protect_wallet_inner(request, env, settings, history_trust, SetupIdentity::Legacy)
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn protect_derived_wallet(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    identity: &DerivedSetupIdentity<'_>,
    settings: crate::pndr_owner_runtime::ServiceSettings,
    history_trust: PathBuf,
) -> Result<ProtectedEnrollment> {
    protect_wallet_inner(
        request,
        env,
        settings,
        history_trust,
        SetupIdentity::Derived(identity),
    )
}
fn protect_wallet_inner(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: crate::pndr_owner_runtime::ServiceSettings,
    history_trust: PathBuf,
    identity: SetupIdentity<'_>,
) -> Result<ProtectedEnrollment> {
    protect_wallet_with_custody(
        request,
        env,
        settings,
        history_trust,
        ProtectionCustody::Legacy(identity),
    )
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn protect_selected(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: crate::pndr_owner_runtime::ServiceSettings,
    history_trust: PathBuf,
    selected: &crate::protected_setup::SelectedOwner,
) -> Result<ProtectedEnrollment> {
    protect_wallet_with_custody(
        request,
        env,
        settings,
        history_trust,
        ProtectionCustody::Selected(selected),
    )
}
fn protect_wallet_with_custody(
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: crate::pndr_owner_runtime::ServiceSettings,
    history_trust: PathBuf,
    custody: ProtectionCustody<'_>,
) -> Result<ProtectedEnrollment> {
    use crate::{
        pndr_recovery_kit::{KitFileRole as R, KitFileSource, KitTrust},
        pndr_send_protection as protection,
        wallet_store::WalletStore,
        wallet_v2::WalletV2,
    };
    use cec_abci::{
        incremental::VerifiedIncremental,
        joint_head::{Context as JointContext, OpenedJointHead},
    };
    let root = &request.directory;
    let descriptor = env.genesis.ledger().descriptor();
    if descriptor.dpos_s02_candidate() {
        #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
        return Err(WalletError::Network);
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        {
            let ProtectionCustody::Selected(selected) = &custody else {
                return Err(WalletError::Network);
            };
            let permit = descriptor
                .local_pndr_authorization()
                .filter(|permit| {
                    descriptor.network_admission_allowed() && permit.retained_live().is_some()
                })
                .ok_or(WalletError::Network)?;
            let binding = cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
                .map_err(|_| WalletError::Network)?;
            let owner = &binding.owners[0];
            let run = cec_core::pndr_dpos_s02_binding::run_for_endpoint(&owner.endpoint_root)
                .ok_or(WalletError::Network)?;
            if root != &owner.owner_root
                || selected.public_owner()? != owner.owner_key
                || settings.endpoint_root != owner.endpoint_root
                || env.history_blocks != run.join("history")
                || !matches!(
                    settings.archive_codec,
                    crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1
                )
                || settings
                    .current_local_plan
                    .as_ref()
                    .map(|plan| plan.path.as_path())
                    != Some(run.join("provider-setup-plan-p").as_path())
                || settings.replacement_bootstrap.is_some()
                || env.archive_worker.path != binding.workers["archive"].path
                || env.archive_worker.sha256 != binding.workers["archive"].sha256
            {
                return Err(WalletError::Network);
            }
            for (role, pin) in [
                ("archive", &settings.archive_worker),
                ("verifier", &settings.archive_verifier),
                ("envelope", &settings.envelope_worker),
                ("provider", &settings.provider_worker),
                (
                    "current_discovery",
                    settings
                        .current_discovery_worker
                        .as_ref()
                        .ok_or(WalletError::Network)?,
                ),
            ] {
                let expected = &binding.workers[role];
                if pin.path != expected.path || pin.sha256_hex != hex::encode(expected.sha256) {
                    return Err(WalletError::Artifact);
                }
            }
        }
    }
    let _lock = match &custody {
        ProtectionCustody::Legacy(identity) => {
            let lock = lock(root)?;
            check_identity_locked(root, *identity, false)?;
            check_setup_request(request, env, true)?;
            lock
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => {
            if selected.directory() != root || env.original_height == 0 {
                return Err(WalletError::Request);
            }
            selected.setup_lease()?
        }
    };
    if request.transport != TransportMode::Off
        || !custody.has(root, &root.join("identity-ready"))?
        || settings.original.path != root.join("original")
        || settings.recovery_backend.path != root.join("recovery-backend")
        || settings.sender_key_cipher.path != root.join("change-key.cipher")
        || settings.discovery_key_cipher.path != root.join("receive-key.cipher")
        || settings.receive_enrollment.path != settings.endpoint_root.join("own-receive-enrollment")
        || settings.enrollment.path != settings.endpoint_root.join("enrollment")
        || settings.writer_context.path
            != if root == Path::new(cec_core::pndr_wallet_s08_binding::OWNER_ROOT) {
                root.join("writer-context")
            } else {
                settings.endpoint_root.join("writer-context")
            }
    {
        return Err(WalletError::Request);
    }
    let original = Original(
        custody
            .pin(root, &settings.original, 160)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    if custody
        .read(root, &root.join("identity-ready"), 32)?
        .as_slice()
        != Sha256::digest(original.0).as_slice()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let enrollment = custody.pin(root, &settings.enrollment, 16384)?;
    let (pair, outgoing_refs, change_refs) = mapped(protection::enrollment_context(&enrollment))?;
    let receive_enrollment = custody.pin(root, &settings.receive_enrollment, 16384)?;
    let (receive_sender, recv_refs, _) =
        mapped(protection::enrollment_context(&receive_enrollment))?;
    if receive_sender != pair {
        return Err(WalletError::Network);
    }
    let mut own = pndr_recovery::Decoder::new(&receive_enrollment);
    if own.take(10)? != b"PNDRS17EN\x01" {
        return Err(WalletError::Artifact);
    }
    own.blob(4096)?;
    let own_recipient = cec_core::pndr_publication::Pair::parse_any(own.blob(4096)?)
        .map_err(|_| WalletError::Network)?;
    if own_recipient.original != original.0 {
        return Err(WalletError::Network);
    }
    let expected_capacity = match settings.archive_codec {
        crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1 => {
            cec_core::pndr_publication::Capacity::DposI5LocalV1
        }
        crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1 => {
            cec_core::pndr_publication::Capacity::S28LocalV1
        }
    };
    if pair.original != original.0 || pair.capacity != expected_capacity {
        return Err(WalletError::Network);
    }
    let operational_evidence = match &custody {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) if crate::receiver_endpoint::operational_owner(root) => {
            let evidence = crate::receiver_endpoint::reopen_custody(
                selected.records(), Sha256::digest(original.0).into(),
            )?;
            if evidence.enrollment()? != enrollment.as_slice() {
                return Err(WalletError::RecoveryGuarded);
            }
            Some(evidence)
        }
        _ => None,
    };
    if operational_evidence.is_none() {
        pndr_recovery::verify_s28_endpoint_authority(&settings.endpoint_root.join("c.sock"))?;
    }
    let receive = custody.read(root, &root.join("receive-key.cipher"), 65536)?;
    let mut outgoing_receive = None;
    if settings.recipients.len() > cec_nam::note::OUTPUTS {
        return Err(WalletError::Limit);
    }
    for (route, recipient) in &settings.recipients {
        let locator: cec_core::Id = hex::decode(route)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let key = custody.pin(root, &recipient.key_cipher, 65536)?;
        let enrolled = custody.pin(root, &recipient.enrollment, 16384)?;
        let (selected, refs, sender_refs) = mapped(protection::enrollment_context(&enrolled))?;
        if locator == [0; 32]
            || hex::encode(locator) != *route
            || <cec_core::Id>::from(Sha256::digest(key.as_slice())) != locator
            || selected != pair
            || sender_refs != change_refs
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if refs == outgoing_refs {
            outgoing_receive = Some(key);
        }
    }
    let outgoing_receive = outgoing_receive.ok_or(WalletError::RecoveryGuarded)?;
    let change = custody.pin(root, &settings.sender_key_cipher, 65536)?;
    custody.pin(root, &settings.writer_context, 40)?;
    if matches!(&custody, ProtectionCustody::Legacy(_)) {
        custody.pin(root, &settings.recovery_backend, 16384)?;
    }
    custody.pin(root, &settings.discovery_original, 16384)?;
    let archive = match &custody {
        ProtectionCustody::Legacy(_) => {
            PinnedArchiveWorker::pin(&env.archive_worker.path, env.archive_worker.sha256)?
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => selected.worker(&env.archive_worker)?,
    };
    let backend = root.join("recovery-backend");
    let issuers = contact_issuers(
        &original,
        &archive.open_owner_record(
            &original,
            &backend,
            &custody.read(root, &root.join("owner-authorities"), 65536)?,
            root,
        )?,
    )?;
    let protection_context = match &custody {
        ProtectionCustody::Legacy(_) => protection_context(
            request,
            env,
            &settings,
            &history_trust,
            &original,
            &enrollment,
        ),
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => selected_protection_context(
            request,
            env,
            &settings,
            &history_trust,
            &original,
            &enrollment,
            selected,
        ),
    }?;
    custody
        .retain(
            root,
            &root.join("protection-context"),
            &protection_context,
            32,
        )
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=CONTEXT class={error}"))?;
    let endpoint = settings.endpoint_root.clone();
    let required_until = settings.required_until;
    let services = setup_services_with_custody(root, env, &settings, &custody)
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=SERVICES_NEW class={error}"))?;
    let now = services
        .trusted_now()
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=CLOCK class={error}"))?;
    mapped(
        protection::check_enrollment_protection_with_endpoint_evidence(
            &endpoint.join("c.sock"),
            &enrollment,
            now,
            required_until,
            &outgoing_receive,
            &change,
            21,
            operational_evidence.as_ref(),
        )
        .inspect_err(|error| {
            // Closed fieldless verifier enum only; never log challenged evidence,
            // capability bytes, ciphertexts, owner paths or recovery factors.
            eprintln!("PNDR_SETUP_PROTECTION_CHECK scope=OUTGOING class={error:?}");
        }),
    )
    .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=OUTGOING_PROTECTION class={error}"))?;
    mapped(
        protection::check_enrollment_protection_with_endpoint_evidence(
            &endpoint.join("c.sock"),
            &receive_enrollment,
            services.trusted_now()?,
            required_until,
            &receive,
            &change,
            44,
            operational_evidence.as_ref(),
        )
        .inspect_err(|error| {
            eprintln!("PNDR_SETUP_PROTECTION_CHECK scope=OWN_RECEIVE class={error:?}");
        }),
    )
    .inspect_err(|error| {
        eprintln!("PNDR_SETUP_PROTECT stage=OWN_RECEIVE_PROTECTION class={error}")
    })?;
    let authority = services
        .connect()
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=CONNECT class={error}"))?;
    let indexed = root.join("wallet/indexed-objects-v2");
    let keyring = root.join("keyring");
    let c = env.genesis.ledger().context();
    let context = JointContext {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: env.genesis.ledger().genesis_hash(),
    };
    let wallet_identity = original.0[128..]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let head = match &custody {
        ProtectionCustody::Legacy(_) => mapped(OpenedJointHead::open_initial_publication(
            &keyring,
            &indexed.join("objects"),
            context,
            wallet_identity,
            authority.clone(),
        )),
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => {
            crate::financial_custody::open_initial_publication_joint_head(
                &root.join("wallet"),
                &keyring,
                context,
                wallet_identity,
                selected.identity(),
                authority.clone(),
            )
        }
    }
    .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=OPEN_HEAD class={error}"))?;
    let store = WalletStore::open_joint(&indexed, head)
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=OPEN_STORE class={error}"))?;
    let mut view = mapped(VerifiedIncremental::restore(
        &env.genesis,
        store.joint_head()?,
        &root.join("public-pages"),
    ))
    .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=RESTORE_VIEW class={error}"))?;
    let mut wallet = WalletV2::from_store(store);
    match &custody {
        ProtectionCustody::Legacy(identity) => check_store_identity(&mut wallet.store, *identity)?,
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        ProtectionCustody::Selected(selected) => selected.check_store(&mut wallet.store)?,
    }
    if !wallet.store.joint_head()?.requires_publication_archive() {
        services
            .bootstrap(&mut wallet, &mut view)
            .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=BOOTSTRAP class={error}"))?;
    }
    wallet
        .store
        .check_native_writable()
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=WRITER class={error}"))?;
    if pndr_recovery::joint_enrollment(&mut wallet.store)?.0 != original.0 {
        return Err(WalletError::Network);
    }
    let seed = wallet.store.seed_copy()?;
    let recovery = archive
        .recovery_public_key(&original, &backend, root)
        .inspect_err(|error| eprintln!("PNDR_SETUP_PROTECT stage=RECOVERY_KEY class={error}"))?;
    for (index, (cipher, refs)) in [(&receive, recv_refs), (&change, change_refs)]
        .into_iter()
        .enumerate()
    {
        let key = archive
            .recover_delivery_key(&original, &backend, cipher, root)
            .inspect_err(|error| {
                eprintln!("PNDR_SETUP_PROTECT stage=DELIVERY_KEY class={error}")
            })?;
        let name = if index == 0 {
            "receive-bundle"
        } else {
            "change-bundle"
        };
        // Issuance is retained exactly, including randomized signatures and the
        // original validity window. Reentry never changes the receiving identity.
        let path = root.join(name);
        let locator = Sha256::digest(cipher.as_slice()).into();
        if !custody.has(root, &path)? {
            let bytes = receiving_bundle(
                &original,
                seed.as_slice(),
                &issuers[index],
                index as u8 + 1,
                key.delivery_public(),
                &recovery,
                locator,
                refs,
                now,
                required_until,
            )?;
            custody.retain(
                root,
                &path,
                &bytes,
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
            )?;
        }
        verify_retained_bundle_bytes(
            &custody.read(root, &path, cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64)?,
            &original,
            seed.as_slice(),
            &issuers[index],
            index as u8 + 1,
            key.delivery_public(),
            &recovery,
            locator,
            refs,
            now,
            required_until,
        )?;
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    if let Some(permit) = descriptor.local_pndr_authorization()
        && cec_core::pndr_dpos_s06_binding::installed_payment_root(permit.manifest())
            .is_some_and(|run| {
                root.as_path() == cec_core::pndr_dpos_s06_binding::financial_owner_root(run, "q")
            })
    {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        let ProtectionCustody::Selected(_) = &custody else {
            return Err(WalletError::RecoveryGuarded);
        };
        let binding = cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        let contact = &binding.workers["contact"];
        let worker =
            crate::pndr_send_contact::PinnedContactWorker::pin(&contact.path, contact.sha256)?;
        let change_root = issuers[1].public_key().contact_exchange_bytes();
        let context = Context::new(
            c.network,
            c.config,
            c.profile,
            env.genesis.ledger().genesis_hash(),
            Purpose::Delivery,
            2,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        wallet.pndr_retain_native_change(
            &worker,
            change_root,
            &context,
            &services.native_change_bundle()?,
            services.trusted_now()?,
        )?;
    }
    drop((wallet, view));
    // A second challenge verifies real key/receipt retention after publication.
    mapped(protection::check_enrollment_protection_with_endpoint_evidence(
        &endpoint.join("c.sock"),
        &enrollment,
        services.trusted_now()?,
        required_until,
        &outgoing_receive,
        &change,
        21,
        operational_evidence.as_ref(),
    ))?;
    mapped(protection::check_enrollment_protection_with_endpoint_evidence(
        &endpoint.join("c.sock"),
        &receive_enrollment,
        services.trusted_now()?,
        required_until,
        &receive,
        &change,
        44,
        operational_evidence.as_ref(),
    ))?;
    custody.retain(
        root,
        &root.join("protection-ready"),
        &Sha256::digest(original.0),
        32,
    )?;
    let trust = KitTrust {
        original: original.0,
        receive_root: issuers[0].public_key().contact_exchange_bytes(),
        change_root: issuers[1].public_key().contact_exchange_bytes(),
        required_until,
        transport: request.transport,
    };
    let files = [
        (R::Enrollment, endpoint.join("own-receive-enrollment")),
        (R::ReceiveDiscovery, endpoint.join("own-receive-original")),
        (R::ChangeDiscovery, endpoint.join("sender-original")),
        (R::ReceiveKeyCipher, root.join("receive-key.cipher")),
        (R::ChangeKeyCipher, root.join("change-key.cipher")),
        (R::OwnerBootstrap, root.join("owner-authorities")),
        (R::HistoryTrust, history_trust),
        (R::ServiceRecovery, endpoint.join("original-recovery-kit")),
    ]
    .into_iter()
    .map(|(role, path)| KitFileSource { role, path })
    .collect();
    Ok(ProtectedEnrollment {
        directory: root.clone(),
        trust,
        files,
        worker: ArchiveWorkerPin {
            path: env.archive_worker.path.clone(),
            sha256: env.archive_worker.sha256,
        },
        context: protection_context,
    })
}

impl ProtectedEnrollment {
    /// The stage after this handle's successful provider challenges. A durable
    /// marker alone, including after process reopen, gives no live observation.
    pub fn status(&self) -> SetupStatus {
        status_locked(&self.directory, self.trust.transport, Some(self.context)).unwrap_or(
            SetupStatus {
                state: SetupState::RecoveryNeedsAttention,
                directory: self.directory.clone(),
                transport: self.trust.transport,
                service_protection_verified: false,
            },
        )
    }
    /// Original public trust card for independently saved kit verification.
    /// It contains no software factor or native spending secret.
    pub fn recovery_card(&self) -> crate::pndr_recovery_kit::KitTrust {
        self.trust.clone()
    }
    pub fn save_recovery_kit(
        &self,
        output: PathBuf,
    ) -> Result<crate::pndr_recovery_kit::KitArtifact> {
        use crate::pndr_recovery_kit::*;
        let _lock = lock(&self.directory)?;
        if read(&self.directory.join("protection-context"), 32)?.as_slice()
            != self.context.as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut files: Vec<_> = self
            .files
            .iter()
            .map(|s| KitFileSource {
                role: s.role,
                path: s.path.clone(),
            })
            .collect();
        let enrollment_path = &files
            .iter()
            .find(|s| s.role == KitFileRole::Enrollment)
            .ok_or(WalletError::Artifact)?
            .path;
        let replacement = enrollment_path
            .parent()
            .ok_or(WalletError::Permissions)?
            .join("original-replacement-bootstrap");
        let mut binding = vec![0];
        if !absent(&replacement)? {
            let raw = read(&replacement, crate::pndr_owner_replacement::MAX_BOOTSTRAP)?;
            let (pair, _, _) = mapped(crate::pndr_send_protection::enrollment_context(&read(
                enrollment_path,
                16_384,
            )?))?;
            crate::pndr_owner_replacement::check_original(&raw, &pair, self.trust.required_until)?;
            binding[0] = 1;
            binding.extend(Sha256::digest(raw.as_slice()));
            files.push(KitFileSource {
                role: KitFileRole::ReplacementBootstrap,
                path: replacement,
            });
        }
        // The first saved kit fixes the presence and exact pre-loss authority.
        // Re-export cannot add replacement credentials to an old enrollment.
        retain(
            &self.directory.join("saved-kit-replacement-binding"),
            &binding,
        )?;
        let request = KitExportRequest {
            trust: self.trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            software_backend: self.directory.join("recovery-backend"),
            files,
            worker: ArchiveWorkerPin {
                path: self.worker.path.clone(),
                sha256: self.worker.sha256,
            },
            output,
            workspace: work(&self.directory, "kit-export")?,
        };
        let artifact = SoftwareRecoveryKitV1::export(&request)?;
        retain(&self.directory.join("saved-kit-exported"), &self.context)?;
        Ok(artifact)
    }
    /// The user reselects the actual saved copy. Only successful read-back of
    /// its identities and covered encrypted factors exposes the receiving bundle.
    pub fn check_saved_kit(&self, kit: PathBuf) -> Result<PathBuf> {
        use crate::pndr_recovery_kit::*;
        let _lock = lock(&self.directory)?;
        if read(&self.directory.join("saved-kit-exported"), 32)?.as_slice()
            != self.context.as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        SoftwareRecoveryKitV1::self_check(&KitCheckRequest {
            trust: self.trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: kit.clone(),
            worker: ArchiveWorkerPin {
                path: self.worker.path.clone(),
                sha256: self.worker.sha256,
            },
            workspace: work(&self.directory, "kit-check")?,
        })?;
        // The kit's randomized ciphertext can change on an independent export.
        // Successful self-check binds this stage to the unchanged enrollment.
        retain(&self.directory.join("saved-kit-checked"), &self.context)?;
        Ok(self.directory.join("receive-bundle"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn pre_enrollment_archive_selection_is_exact_immutable_and_stage_bounded() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let prior = b"retained initial setup context and old archive pin";
        let current = b"same setup context and explicitly corrected archive pin";
        write_new(&root.join("setup-command"), prior).unwrap();
        let original = [7; 160];
        write_new(&root.join("original"), &original).unwrap();
        let selection = SetupArchiveSelection {
            prior: Sha256::digest(prior).into(),
            current: Sha256::digest(current).into(),
            original,
            head: [9; 32],
            generation: 0,
        };
        check_pre_enrollment_files(&root).unwrap();
        retain_archive_selection(&root, &selection).unwrap();
        retain_archive_selection(&root, &selection).unwrap();
        let retained = read(&root.join("setup-archive-selection"), 512).unwrap();
        let decoded = SetupArchiveSelection::decode(&retained).unwrap();
        assert_eq!(decoded.generation, 0);
        assert_eq!(decoded.encode(), retained.as_slice());
        let mut invalid_head = selection.clone();
        invalid_head.head = [0; 32];
        assert!(SetupArchiveSelection::decode(&invalid_head.encode()).is_err());
        let mut same_requests = selection.clone();
        same_requests.current = same_requests.prior;
        assert!(SetupArchiveSelection::decode(&same_requests.encode()).is_err());
        check_selected_setup_request(&root, current, &decoded).unwrap();
        assert!(check_selected_setup_request(&root, prior, &decoded).is_err());
        assert!(
            check_selected_setup_request(&root, b"different network or command context", &decoded)
                .is_err()
        );
        let mut changed = selection.clone();
        changed.current = [5; 32];
        assert!(retain_archive_selection(&root, &changed).is_err());
        assert_eq!(
            read(&root.join("setup-command"), 32768).unwrap().as_slice(),
            prior
        );
        assert_eq!(
            read(&root.join("setup-archive-selection"), 512)
                .unwrap()
                .as_slice(),
            retained.as_slice()
        );
        for name in [
            "recovery-backend",
            "identity-ready",
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
            "protection-context",
            "saved-kit-checked",
        ] {
            write_new(&root.join(name), b"progressed stage").unwrap();
            assert!(check_pre_enrollment_files(&root).is_err());
            fs::remove_file(root.join(name)).unwrap();
        }
        let mut invalid = retained.to_vec();
        invalid.push(0);
        assert!(SetupArchiveSelection::decode(&invalid).is_err());
    }

    #[test]
    fn setup_command_reentry_and_identity_replacement_refuse() {
        let root = std::env::temp_dir().join(format!("cec-s26-setup-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join("command");
        retain(&path, b"original request").unwrap();
        retain(&path, b"original request").unwrap();
        assert!(retain(&path, b"changed request").is_err());
        let original = Original([3; 160]);
        let mut plain = Zeroizing::new(b"CEC-S26-OWNER-AUTHORITIES\x01".to_vec());
        plain.extend(original.0);
        for _ in 0..2 {
            let issuer = ContactIssuer::generate().unwrap();
            plain.extend(issuer.export_owner_recovery().owner_recovery_bytes());
            plain.extend(issuer.public_key().contact_exchange_bytes());
        }
        assert!(contact_issuers(&original, &plain).is_ok());
        *plain.last_mut().unwrap() ^= 1;
        assert!(contact_issuers(&original, &plain).is_err());
        assert!(contact_issuers(&Original([4; 160]), &plain).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn offline_projection_lock_never_creates_missing_retained_lock() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        assert!(lock_inner(&root, false).is_err());
        assert!(!root.join("setup.lock").exists());
        let lease = lock(&root).unwrap();
        assert!(lock_inner(&root, false).is_err());
        drop(lease);
        let retained = lock_inner(&root, false).unwrap();
        assert!(lock_inner(&root, false).is_err());
        #[cfg(target_os = "linux")]
        assert_eq!(
            unsafe { libc::fcntl(retained.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
            libc::O_RDONLY
        );
        drop(retained);
        assert!(lock_inner(&root, false).is_ok());
    }

    #[test]
    fn durable_stage_without_live_check_does_not_claim_receive_ready() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let original = [7; 160];
        write_new(&root.join("original"), &original).unwrap();
        write_new(&root.join("identity-ready"), &Sha256::digest(original)).unwrap();
        assert_eq!(
            status_locked(&root, TransportMode::Off, None)
                .unwrap()
                .state,
            SetupState::MissingRecoveryFactor
        );
        write_new(&root.join("recovery-backend"), &[1; 234]).unwrap();
        assert_eq!(
            status_locked(&root, TransportMode::Off, None)
                .unwrap()
                .state,
            SetupState::AwaitingServiceProtection
        );
        let context = [9; 32];
        write_new(&root.join("protection-context"), &context).unwrap();
        write_new(&root.join("protection-ready"), &Sha256::digest(original)).unwrap();
        write_new(&root.join("receive-bundle"), b"retained").unwrap();
        write_new(&root.join("change-bundle"), b"retained").unwrap();
        assert_eq!(
            status_locked(&root, TransportMode::Off, Some(context))
                .unwrap()
                .state,
            SetupState::SaveRecoveryKit
        );
        write_new(&root.join("saved-kit-exported"), &context).unwrap();
        assert_eq!(
            status_locked(&root, TransportMode::Off, Some(context))
                .unwrap()
                .state,
            SetupState::CheckSavedKit
        );
        write_new(&root.join("saved-kit-checked"), &context).unwrap();
        let local = status_locked(&root, TransportMode::Off, None).unwrap();
        assert_eq!(local.state, SetupState::ReadyToReceive);
        assert!(!local.service_protection_verified);
        let verified = status_locked(&root, TransportMode::Off, Some(context)).unwrap();
        assert_eq!(verified.state, SetupState::ReadyToReceive);
        assert!(verified.service_protection_verified);
    }

    #[test]
    fn retained_bundle_replay_checks_body_window_and_signature() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let path = root.join("bundle");
        let original = Original([3; 160]);
        let seed = [4; 32];
        let issuer = ContactIssuer::generate().unwrap();
        let delivery = [5; 1216];
        let recovery = [6; 1216];
        let locator = [7; 32];
        let refs = crate::pndr_send_protection::EnrolledContactReferences {
            directory: [8; 32],
            arrangement: [9; 32],
            policy: [10; 32],
        };
        let signed = receiving_bundle(
            &original, &seed, &issuer, 1, &delivery, &recovery, locator, refs, 11, 25,
        )
        .unwrap();
        write_new(&path, &signed).unwrap();
        assert!(
            verify_retained_bundle(
                &path, &original, &seed, &issuer, 1, &delivery, &recovery, locator, refs, 12, 25,
            )
            .is_ok()
        );
        assert!(
            verify_retained_bundle(
                &path, &original, &seed, &issuer, 1, &delivery, &recovery, locator, refs, 12, 26,
            )
            .is_err()
        );
        assert!(
            verify_retained_bundle(
                &path, &original, &seed, &issuer, 1, &delivery, &recovery, locator, refs, 10, 25,
            )
            .is_err()
        );
    }
}

#[cfg(all(test, feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "pndr_owner_setup_derived_tests.rs"]
mod derived_tests;
