//! Owner-private software recovery packaging. The bundled software credential
//! is spending-equivalent and is NOT encrypted at rest. A checksum is not
//! encryption; local and recovery credentials are alternative recovery routes.
//!
//! This module authenticates an original enrollment kit. It never contacts a
//! provider, opens a wallet writer, proves availability or claims currentness.
use crate::{
    Result, WalletError,
    wallet_store::pndr_recovery::{Original, PinnedArchiveWorker},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"CECS26KIT\x02";
const MANIFEST: &[u8] = b"CEC-S26-KIT-MANIFEST\x02";
const MAX_FILE: usize = 262_144;
const MAX_KIT: usize = 3 * 1024 * 1024;

#[path = "selected_spending/kit_scope.rs"]
mod selected_scope;

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Off,
    Tor,
}

/// Independent original trust, never a latest-head answer. Do not derive this
/// expectation from an untrusted kit being checked.
#[derive(Clone, PartialEq, Eq)]
pub struct KitTrust {
    pub original: [u8; 160],
    pub receive_root: [u8; 32],
    pub change_root: [u8; 32],
    pub required_until: u64,
    pub transport: TransportMode,
}

/// Fixed original bootstrap roles. None is a local wallet/keyring, current
/// cursor, per-payment list, latest object list or expected financial state.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum KitFileRole {
    Enrollment = 1,
    ReceiveDiscovery = 2,
    ChangeDiscovery = 3,
    ReceiveKeyCipher = 4,
    ChangeKeyCipher = 5,
    OwnerBootstrap = 6,
    HistoryTrust = 7,
    RequestBootstrap = 8,
    ServiceRecovery = 9,
    /// Original, pre-loss replacement enrollment and scoped service authority.
    ReplacementBootstrap = 10,
}
impl KitFileRole {
    fn parse(n: u8) -> Result<Self> {
        Ok(match n {
            1 => Self::Enrollment,
            2 => Self::ReceiveDiscovery,
            3 => Self::ChangeDiscovery,
            4 => Self::ReceiveKeyCipher,
            5 => Self::ChangeKeyCipher,
            6 => Self::OwnerBootstrap,
            7 => Self::HistoryTrust,
            8 => Self::RequestBootstrap,
            9 => Self::ServiceRecovery,
            10 => Self::ReplacementBootstrap,
            _ => return Err(WalletError::Artifact),
        })
    }
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Enrollment => "enrollment",
            Self::ReceiveDiscovery => "receive-discovery",
            Self::ChangeDiscovery => "change-discovery",
            Self::ReceiveKeyCipher => "receive-key-cipher",
            Self::ChangeKeyCipher => "change-key-cipher",
            Self::OwnerBootstrap => "owner-bootstrap",
            Self::HistoryTrust => "history-trust",
            Self::RequestBootstrap => "request-bootstrap",
            Self::ServiceRecovery => "service-recovery",
            Self::ReplacementBootstrap => "replacement-bootstrap",
        }
    }
}
pub struct KitFileSource {
    pub role: KitFileRole,
    pub path: PathBuf,
}
pub struct ArchiveWorkerPin {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}
pub enum RecoveryFactor {
    SoftwareRecoveryKitV1,
    LoginOnly,
    Unsupported,
}
pub struct KitExportRequest {
    pub trust: KitTrust,
    pub factor: RecoveryFactor,
    pub software_backend: PathBuf,
    pub files: Vec<KitFileSource>,
    pub worker: ArchiveWorkerPin,
    /// Must be absent, with an existing owner-private parent.
    pub output: PathBuf,
    /// Must be absent. Owned captures are retained here on failure too.
    pub workspace: PathBuf,
}
pub struct KitCheckRequest {
    pub trust: KitTrust,
    pub factor: RecoveryFactor,
    pub kit: PathBuf,
    pub worker: ArchiveWorkerPin,
    pub workspace: PathBuf,
}
pub struct KitImportRequest {
    pub check: KitCheckRequest,
    pub destination: PathBuf,
}
pub struct KitArtifact {
    pub path: PathBuf,
}
/// Unauthenticated public identity DATA read from the retained kit. A caller
/// accepting a replacement kit cannot detect replacement without a separately
/// trusted original recovery card or identity fingerprint.
pub struct KitIdentity {
    pub trust: KitTrust,
}
pub struct KitCheckReport {
    pub kit: PathBuf,
    pub read_back_authenticated: bool,
    pub original_files: usize,
    pub transport: TransportMode,
}
/// Independent intended account, supplied by trusted root/path/native context.
/// None of these fields may be selected by the kit under examination.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedKitAccount {
    pub owner: [u8; 32],
    pub network: [u8; 32],
    pub config: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
    /// Original setup association, including its original identity data.
    pub association: [u8; 32],
}
/// Nonsecret material identities using the original W03 catalog hash domain.
pub struct CheckedKitMaterial {
    pub delivery: [[u8; 32]; 2],
    pub contact: [[u8; 32]; 2],
    pub recovery: [u8; 32],
    pub provider: Vec<[u8; 32]>,
}
pub struct BoundKitCheckReport {
    pub report: KitCheckReport,
    pub material: CheckedKitMaterial,
    pub roles: Vec<KitFileRole>,
}
pub struct SoftwareRecoveryKitV1;

/// Authenticated selected-account custody. Constructed by the coordinator after
/// vault/allocation checks; neither a managed marker nor kit DATA creates it.
/// Recovery requires this retained authenticated vault, not merely the password.
pub(crate) struct ProtectedKitCustody<'a> {
    pub(crate) vault_id: [u8; 32],
    pub(crate) trust: &'a KitTrust,
    pub(crate) expected: &'a ExpectedKitAccount,
    pub(crate) credential: &'a crate::protected_worker::OriginalBackendCredential,
    pub(crate) identity: &'a age::x25519::Identity,
    pub(crate) records: &'a crate::protected_records::SelectedRecordKey,
    pub(crate) authority_root: &'a Path,
}

/// Holds plaintext original inputs only on authenticated tmpfs, for exactly the
/// lifetime of the guarded restore. It cannot be converted into a disk path.
pub(crate) struct ProtectedKitInputs {
    workspace: crate::protected_worker::MemoryWorkspace,
    pub(crate) report: BoundKitCheckReport,
}
impl ProtectedKitInputs {
    pub(crate) fn path(&self) -> &Path {
        self.workspace.path()
    }
}

/// Checked original coordinator inputs at one fixed B04 private destination.
/// This grants no current writer, FENCE, signing, or financial readiness.
/// Dropping it preserves the retained inputs, including failed/uncertain work.
pub struct OriginalServiceInputs {
    directory: PathBuf,
}
impl OriginalServiceInputs {
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

pub(crate) fn check_b04_service_context(
    genesis: &cec_abci::genesis::ApplicationGenesis,
    expected: &ExpectedKitAccount,
    role: &str,
    worker: &ArchiveWorkerPin,
) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    if !descriptor.dpos_b04_local()
        || !descriptor.network_admission_allowed()
        || expected.association == [0; 32]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let context = genesis.ledger().context();
    if [
        expected.network,
        expected.config,
        expected.profile,
        expected.genesis,
    ] != [
        context.network,
        context.config,
        context.profile,
        genesis.ledger().genesis_hash(),
    ] {
        return Err(WalletError::RecoveryGuarded);
    }
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(WalletError::RecoveryGuarded)?;
    if permit.manifest()["schema_version"] != cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let binding = cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let (name, root) = match role {
        "p" => ("alice", cec_core::pndr_dpos_b04_binding::OWNER_ROOT),
        "q" => ("bob", cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT),
        _ => return Err(WalletError::RecoveryGuarded),
    };
    let owner = binding
        .owners
        .iter()
        .find(|owner| owner.owner == name)
        .ok_or(WalletError::RecoveryGuarded)?;
    let archive = binding
        .workers
        .get("archive")
        .ok_or(WalletError::RecoveryGuarded)?;
    if owner.owner_key != expected.owner
        || owner.owner_root.as_os_str() != Path::new(root).as_os_str()
        || owner.endpoint_root.as_os_str()
            != Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
                .join(role)
                .as_os_str()
        || archive.path != worker.path
        || archive.sha256 != worker.sha256
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn service_input_bound(name: &std::ffi::OsStr) -> Result<usize> {
    Ok(match name.to_str().ok_or(WalletError::Artifact)? {
        "original" => 160,
        "software-backend" => 234,
        "enrollment" | "service-recovery" => 16384,
        "receive-discovery" | "change-discovery" => 4096,
        "history-trust" => crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
        "receive-key-cipher"
        | "change-key-cipher"
        | "owner-bootstrap"
        | "request-bootstrap"
        | "replacement-bootstrap" => 65536,
        "kit-materialized" => 64,
        _ => return Err(WalletError::Artifact),
    })
}

fn retain_service_inputs(inputs: &Path, destination: &Path) -> Result<()> {
    let names = |directory: &Path| -> Result<std::collections::BTreeSet<std::ffi::OsString>> {
        fs::read_dir(directory)
            .map_err(|_| WalletError::Io)?
            .map(|entry| {
                entry
                    .map(|entry| entry.file_name())
                    .map_err(|_| WalletError::Io)
            })
            .collect()
    };
    let selected = names(inputs)?;
    if !selected.contains(std::ffi::OsStr::new("kit-materialized"))
        || read_physical(&inputs.join("kit-materialized"), 64)?.as_slice()
            != b"CEC-S26-ORIGINAL-INPUTS-ONLY\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            crate::pndr_owner_setup::private_directory(destination)?;
            if names(destination)? != selected {
                return Err(WalletError::RecoveryGuarded);
            }
            for name in &selected {
                let max = service_input_bound(name)?;
                if read(&destination.join(name), max)? != read_physical(&inputs.join(name), max)? {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            new_directory(destination)?;
            for name in selected
                .iter()
                .filter(|name| name.as_os_str() != std::ffi::OsStr::new("kit-materialized"))
            {
                let bytes = read_physical(&inputs.join(name), service_input_bound(name)?)?;
                write(&destination.join(name), &bytes)?;
            }
            // A partial import cannot masquerade as a completed original set.
            write(
                &destination.join("kit-materialized"),
                &read_physical(&inputs.join("kit-materialized"), 64)?,
            )?;
        }
        Err(_) => return Err(WalletError::Permissions),
    }
    Ok(())
}

pub(crate) fn retain_b04_service_inputs(
    inputs: &Path,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    expected: &ExpectedKitAccount,
    role: &str,
    worker: &ArchiveWorkerPin,
) -> Result<OriginalServiceInputs> {
    check_b04_service_context(genesis, expected, role, worker)?;
    crate::protected_worker::require_tmpfs(inputs)?;
    let original: [u8; 160] = read_physical(&inputs.join("original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if original[..128]
        != [
            expected.network,
            expected.config,
            expected.profile,
            expected.genesis,
        ]
        .concat()
        || original[128..] == [0; 32]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let history = crate::pndr_owner_restore::CurrentHistorySourceV2::decode(
        &read_physical(
            &inputs.join("history-trust"),
            crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
        )?,
        &original,
    )?;
    if history.profile != cec_core::pndr_dpos_b04_binding::PROFILE {
        return Err(WalletError::RecoveryGuarded);
    }
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    crate::pndr_owner_setup::private_directory(root)?;
    crate::protected_worker::require_tmpfs(root)?;
    let imports = root.join("imports");
    let owner = imports.join(role);
    for directory in [&imports, &owner] {
        match fs::symlink_metadata(directory) {
            Ok(_) => crate::pndr_owner_setup::private_directory(directory)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => new_directory(directory)?,
            Err(_) => return Err(WalletError::Permissions),
        }
    }
    let directory = owner.join("originals");
    retain_service_inputs(inputs, &directory)?;
    Ok(OriginalServiceInputs { directory })
}

fn material_hash(association: &[u8; 32], role: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-W03-CHECKED-MATERIAL\x01");
    hash.update(association);
    hash.update((role.len() as u32).to_be_bytes());
    hash.update(role);
    hash.update(bytes);
    hash.finalize().into()
}
fn provider_material(association: &[u8; 32], enrollment: &[u8]) -> Result<Vec<[u8; 32]>> {
    let (_, receive, change) = crate::pndr_send_protection::enrollment_context(enrollment)
        .map_err(|_| WalletError::Artifact)?;
    Ok([receive, change]
        .into_iter()
        .map(|refs| {
            let mut ids = Vec::with_capacity(96);
            ids.extend(refs.directory);
            ids.extend(refs.arrangement);
            ids.extend(refs.policy);
            material_hash(association, b"provider-context", &ids)
        })
        .collect())
}
fn expected_grant(
    grant: &crate::pndr_envelope::DeliveryGrant,
    expected: &ExpectedKitAccount,
) -> Result<()> {
    let context = grant.context();
    if grant.association().recipient != expected.owner
        || context.network() != expected.network
        || context.config() != expected.config
        || context.profile() != expected.profile
        || context.genesis() != expected.genesis
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn supported(factor: &RecoveryFactor) -> Result<()> {
    match factor {
        RecoveryFactor::SoftwareRecoveryKitV1 => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}
fn valid_trust(t: &KitTrust) -> Result<()> {
    if t.original.chunks_exact(32).any(|id| id == [0; 32])
        || t.receive_root == [0; 32]
        || t.change_root == [0; 32]
        || t.required_until == 0
    {
        return Err(WalletError::Artifact);
    }
    cec_crypto::pndr_contacts::ContactPublicKey::parse(t.receive_root)
        .map_err(|_| WalletError::Artifact)?;
    cec_crypto::pndr_contacts::ContactPublicKey::parse(t.change_root)
        .map_err(|_| WalletError::Artifact)?;
    Ok(())
}
fn safe_path(path: &Path) -> Result<()> {
    crate::secret_store::refuse_managed(path)?;
    safe_path_physical(path)
}
fn safe_path_physical(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
    {
        return Err(WalletError::Permissions);
    }
    for ancestor in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(ancestor).map_err(|_| WalletError::Permissions)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(WalletError::Permissions);
        }
    }
    let m = fs::symlink_metadata(path.parent().ok_or(WalletError::Permissions)?)
        .map_err(|_| WalletError::Permissions)?;
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    safe_path(path)?;
    read_physical(path, max)
}
fn read_physical(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    safe_path_physical(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| WalletError::Permissions)?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.len() > max as u64
    {
        return Err(WalletError::Permissions);
    }
    Ok(Zeroizing::new(crate::secret_store::read_private(
        path, max,
    )?))
}
fn new_directory(path: &Path) -> Result<()> {
    safe_path(path)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Permissions)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    safe_path(path)?;
    write_physical(path, bytes)
}
fn write_physical(path: &Path, bytes: &[u8]) -> Result<()> {
    safe_path_physical(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Permissions)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?;
    out.extend(n.to_be_bytes());
    out.extend(bytes);
    Ok(())
}
fn check_backend(raw: &[u8], t: &KitTrust) -> Result<()> {
    if raw.len() != 234
        || !raw.starts_with(b"PNDRS12K\x02")
        || raw[9..169] != t.original
        || raw[169] != 2
    {
        return Err(WalletError::Encryption);
    }
    Ok(())
}
struct Checked {
    backend: Zeroizing<Vec<u8>>,
    files: Vec<(KitFileRole, Zeroizing<Vec<u8>>)>,
}
fn required(files: &[(KitFileRole, Zeroizing<Vec<u8>>)]) -> Result<()> {
    // The original owner bootstrap and public-history trust are essential too.
    // ServiceRecovery contains the original provider recovery credentials.
    // Optional request and replacement bootstraps are original enrollment
    // material too. Their absence never authorizes a post-loss upgrade.
    if files.len() < 8
        || files.len() > 10
        || files.windows(2).any(|p| p[0].0 >= p[1].0)
        || files
            .iter()
            .take(7)
            .enumerate()
            .any(|(i, p)| p.0 as usize != i + 1)
        || !files
            .iter()
            .any(|(role, _)| *role == KitFileRole::ServiceRecovery)
        || files
            .iter()
            .any(|(_, b)| b.is_empty() || b.len() > MAX_FILE)
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn encode_trust(t: &KitTrust, out: &mut Vec<u8>) {
    out.extend(t.original);
    out.extend(t.receive_root);
    out.extend(t.change_root);
    out.extend(t.required_until.to_be_bytes());
    out.push(match t.transport {
        TransportMode::Off => 0,
        TransportMode::Tor => 1,
    });
}
fn manifest(trust: &KitTrust, c: &Checked) -> Result<Zeroizing<Vec<u8>>> {
    valid_trust(trust)?;
    required(&c.files)?;
    check_backend(&c.backend, trust)?;
    let mut m = Zeroizing::new(MANIFEST.to_vec());
    encode_trust(trust, &mut m);
    m.extend(Sha256::digest(c.backend.as_slice()));
    m.push(c.files.len() as u8);
    for (role, raw) in &c.files {
        m.push(*role as u8);
        m.extend((raw.len() as u32).to_be_bytes());
        m.extend(Sha256::digest(raw.as_slice()));
    }
    Ok(m)
}
struct Reader<'a> {
    raw: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn trust(&mut self) -> Result<KitTrust> {
        let original = self
            .take(160)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let receive_root = self
            .take(32)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let change_root = self
            .take(32)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let required_until = u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        let transport = match self.take(1)?[0] {
            0 => TransportMode::Off,
            1 => TransportMode::Tor,
            _ => return Err(WalletError::Artifact),
        };
        let trust = KitTrust {
            original,
            receive_root,
            change_root,
            required_until,
            transport,
        };
        valid_trust(&trust)?;
        Ok(trust)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(n).ok_or(WalletError::Limit)?;
        let b = self
            .raw
            .get(self.offset..end)
            .ok_or(WalletError::Artifact)?;
        self.offset = end;
        Ok(b)
    }
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize;
        if n == 0 || n > cap {
            return Err(WalletError::Limit);
        }
        self.take(n)
    }
}

fn file(checked: &Checked, role: KitFileRole) -> Result<&[u8]> {
    checked
        .files
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, b)| b.as_slice())
        .ok_or(WalletError::Artifact)
}
fn catalog(r: &mut Reader<'_>) -> Result<crate::pndr_send_protection::CatalogEnrollment> {
    Ok(crate::pndr_send_protection::CatalogEnrollment {
        network: r.array()?,
        service: r.array()?,
        key: r.array()?,
        failure_domain: r.array()?,
        namespace: r.array()?,
        account: r.array()?,
        policy: r.array()?,
        catalog: r.array()?,
        config: r.array()?,
        max_events: r.number()?,
    })
}
#[derive(Clone, Copy)]
struct CapabilityBounds {
    object: u32,
    bytes: u64,
    objects: u32,
}
impl CapabilityBounds {
    fn contained_by(self, read: Self) -> bool {
        self.object <= read.object && self.bytes <= read.bytes && self.objects <= read.objects
    }
}

/// Authenticate an original, finite declared capability. These are immutable
/// grant limits, not evidence of available provider credit or current readiness.
fn catalog_capability(
    raw: &[u8],
    capacity: cec_core::pndr_publication::Capacity,
    expected: &crate::pndr_send_protection::CatalogEnrollment,
    generation: u64,
    right: u8,
) -> Result<CapabilityBounds> {
    use cec_core::pndr_publication::Capacity;
    let prefix: &[u8] = match capacity {
        Capacity::S28LocalV1 => b"PNDRS09C\x03",
        Capacity::DposI5LocalV1 => b"PNDRS09C\x04",
    };
    if raw.len() != 226
        || &raw[..9] != prefix
        || !matches!(right, 1 | 2)
        || raw[9..41] != expected.network
        || raw[41..73] != expected.service
        || raw[73..105] != expected.namespace
        || raw[137] != right
        || generation == 0
        || raw[154..162] != generation.to_be_bytes()
    {
        return Err(WalletError::Artifact);
    }
    let limits = CapabilityBounds {
        object: u32::from_be_bytes(
            raw[138..142]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
        bytes: u64::from_be_bytes(
            raw[142..150]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
        objects: u32::from_be_bytes(
            raw[150..154]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
    };
    let (objects_limit, bytes_limit) = match capacity {
        Capacity::S28LocalV1 | Capacity::DposI5LocalV1 => (
            cec_core::pndr_publication::S28Local::NAMESPACE_OBJECTS,
            cec_core::pndr_publication::S28Local::NAMESPACE_BYTES,
        ),
    };
    if limits.object == 0
        || limits.object as usize > capacity.max_object()
        || limits.objects == 0
        || limits.objects > objects_limit
        || limits.bytes == 0
        || limits.bytes > bytes_limit
        || u64::from(limits.object) > limits.bytes
    {
        return Err(WalletError::Artifact);
    }
    cec_core::pndr_send_protection::verify_service_signature(
        expected.key,
        b"CEC-PNDR-S09-AUTH\x01",
        1,
        &raw[..162],
        &raw[162..],
    )
    .map_err(|_| WalletError::RecoveryGuarded)?;
    Ok(limits)
}

/// Verify the original capability signatures and their exact declared contexts.
/// No provider is contacted and no available/current catalog is inferred here.
fn discovery_original(
    raw: &[u8],
    pair: &cec_core::pndr_publication::Pair,
    contexts: &[crate::pndr_send_protection::CatalogEnrollment],
    scope: usize,
) -> Result<[CapabilityBounds; 2]> {
    let mut r = Reader { raw, offset: 0 };
    if r.take(10)? != b"PNDRS17RK\x01" {
        return Err(WalletError::Artifact);
    }
    let mut limits = Vec::new();
    for domain in 0..2 {
        let path = std::str::from_utf8(r.blob(1000)?).map_err(|_| WalletError::Permissions)?;
        let endpoint = Path::new(path);
        if !endpoint.is_absolute()
            || endpoint
                .components()
                .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
        {
            return Err(WalletError::Permissions);
        }
        let expected = &contexts[domain * 2 + scope];
        for id in [
            expected.network,
            expected.key,
            expected.namespace,
            expected.catalog,
            expected.config,
            expected.account,
            expected.policy,
        ] {
            if r.array::<32>()? != id {
                return Err(WalletError::Network);
            }
        }
        if r.number()? != expected.max_events {
            return Err(WalletError::Artifact);
        }
        let generation = r.number()?;
        if generation == 0 {
            return Err(WalletError::Artifact);
        }
        let discover = r.take(243)?;
        if &discover[..9] != b"PNDRS11C\x01"
            || discover[9..41] != expected.network
            || discover[41..73] != expected.service
            || discover[73..105] != expected.namespace
            || discover[105..137] != expected.catalog
            || discover[169..177] != generation.to_be_bytes()
            || discover[177] != 1
            || !(1..=8).contains(&discover[178])
        {
            return Err(WalletError::Artifact);
        }
        cec_core::pndr_send_protection::verify_service_signature(
            expected.key,
            b"CEC-PNDR-S11-AUTH\x01",
            1,
            &discover[..179],
            &discover[179..],
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let read = r.take(226)?;
        limits.push(catalog_capability(
            read,
            pair.capacity,
            expected,
            generation,
            2,
        )?);
    }
    if r.offset != raw.len() {
        return Err(WalletError::Artifact);
    }
    limits.try_into().map_err(|_| WalletError::Artifact)
}
fn original_catalog_records(raw: &[u8]) -> Result<[(&[u8], &[u8]); 2]> {
    let mut r = Reader { raw, offset: 0 };
    if r.take(10)? != b"PNDRS17RK\x01" {
        return Err(WalletError::Artifact);
    }
    let mut one =
        || -> Result<(&[u8], &[u8])> { Ok((r.blob(1000)?, r.take(7 * 32 + 16 + 243 + 226)?)) };
    let out = [one()?, one()?];
    if r.offset != raw.len() {
        return Err(WalletError::Artifact);
    }
    Ok(out)
}
fn check_outgoing_pair(
    sender: &cec_core::pndr_publication::Pair,
    recipient: &cec_core::pndr_publication::Pair,
) -> Result<()> {
    if recipient.capacity != sender.capacity
        || recipient.original[..128] != sender.original[..128]
        || recipient
            .domains
            .iter()
            .zip(&sender.domains)
            .any(|(receive, send)| receive.service != send.service || receive.key != send.key)
    {
        return Err(WalletError::Network);
    }
    Ok(())
}
/// Finite original-envelope structural walk. Nested role grant validation is
/// performed by the provider's existing original recovery decoder at actual
/// setup/restore readiness. Here no truncation, unknown role family, missing
/// catalog dependency or trailing data can pass as a complete local backup.
fn service_recovery_structure(
    raw: &[u8],
    sender: &cec_core::pndr_publication::Pair,
    contexts: &[crate::pndr_send_protection::CatalogEnrollment],
    change: &[u8],
    association: Option<&[u8; 32]>,
) -> Result<Vec<[u8; 32]>> {
    use cec_core::pndr_publication::{Capacity, Pair};
    if raw.len() > 16 * 1024 {
        return Err(WalletError::Limit);
    }
    let mut r = Reader { raw, offset: 0 };
    if r.take(10)? != b"PNDRS19SK\x01" {
        return Err(WalletError::Artifact);
    }
    if Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)? != *sender {
        return Err(WalletError::Network);
    }
    // The service kit describes the outgoing recipient, which can be another
    // owner. Own receiving authority was checked independently above; it cannot
    // be substituted by this peer's catalog or key material.
    let recipient = Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)?;
    check_outgoing_pair(sender, &recipient)?;
    let mut outgoing_contexts = contexts.to_vec();
    let mut outgoing_puts = Vec::new();
    let mut outgoing_receive = Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    let change = original_catalog_records(change)?;
    let prefix: &[u8] = match sender.capacity {
        Capacity::S28LocalV1 => b"PNDRS09C\x03",
        Capacity::DposI5LocalV1 => b"PNDRS09C\x04",
    };
    for domain in 0..2 {
        if r.array::<32>()? != contexts[domain * 2].failure_domain {
            return Err(WalletError::Network);
        }
        if r.blob(1000)? != change[domain].0 || r.take(709)? != change[domain].1 {
            return Err(WalletError::Network);
        }
        let journal = r.take(444)?;
        if !journal.starts_with(b"PNDRJ12I\x01") {
            return Err(WalletError::Artifact);
        }
        for right in [1, 3] {
            let cap = r.take(370)?;
            if !cap.starts_with(b"PNDRJ12C\x01") || cap[305] != right {
                return Err(WalletError::Artifact);
            }
        }
        if r.take(1)? != [3] {
            return Err(WalletError::Artifact);
        }
        for _ in 0..3 {
            let put = r.take(226)?;
            if !put.starts_with(prefix) || put[137] != 1 {
                return Err(WalletError::Artifact);
            }
        }
        let count = r.take(1)?[0];
        if { !(3..=8).contains(&count) } {
            return Err(WalletError::Limit);
        }
        for _ in 0..count {
            let permission = r.take(338)?;
            if !permission.starts_with(b"PNDRS10C\x01") || !(1..=3).contains(&permission[273]) {
                return Err(WalletError::Artifact);
            }
        }
        let endpoint = r.blob(1000)?;
        let record = r.take(709)?;
        blob(&mut outgoing_receive, endpoint)?;
        outgoing_receive.extend(record);
        let mut original = Reader {
            raw: record,
            offset: 0,
        };
        let receiving = crate::pndr_send_protection::CatalogEnrollment {
            network: original.array()?,
            key: original.array()?,
            namespace: original.array()?,
            catalog: original.array()?,
            config: original.array()?,
            account: original.array()?,
            policy: original.array()?,
            max_events: original.number()?,
            service: recipient.domains[domain].service,
            failure_domain: contexts[domain * 2].failure_domain,
        };
        if receiving.network != sender.original[..32]
            || receiving.key != recipient.domains[domain].key
            || receiving.max_events == 0
            || receiving.max_events > sender.capacity.max_catalog_events() as u64
            || [
                receiving.namespace,
                receiving.catalog,
                receiving.config,
                receiving.account,
                receiving.policy,
            ]
            .contains(&[0; 32])
            || receiving.namespace == contexts[domain * 2 + 1].namespace
        {
            return Err(WalletError::Network);
        }
        outgoing_contexts[domain * 2] = receiving;
        let receiving = &outgoing_contexts[domain * 2];
        let generation = &record[232..240];
        let put = r.take(226)?;
        let current_generation =
            u64::from_be_bytes(generation.try_into().map_err(|_| WalletError::Artifact)?);
        outgoing_puts.push(catalog_capability(
            put,
            sender.capacity,
            receiving,
            current_generation,
            1,
        )?);
        for right in [1, 2] {
            let permission = r.take(338)?;
            if !permission.starts_with(b"PNDRS10C\x01")
                || permission[273] != right
                || permission[9..41] != receiving.network
                || permission[41..73] != receiving.service
                || permission[73..105] != receiving.namespace
                || permission[137..169] != receiving.account
                || permission[169..201] != receiving.policy
                || permission[201..233] != put[105..137]
                || permission[233..265] != [0; 32]
                || &permission[265..273] != generation
                || right == 1 && permission[105..137] != put[105..137]
            {
                return Err(WalletError::Artifact);
            }
            cec_core::pndr_send_protection::verify_service_signature(
                receiving.key,
                b"CEC-PNDR-S10-AUTH\x01",
                1,
                &permission[..274],
                &permission[274..],
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        }
    }
    if r.offset != raw.len() {
        return Err(WalletError::Artifact);
    }
    let reads = discovery_original(&outgoing_receive, &recipient, &outgoing_contexts, 0)?;
    for (put, read) in outgoing_puts.into_iter().zip(reads) {
        if !put.contained_by(read) {
            return Err(WalletError::Artifact);
        }
    }
    let mut provider = Vec::new();
    if let Some(association) = association {
        // Reuse the production enrollment reference derivation on the exact
        // outgoing contexts authenticated above, preserving original identity.
        let mut enrollment = b"PNDRS17EN\x01".to_vec();
        blob(
            &mut enrollment,
            &sender.encode().map_err(|_| WalletError::Artifact)?,
        )?;
        blob(
            &mut enrollment,
            &recipient.encode().map_err(|_| WalletError::Artifact)?,
        )?;
        for e in &outgoing_contexts {
            for id in [
                e.network,
                e.service,
                e.key,
                e.failure_domain,
                e.namespace,
                e.account,
                e.policy,
                e.catalog,
                e.config,
            ] {
                enrollment.extend(id);
            }
            enrollment.extend(e.max_events.to_be_bytes());
        }
        provider = provider_material(association, &enrollment)?;
    }
    Ok(provider)
}
fn semantic_check(
    trust: &KitTrust,
    checked: &Checked,
    worker: &PinnedArchiveWorker,
    backend: &Path,
    workspace: &Path,
    expected: Option<&ExpectedKitAccount>,
) -> Result<Option<CheckedKitMaterial>> {
    use cec_core::pndr_publication::Pair;
    use cec_crypto::pndr_nd1::Purpose;
    let enrollment = file(checked, KitFileRole::Enrollment)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(enrollment)
        .map_err(|_| WalletError::Artifact)?;
    let mut r = Reader {
        raw: enrollment,
        offset: 0,
    };
    if r.take(10)? != b"PNDRS17EN\x01" {
        return Err(WalletError::Artifact);
    }
    let sender = Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)?;
    let recipient = Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)?;
    if pair != sender
        || sender.original != trust.original
        || recipient.original != trust.original
        || sender.capacity != recipient.capacity
    {
        return Err(WalletError::Network);
    }
    let mut contexts = Vec::new();
    for _ in 0..4 {
        contexts.push(catalog(&mut r)?);
    }
    if r.offset != enrollment.len() {
        return Err(WalletError::Artifact);
    }
    for domain in 0..2 {
        for scope in 0..2 {
            let e = &contexts[domain * 2 + scope];
            if e.network != trust.original[..32]
                || e.max_events == 0
                || e.max_events > pair.capacity.max_catalog_events() as u64
                || e.failure_domain == [0; 32]
                || e.namespace == [0; 32]
                || e.catalog == [0; 32]
                || e.config == [0; 32]
                || e.account == [0; 32]
                || e.policy == [0; 32]
                || e.service != sender.domains[domain].service
                || e.key != sender.domains[domain].key
            {
                return Err(WalletError::Network);
            }
        }
        if contexts[domain * 2].failure_domain != contexts[domain * 2 + 1].failure_domain
            || contexts[domain * 2].namespace == contexts[domain * 2 + 1].namespace
        {
            return Err(WalletError::Artifact);
        }
    }
    if contexts[0].failure_domain == contexts[2].failure_domain {
        return Err(WalletError::Artifact);
    }
    discovery_original(
        file(checked, KitFileRole::ReceiveDiscovery)?,
        &pair,
        &contexts,
        0,
    )?;
    discovery_original(
        file(checked, KitFileRole::ChangeDiscovery)?,
        &pair,
        &contexts,
        1,
    )?;
    let original = Original(trust.original);
    let mut delivery = [[0; 32]; 2];
    for (role, expected_role) in [
        (KitFileRole::ReceiveKeyCipher, 1),
        (KitFileRole::ChangeKeyCipher, 2),
    ] {
        let recovered =
            worker.recover_delivery_key(&original, backend, file(checked, role)?, workspace)?;
        let grant = recovered.grant();
        let c = grant.context();
        if c.role() != expected_role
            || c.generation() != 1
            || c.purpose() != Purpose::Delivery
            || c.network() != trust.original[..32]
            || c.config() != trust.original[32..64]
            || c.profile() != trust.original[64..96]
            || c.genesis() != trust.original[96..128]
        {
            return Err(WalletError::Network);
        }
        if let Some(expected) = expected {
            expected_grant(&grant, expected)?;
            let name: &[u8] = if expected_role == 1 {
                b"receive-key.cipher"
            } else {
                b"change-key.cipher"
            };
            delivery[expected_role as usize - 1] =
                material_hash(&expected.association, name, file(checked, role)?);
        }
    }
    let owner = worker.open_owner_record(
        &original,
        backend,
        file(checked, KitFileRole::OwnerBootstrap)?,
        workspace,
    )?;
    let issuers = crate::pndr_owner_setup::contact_issuers(&original, &owner)?;
    if issuers[0].public_key().contact_exchange_bytes() != trust.receive_root
        || issuers[1].public_key().contact_exchange_bytes() != trust.change_root
    {
        return Err(WalletError::Network);
    }
    let history_bytes = file(checked, KitFileRole::HistoryTrust)?;
    // Current recovery requires original initialization and role trust. Old
    // endpoint-only kits have no authority to supply the missing bindings.
    let history =
        crate::pndr_owner_restore::CurrentHistorySourceV2::decode(history_bytes, &trust.original)?;
    if matches!(
        history.profile.as_str(),
        "nam-s12-local-v1"
            | "dpos-s06-local-v3"
            | "wallet-w04-w05-s01b-local-v1"
            | "wallet-w04-w05-s08-local-v1"
    ) && (sender.capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
        || checked
            .files
            .iter()
            .any(|(role, _)| *role == KitFileRole::ReplacementBootstrap))
    {
        return Err(WalletError::Network);
    }
    let mut provider = service_recovery_structure(
        file(checked, KitFileRole::ServiceRecovery)?,
        &sender,
        &contexts,
        file(checked, KitFileRole::ChangeDiscovery)?,
        expected.map(|e| &e.association),
    )?;
    if let Some((_, bootstrap)) = checked
        .files
        .iter()
        .find(|(role, _)| *role == KitFileRole::ReplacementBootstrap)
    {
        crate::pndr_owner_replacement::check_original(bootstrap, &sender, trust.required_until)?;
    }
    if let Some(expected) = expected {
        provider.extend(provider_material(&expected.association, enrollment)?);
        provider.sort();
        provider.dedup();
        let recovery_public = worker.recovery_public_key(&original, backend, workspace)?;
        Ok(Some(CheckedKitMaterial {
            delivery,
            contact: [
                material_hash(
                    &expected.association,
                    b"receive-contact",
                    &trust.receive_root,
                ),
                material_hash(&expected.association, b"change-contact", &trust.change_root),
            ],
            recovery: material_hash(
                &expected.association,
                b"original-recovery",
                &recovery_public,
            ),
            provider,
        }))
    } else {
        Ok(None)
    }
}
fn kit_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(WalletError::Permissions),
    }
}

fn retain_protected(
    custody: &ProtectedKitCustody<'_>,
    path: &Path,
    purpose: crate::protected_records::RecordPurpose,
    plain: &[u8],
    max: usize,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let saved = read_physical(path, max + crate::protected_records::OVERHEAD)?;
            let actual = custody
                .records
                .open(path, purpose, &saved, max)
                .map_err(|_| WalletError::Encryption)?;
            if actual.as_slice() != plain {
                return Err(WalletError::JournalRollback);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let sealed = custody
                .records
                .seal(path, purpose, plain, max)
                .map_err(|_| WalletError::Encryption)?;
            write_physical(path, &sealed)?;
        }
        Err(_) => return Err(WalletError::Permissions),
    }
    Ok(())
}

fn decode_checked(raw: &[u8], trust: &KitTrust) -> Result<(Checked, Zeroizing<Vec<u8>>)> {
    let mut r = Reader { raw, offset: 0 };
    if r.take(MAGIC.len())? != MAGIC || r.trust()? != *trust {
        return Err(WalletError::Network);
    }
    let backend = Zeroizing::new(r.blob(234)?.to_vec());
    check_backend(&backend, trust)?;
    let n = r.take(1)?[0] as usize;
    if !(8..=10).contains(&n) {
        return Err(WalletError::Artifact);
    }
    let mut files = Vec::with_capacity(n);
    for _ in 0..n {
        let role = KitFileRole::parse(r.take(1)?[0])?;
        files.push((role, Zeroizing::new(r.blob(MAX_FILE)?.to_vec())));
    }
    let cipher = r.blob(65_536)?;
    if r.offset != raw.len() {
        return Err(WalletError::Artifact);
    }
    let checked = Checked { backend, files };
    Ok((checked, Zeroizing::new(cipher.to_vec())))
}

impl SoftwareRecoveryKitV1 {
    /// Finite selected-spending profile, deliberately narrower than a valid
    /// full kit. Pure nested checks never resolve historical locator strings.
    pub(crate) fn self_check_selected_spending(
        request: &KitCheckRequest,
        expected: &ExpectedKitAccount,
    ) -> Result<BoundKitCheckReport> {
        // Reject unrelated/optional authority before invoking the independently
        // pinned original checker. Incoming paths never choose that checker.
        let raw = read(&request.kit, MAX_KIT)?;
        let (candidate, _) = decode_checked(&raw, &request.trust)?;
        selected_scope::check(&candidate, &request.trust, expected)?;
        let (checked, material) = Self::checked_with_isolation(request, Some(expected), true)?;
        selected_scope::check(&checked, &request.trust, expected)?;
        Ok(BoundKitCheckReport {
            report: KitCheckReport {
                kit: request.kit.clone(),
                read_back_authenticated: true,
                original_files: checked.files.len(),
                transport: request.trust.transport,
            },
            material: material.ok_or(WalletError::Artifact)?,
            roles: checked.files.iter().map(|(role, _)| *role).collect(),
        })
    }

    /// Recheck only the selected original factors and expose them within an
    /// owned tmpfs workspace. This carries no local wrapping identity or
    /// current writer authority.
    pub(crate) fn materialize_selected_spending(
        request: &KitCheckRequest,
        expected: &ExpectedKitAccount,
    ) -> Result<ProtectedKitInputs> {
        let raw = read(&request.kit, MAX_KIT)?;
        let (candidate, _) = decode_checked(&raw, &request.trust)?;
        selected_scope::check(&candidate, &request.trust, expected)?;
        let (checked, material) = Self::checked_with_isolation(request, Some(expected), true)?;
        selected_scope::check(&checked, &request.trust, expected)?;
        Self::stage_protected_inputs(
            &request.trust,
            &request.kit,
            checked,
            material.ok_or(WalletError::Artifact)?,
            crate::protected_worker::MemoryWorkspace::new()?,
        )
    }

    /// Recheck the selected current-format package's actual original factors in
    /// tmpfs. Independent kit custody does not require the unavailable source
    /// vault or grant a current writer epoch.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn materialize_recovered_original(
        trust: &KitTrust,
        expected: &ExpectedKitAccount,
        kit: &[u8],
        card: &[u8],
        pin: &ArchiveWorkerPin,
    ) -> Result<ProtectedKitInputs> {
        Self::check_recovered_card(trust, card)?;
        let staging = crate::protected_worker::MemoryWorkspace::new()?;
        let path = staging.path().join("original-kit");
        write(&path, kit)?;
        let request = KitCheckRequest {
            trust: trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: path,
            worker: ArchiveWorkerPin {
                path: pin.path.clone(),
                sha256: pin.sha256,
            },
            workspace: staging.path().join("check"),
        };
        let (checked, material) = Self::checked_with_isolation(&request, Some(expected), true)?;
        Self::stage_protected_inputs(
            trust,
            &request.kit,
            checked,
            material.ok_or(WalletError::Artifact)?,
            crate::protected_worker::MemoryWorkspace::new()?,
        )
    }

    /// Portable FullWallet factors retain the original JSON recovery card.
    /// The protected source-vault's internal binary trust record is a different
    /// carrier and is never interpreted or converted by this recovery route.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    fn check_recovered_card(trust: &KitTrust, card: &[u8]) -> Result<()> {
        if crate::wallet_recovery_package::parse_card(card)? != *trust {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn stage_protected_inputs(
        trust: &KitTrust,
        kit: &Path,
        checked: Checked,
        material: CheckedKitMaterial,
        workspace: crate::protected_worker::MemoryWorkspace,
    ) -> Result<ProtectedKitInputs> {
        write(&workspace.path().join("original"), &trust.original)?;
        write(&workspace.path().join("software-backend"), &checked.backend)?;
        for (role, bytes) in &checked.files {
            write(&workspace.path().join(role.file_name()), bytes)?;
        }
        write(
            &workspace.path().join("kit-materialized"),
            b"CEC-S26-ORIGINAL-INPUTS-ONLY\n",
        )?;
        let report = Self::protected_report(trust, kit, &checked, material);
        Ok(ProtectedKitInputs { workspace, report })
    }

    fn protected_report(
        trust: &KitTrust,
        kit: &Path,
        checked: &Checked,
        material: CheckedKitMaterial,
    ) -> BoundKitCheckReport {
        BoundKitCheckReport {
            report: KitCheckReport {
                kit: kit.to_owned(),
                read_back_authenticated: true,
                original_files: checked.files.len(),
                transport: trust.transport,
            },
            material,
            roles: checked.files.iter().map(|(role, _)| *role).collect(),
        }
    }

    fn protected_worker(
        custody: &ProtectedKitCustody<'_>,
        pin: &ArchiveWorkerPin,
    ) -> Result<PinnedArchiveWorker> {
        valid_trust(custody.trust)?;
        if custody.vault_id == [0; 32] || custody.records.vault_id() != custody.vault_id {
            return Err(WalletError::RecoveryGuarded);
        }
        custody
            .credential
            .with_original_kit_bytes(|raw| check_backend(raw, custody.trust))?;
        PinnedArchiveWorker::pin_protected(&pin.path, pin.sha256, custody.authority_root)?
            .select_protected_backend(custody.credential.duplicate_for_worker())
    }
    /// Preserve the exact existing inner kit format; seal the entire software
    /// factor and independently selected card under separately bound purposes.
    pub(crate) fn export_protected(
        custody: &ProtectedKitCustody<'_>,
        files: Vec<(KitFileRole, Zeroizing<Vec<u8>>)>,
        pin: &ArchiveWorkerPin,
        output: &Path,
        card: &Path,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<BoundKitCheckReport> {
        let worker = Self::protected_worker(custody, pin)?;
        let workspace = crate::protected_worker::MemoryWorkspace::new()?;
        let mut files = files;
        files.sort_by_key(|p| p.0);
        let checked = Checked {
            backend: custody
                .credential
                .with_original_kit_bytes(|raw| Zeroizing::new(raw.to_vec())),
            files,
        };
        let plain = manifest(custody.trust, &checked)?;
        // Retrying an interrupted save retains its exact original inner bytes;
        // owner-record encryption is randomized and must not replace a kit.
        if kit_exists(output)? {
            use crate::protected_records::{OVERHEAD, RecordPurpose};
            let saved = custody
                .records
                .open(
                    output,
                    RecordPurpose::RecoveryKit,
                    &read_physical(output, MAX_KIT + OVERHEAD)?,
                    MAX_KIT,
                )
                .map_err(|_| WalletError::Encryption)?;
            let (prior, _) = decode_checked(&saved, custody.trust)?;
            if prior.backend != checked.backend || prior.files != checked.files {
                return Err(WalletError::JournalRollback);
            }
            let mut card_raw = Zeroizing::new(Vec::new());
            encode_trust(custody.trust, &mut card_raw);
            current()?;
            retain_protected(custody, card, RecordPurpose::RecoveryCard, &card_raw, 233)?;
            return Self::check_protected(custody, pin, output, card);
        }
        let backend = workspace.path().join("unused-selected-backend");
        // Validate current role/context/contact/service semantics before saving.
        semantic_check(
            custody.trust,
            &checked,
            &worker,
            &backend,
            workspace.path(),
            Some(custody.expected),
        )?;
        let cipher = worker.protect_owner_record(
            &Original(custody.trust.original),
            &backend,
            &plain,
            workspace.path(),
        )?;
        let mut raw = Zeroizing::new(MAGIC.to_vec());
        encode_trust(custody.trust, &mut raw);
        blob(&mut raw, &checked.backend)?;
        raw.push(checked.files.len() as u8);
        for (role, bytes) in &checked.files {
            raw.push(*role as u8);
            blob(&mut raw, bytes)?;
        }
        blob(&mut raw, &cipher)?;
        if raw.len() > MAX_KIT {
            return Err(WalletError::Limit);
        }
        let mut card_raw = Zeroizing::new(Vec::new());
        encode_trust(custody.trust, &mut card_raw);
        use crate::protected_records::RecordPurpose;
        current()?;
        retain_protected(custody, output, RecordPurpose::RecoveryKit, &raw, MAX_KIT)?;
        current()?;
        retain_protected(custody, card, RecordPurpose::RecoveryCard, &card_raw, 233)?;
        // Success is semantic readback of the actual saved ciphertext/card.
        Self::check_protected(custody, pin, output, card)
    }
    pub(crate) fn check_protected(
        custody: &ProtectedKitCustody<'_>,
        pin: &ArchiveWorkerPin,
        kit: &Path,
        card: &Path,
    ) -> Result<BoundKitCheckReport> {
        let (checked, material, _) = Self::read_checked_protected(custody, pin, kit, card)?;
        Ok(Self::protected_report(custody.trust, kit, &checked, material))
    }
    pub(crate) fn materialize_protected(
        custody: &ProtectedKitCustody<'_>,
        pin: &ArchiveWorkerPin,
        kit: &Path,
        card: &Path,
    ) -> Result<ProtectedKitInputs> {
        if crate::receiver_endpoint::operational_owner(custody.records.root()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (checked, material, workspace) = Self::read_checked_protected(custody, pin, kit, card)?;
        Self::stage_protected_inputs(custody.trust, kit, checked, material, workspace)
    }

    fn read_checked_protected(
        custody: &ProtectedKitCustody<'_>,
        pin: &ArchiveWorkerPin,
        kit: &Path,
        card: &Path,
    ) -> Result<(Checked, CheckedKitMaterial, crate::protected_worker::MemoryWorkspace)> {
        use crate::protected_records::{OVERHEAD, RecordPurpose};
        let worker = Self::protected_worker(custody, pin)?;
        let card_raw = custody
            .records
            .open(
                card,
                RecordPurpose::RecoveryCard,
                &read_physical(card, 233 + OVERHEAD)?,
                233,
            )
            .map_err(|_| WalletError::Encryption)?;
        let mut card_reader = Reader {
            raw: &card_raw,
            offset: 0,
        };
        if card_reader.trust()? != *custody.trust || card_reader.offset != card_raw.len() {
            return Err(WalletError::Network);
        }
        let raw = custody
            .records
            .open(
                kit,
                RecordPurpose::RecoveryKit,
                &read_physical(kit, MAX_KIT + OVERHEAD)?,
                MAX_KIT,
            )
            .map_err(|_| WalletError::Encryption)?;
        let (checked, cipher) = decode_checked(&raw, custody.trust)?;
        if !custody.credential.matches_staged(&checked.backend) {
            return Err(WalletError::Encryption);
        }
        let workspace = crate::protected_worker::MemoryWorkspace::new()?;
        let backend = workspace.path().join("software-backend");
        let expected = manifest(custody.trust, &checked)?;
        let actual = worker.open_owner_record(
            &Original(custody.trust.original),
            &backend,
            &cipher,
            workspace.path(),
        )?;
        if actual.as_slice() != expected.as_slice() {
            return Err(WalletError::Artifact);
        }
        let material = semantic_check(
            custody.trust,
            &checked,
            &worker,
            &backend,
            workspace.path(),
            Some(custody.expected),
        )?
        .ok_or(WalletError::Artifact)?;
        Ok((checked, material, workspace))
    }
    /// Inspect original public identity DATA, without claiming authenticity.
    /// Restore may use this when the user trusts custody of the original secret
    /// kit. Enrollment self-check should supply its independent original trust.
    pub fn read_identity(kit: &Path) -> Result<KitIdentity> {
        let raw = read(kit, MAX_KIT)?;
        let mut r = Reader {
            raw: &raw,
            offset: 0,
        };
        if r.take(MAGIC.len())? != MAGIC {
            return Err(WalletError::Artifact);
        }
        Ok(KitIdentity { trust: r.trust()? })
    }
    pub fn export(request: &KitExportRequest) -> Result<KitArtifact> {
        for path in [
            &request.software_backend,
            &request.workspace,
            &request.output,
        ] {
            crate::secret_store::refuse_managed(path)?;
        }
        for source in &request.files {
            crate::secret_store::refuse_managed(&source.path)?;
        }
        supported(&request.factor)?;
        valid_trust(&request.trust)?;
        let backend = read(&request.software_backend, 234)?;
        let mut files = Vec::new();
        for source in &request.files {
            files.push((source.role, read(&source.path, MAX_FILE)?));
        }
        files.sort_by_key(|p| p.0);
        let checked = Checked { backend, files };
        let plain = manifest(&request.trust, &checked)?;
        let worker = PinnedArchiveWorker::pin(&request.worker.path, request.worker.sha256)?;
        new_directory(&request.workspace)?;
        let backend_path = request.workspace.join("software-backend");
        write(&backend_path, &checked.backend)?;
        let cipher = worker.protect_owner_record(
            &Original(request.trust.original),
            &backend_path,
            &plain,
            &request.workspace,
        )?;
        let mut raw = Zeroizing::new(MAGIC.to_vec());
        encode_trust(&request.trust, &mut raw);
        blob(&mut raw, &checked.backend)?;
        raw.push(checked.files.len() as u8);
        for (role, bytes) in &checked.files {
            raw.push(*role as u8);
            blob(&mut raw, bytes)?;
        }
        blob(&mut raw, &cipher)?;
        if raw.len() > MAX_KIT {
            return Err(WalletError::Limit);
        }
        write(&request.output, &raw)?;
        if read(&request.output, MAX_KIT)?.as_slice() != raw.as_slice() {
            return Err(WalletError::Artifact);
        }
        Ok(KitArtifact {
            path: request.output.clone(),
        })
    }
    fn checked(
        request: &KitCheckRequest,
        expected_account: Option<&ExpectedKitAccount>,
    ) -> Result<(Checked, Option<CheckedKitMaterial>)> {
        Self::checked_with_isolation(request, expected_account, false)
    }
    fn checked_with_isolation(
        request: &KitCheckRequest,
        expected_account: Option<&ExpectedKitAccount>,
        isolated_original: bool,
    ) -> Result<(Checked, Option<CheckedKitMaterial>)> {
        crate::secret_store::refuse_managed(&request.kit)?;
        crate::secret_store::refuse_managed(&request.workspace)?;
        if isolated_original {
            crate::protected_worker::require_tmpfs(
                request.workspace.parent().ok_or(WalletError::Permissions)?,
            )?;
        }
        supported(&request.factor)?;
        valid_trust(&request.trust)?;
        let raw = read(&request.kit, MAX_KIT)?;
        let (checked, cipher) = decode_checked(&raw, &request.trust)?;
        let expected = manifest(&request.trust, &checked)?;
        let worker = if isolated_original {
            PinnedArchiveWorker::pin_original_checker(
                &request.worker.path,
                request.worker.sha256,
                crate::protected_worker::OriginalBackendCredential::from_custody(&checked.backend)?,
            )?
        } else {
            PinnedArchiveWorker::pin(&request.worker.path, request.worker.sha256)?
        };
        new_directory(&request.workspace)?;
        let backend_path = request.workspace.join("software-backend");
        if !isolated_original {
            write(&backend_path, &checked.backend)?;
        }
        let actual = worker.open_owner_record(
            &Original(request.trust.original),
            &backend_path,
            &cipher,
            &request.workspace,
        )?;
        if actual.as_slice() != expected.as_slice() {
            return Err(WalletError::Artifact);
        }
        let material = semantic_check(
            &request.trust,
            &checked,
            &worker,
            &backend_path,
            &request.workspace,
            expected_account,
        )?;
        Ok((checked, material))
    }
    /// Read and decrypt the actual selected kit in a fresh isolated workspace.
    /// This verifies actual covered identities, capability signatures, both
    /// delivery keys and owner contact authorities. It does not establish
    /// future retention, service readiness or latest-state truth.
    pub fn self_check(request: &KitCheckRequest) -> Result<KitCheckReport> {
        let (checked, _) = Self::checked(request, None)?;
        Ok(KitCheckReport {
            kit: request.kit.clone(),
            read_back_authenticated: true,
            original_files: checked.files.len(),
            transport: request.trust.transport,
        })
    }
    /// Authenticate the original kit and bind both recovered grants to an
    /// independently intended owner and native context. Returned hashes identify
    /// captured factors; they confer no service, writer or spending authority.
    pub fn self_check_expected(
        request: &KitCheckRequest,
        expected: &ExpectedKitAccount,
    ) -> Result<BoundKitCheckReport> {
        let (checked, material) = Self::checked(request, Some(expected))?;
        Ok(BoundKitCheckReport {
            report: KitCheckReport {
                kit: request.kit.clone(),
                read_back_authenticated: true,
                original_files: checked.files.len(),
                transport: request.trust.transport,
            },
            material: material.ok_or(WalletError::Artifact)?,
            roles: checked.files.iter().map(|(role, _)| *role).collect(),
        })
    }
    /// Same semantic checks using only backend material carried in the kit.
    /// The unchanged pinned worker receives an isolated tmpfs descriptor and
    /// only read-only original operations; no source custody or live authority.
    pub(crate) fn self_check_expected_protected(
        request: &KitCheckRequest,
        expected: &ExpectedKitAccount,
    ) -> Result<BoundKitCheckReport> {
        let (checked, material) = Self::checked_with_isolation(request, Some(expected), true)?;
        Ok(BoundKitCheckReport {
            report: KitCheckReport {
                kit: request.kit.clone(),
                read_back_authenticated: true,
                original_files: checked.files.len(),
                transport: request.trust.transport,
            },
            material: material.ok_or(WalletError::Artifact)?,
            roles: checked.files.iter().map(|(role, _)| *role).collect(),
        })
    }
    /// Materialize only authenticated original inputs. No raw archive import
    /// grants current writer or spending permission.
    pub fn materialize(request: &KitImportRequest) -> Result<KitArtifact> {
        crate::secret_store::refuse_managed(&request.destination)?;
        let (checked, _) = Self::checked(&request.check, None)?;
        new_directory(&request.destination)?;
        write(
            &request.destination.join("original"),
            &request.check.trust.original,
        )?;
        write(
            &request.destination.join("software-backend"),
            &checked.backend,
        )?;
        for (role, bytes) in checked.files {
            write(&request.destination.join(role.file_name()), &bytes)?;
        }
        // The durable marker is written last; interrupted imports stay partial.
        write(
            &request.destination.join("kit-materialized"),
            b"CEC-S26-ORIGINAL-INPUTS-ONLY\n",
        )?;
        Ok(KitArtifact {
            path: request.destination.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "explicit retained B06 public native inputs and observer; DATA only, no custody or services"]
    fn b04_service_materialization_refuses_authenticated_b06_profile() {
        let native = PathBuf::from(
            std::env::var_os("CEC_B04_OLD_PUBLIC_NATIVE")
                .expect("selected old public native directory"),
        );
        let helper = PathBuf::from(
            std::env::var_os("CEC_B04_OLD_OBSERVER").expect("independently selected old observer"),
        );
        let permit = fs::read(native.join("pndr-local-authorization.json")).unwrap();
        let manifest =
            cec_core::cj::parse(&permit, crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES)
                .unwrap();
        let binding = cec_core::pndr_dpos_b06_binding::verify(&manifest["pndr_binding"]).unwrap();
        let id = |field: &str| -> [u8; 32] {
            hex::decode(manifest[field].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
        let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_b06_local(
            &helper,
            &native.join("engine-genesis.json"),
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &permit,
        )
        .unwrap();
        let descriptor = genesis.ledger().descriptor();
        assert!(descriptor.dpos_b06_local() && descriptor.network_admission_allowed());
        assert!(!descriptor.dpos_b04_local());
        let context = genesis.ledger().context();
        let expected = ExpectedKitAccount {
            owner: binding.owners[0].owner_key,
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: genesis.ledger().genesis_hash(),
            // Nonzero association DATA avoids selecting the unrelated missing-
            // expectation guard. No old private account material is opened.
            association: [1; 32],
        };
        let archive = &binding.workers["archive"];
        let worker = ArchiveWorkerPin {
            path: archive.path.clone(),
            sha256: archive.sha256,
        };
        assert!(matches!(
            check_b04_service_context(&genesis, &expected, "p", &worker),
            Err(WalletError::RecoveryGuarded)
        ));
    }

    #[test]
    fn b04_service_inputs_reopen_exactly_and_refuse_corrupt_or_partial_outputs() {
        let work = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let inputs = work.path().join("checked-inputs");
        new_directory(&inputs).unwrap();
        write(&inputs.join("original"), &[1; 160]).unwrap();
        write(&inputs.join("software-backend"), &[2; 234]).unwrap();
        write(
            &inputs.join("kit-materialized"),
            b"CEC-S26-ORIGINAL-INPUTS-ONLY\n",
        )
        .unwrap();
        let destination = work.path().join("retained");
        retain_service_inputs(&inputs, &destination).unwrap();
        retain_service_inputs(&inputs, &destination).unwrap();
        let changed = destination.join("original");
        fs::write(&changed, [3; 160]).unwrap();
        assert!(retain_service_inputs(&inputs, &destination).is_err());
        assert_eq!(fs::read(&changed).unwrap(), [3; 160]);
        let partial = work.path().join("partial");
        new_directory(&partial).unwrap();
        write(&partial.join("original"), &[1; 160]).unwrap();
        assert!(retain_service_inputs(&inputs, &partial).is_err());
        assert!(!partial.join("software-backend").exists());
        assert!(!partial.join("kit-materialized").exists());
        fs::write(inputs.join("kit-materialized"), b"unchecked marker").unwrap();
        let refused = work.path().join("refused");
        assert!(retain_service_inputs(&inputs, &refused).is_err());
        assert!(!refused.exists());
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    #[test]
    fn recovered_package_card_uses_exact_json_grammar_and_independent_trust() {
        let trust = KitTrust {
            original: [1; 160],
            receive_root: [2; 32],
            change_root: [3; 32],
            required_until: 1000,
            transport: TransportMode::Off,
        };
        let card = serde_json::json!({"original":hex::encode(trust.original),
            "receive_root":hex::encode(trust.receive_root),"change_root":hex::encode(trust.change_root),
            "required_until":trust.required_until,"transport":trust.transport});
        let raw = serde_json::to_vec(&card).unwrap();
        SoftwareRecoveryKitV1::check_recovered_card(&trust, &raw).unwrap();
        let mut substituted = trust.clone();
        substituted.original[0] ^= 1;
        assert!(matches!(
            SoftwareRecoveryKitV1::check_recovered_card(&substituted, &raw),
            Err(WalletError::RecoveryGuarded)
        ));
        let mut binary = Vec::new();
        encode_trust(&trust, &mut binary);
        assert!(matches!(
            SoftwareRecoveryKitV1::check_recovered_card(&trust, &binary),
            Err(WalletError::Artifact)
        ));
        let mut extra = card;
        extra["unexpected"] = serde_json::json!(true);
        assert!(matches!(
            SoftwareRecoveryKitV1::check_recovered_card(
                &trust,
                &serde_json::to_vec(&extra).unwrap()
            ),
            Err(WalletError::Artifact)
        ));
    }
    #[test]
    fn independent_account_binding_checks_each_delivery_role_and_context_field() {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        let owner = cec_nam::note::FieldBytes::from_field(
            cec_nam::note::owner(
                cec_nam::note::FieldBytes::new({
                    let mut bytes = [0; 32];
                    bytes[0] = 7;
                    bytes
                })
                .unwrap()
                .field(),
            )
            .unwrap(),
        )
        .bytes();
        for role in [1, 2] {
            let context = Context::new(
                [1; 32],
                [2; 32],
                [3; 32],
                [4; 32],
                Purpose::Delivery,
                role,
                1,
            )
            .unwrap();
            let grant = crate::pndr_envelope::DeliveryGrant::new(
                [9; 32],
                context,
                cec_nam::private::Association {
                    recipient: owner,
                    delivery_key: [5; 32],
                    recovery_key: [6; 32],
                    generation: 1,
                    purpose: cec_nam::private::KeyPurpose::Delivery,
                },
            );
            for changed in 0..=5 {
                let mut expected = ExpectedKitAccount {
                    owner,
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                    association: [8; 32],
                };
                match changed {
                    0 => {}
                    1 => expected.owner[0] ^= 1,
                    2 => expected.network[0] ^= 1,
                    3 => expected.config[0] ^= 1,
                    4 => expected.profile[0] ^= 1,
                    5 => expected.genesis[0] ^= 1,
                    _ => unreachable!(),
                }
                assert_eq!(expected_grant(&grant, &expected).is_ok(), changed == 0);
            }
        }
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "offline retained S10 history and original saved-kit factor readback"]
    fn retained_s10_saved_kit_authenticates_current_history_and_frozen_factors() {
        use crate::pndr_owner_restore::CurrentHistorySourceV2;
        let root = PathBuf::from(
            std::env::var("CEC_S10_KIT_READBACK_ROOT").expect("explicit retained root"),
        );
        assert_eq!(
            root,
            Path::new(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
        );
        let owner = root.join("w/p");
        let original: [u8; 160] = read(&owner.join("original"), 160)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let history = read(&owner.join("history-trust"), 262144).unwrap();
        CurrentHistorySourceV2::decode(&history, &original)
            .unwrap_or_else(|error| panic!("S10_HISTORY_READBACK class={error:?}"));
        let baseline: serde_json::Value = serde_json::from_slice(&history).unwrap();
        for change in 0..4 {
            let mut altered = baseline.clone();
            if change == 0 {
                altered["profile"] = "dpos-i5-local-v1".into();
            } else {
                let mut permit = cec_core::cj::parse(
                    &cec_api::decode(altered["local_authorization_b64"].as_str().unwrap(), 262144)
                        .unwrap(),
                    262144,
                )
                .unwrap();
                match change {
                    1 => {
                        permit["nodes"].as_array_mut().unwrap().pop();
                    }
                    2 => {
                        permit["pndr_binding"]["owners"][0]["owner_root"] = format!(
                            "{}/w/p",
                            root.parent().unwrap().join("preflight-02").display()
                        )
                        .into()
                    }
                    3 => permit["network_id_hex"] = hex::encode([0; 32]).into(),
                    _ => unreachable!(),
                }
                altered["local_authorization_b64"] =
                    cec_api::encode(&cec_core::cj::encode(&permit).unwrap()).into();
            }
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&altered).unwrap(), &original)
                    .is_err()
            );
        }
        let preserved = [
            "original",
            "setup-command",
            "protection-context",
            "protection-ready",
            "saved-kit-exported",
            "original-kit",
            "owner-authorities",
            "recovery-backend",
            "keyring/current-head",
        ];
        let fingerprints = || {
            preserved.map(|name| {
                <[u8; 32]>::from(Sha256::digest(
                    read(&owner.join(name), MAX_KIT).unwrap().as_slice(),
                ))
            })
        };
        let before = fingerprints();
        let mut nonce = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        let diagnostic = owner.join(format!("saved-kit-readback-{}", hex::encode(nonce)));
        new_directory(&diagnostic).unwrap();
        let runtime: serde_json::Value =
            serde_json::from_slice(&read(&root.join("runtime.json"), MAX_KIT).unwrap()).unwrap();
        let archive = &runtime["roles"]["archive"];
        let pin = ArchiveWorkerPin {
            path: PathBuf::from(archive["path"].as_str().unwrap()),
            sha256: hex::decode(archive["sha256_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let worker = PinnedArchiveWorker::pin(&pin.path, pin.sha256).unwrap();
        // Original setup authority is independent of the kit being checked.
        // Decrypt/import its existing contact material; generate no keys or signatures.
        let plain = worker
            .open_owner_record(
                &Original(original),
                &owner.join("recovery-backend"),
                &read(&owner.join("owner-authorities"), 65536).unwrap(),
                &diagnostic,
            )
            .unwrap();
        let issuers =
            crate::pndr_owner_setup::contact_issuers(&Original(original), &plain).unwrap();
        let origin = u64::from_be_bytes(
            read(&root.join("funding-origin"), 8)
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap(),
        );
        let report = SoftwareRecoveryKitV1::self_check(&KitCheckRequest {
            trust: KitTrust {
                original,
                receive_root: issuers[0].public_key().contact_exchange_bytes(),
                change_root: issuers[1].public_key().contact_exchange_bytes(),
                required_until: origin
                    .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS)
                    .unwrap()
                    - 1,
                transport: TransportMode::Off,
            },
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: owner.join("original-kit"),
            worker: pin,
            workspace: diagnostic.join("self-check"),
        })
        .unwrap_or_else(|error| panic!("S10_SAVED_KIT_SELF_CHECK class={error:?}"));
        assert!(report.read_back_authenticated);
        assert_eq!(report.original_files, 8);
        assert_eq!(fingerprints(), before);
        assert!(!owner.join("saved-kit-checked").exists());
    }
    #[test]
    fn i5_catalog_capability_requires_its_signed_v4_profile() {
        use cec_core::pndr_publication::Capacity;
        use ed25519_dalek::{Signer, SigningKey};
        let (_, _, contexts) = s28_discovery_fixture(65536, 8 * 65536, 8);
        let expected = &contexts[0];
        let key = SigningKey::from_bytes(&[11; 32]);
        let grant = |version: u8| {
            let mut body = b"PNDRS09C".to_vec();
            body.push(version);
            for value in [
                expected.network,
                expected.service,
                expected.namespace,
                [111; 32],
            ] {
                body.extend(value);
            }
            body.push(2);
            body.extend(65536u32.to_be_bytes());
            body.extend((8u64 * 65536).to_be_bytes());
            body.extend(8u32.to_be_bytes());
            body.extend(1u64.to_be_bytes());
            let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
            message.push(1);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(&body);
            body.extend(key.sign(&message).to_bytes());
            body
        };
        let current = grant(4);
        assert!(catalog_capability(&current, Capacity::DposI5LocalV1, expected, 1, 2).is_ok());
        assert!(catalog_capability(&current, Capacity::S28LocalV1, expected, 1, 2).is_err());
        assert!(catalog_capability(&grant(3), Capacity::DposI5LocalV1, expected, 1, 2).is_err());
        assert!(catalog_capability(&current, Capacity::DposI5LocalV1, expected, 2, 2).is_err());
    }

    fn s28_discovery_fixture(
        max_object: u32,
        max_bytes: u64,
        max_objects: u32,
    ) -> (
        Vec<u8>,
        cec_core::pndr_publication::Pair,
        Vec<crate::pndr_send_protection::CatalogEnrollment>,
    ) {
        use cec_core::pndr_publication::{Capacity, Domain, Pair};
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[11; 32]),
            SigningKey::from_bytes(&[12; 32]),
        ];
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [9; 160],
            domains: [0, 1].map(|i| Domain {
                service: [21 + i as u8; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [31 + i as u8; 32],
            }),
        };
        let mut contexts = Vec::new();
        let mut raw = b"PNDRS17RK\x01".to_vec();
        for domain in 0..2 {
            let e = crate::pndr_send_protection::CatalogEnrollment {
                network: [9; 32],
                service: pair.domains[domain].service,
                key: pair.domains[domain].key,
                failure_domain: [41 + domain as u8; 32],
                namespace: [51 + domain as u8; 32],
                account: [61 + domain as u8; 32],
                policy: [71 + domain as u8; 32],
                catalog: [81 + domain as u8; 32],
                config: [91 + domain as u8; 32],
                max_events: 4096,
            };
            blob(&mut raw, b"/tmp/disposable-provider.sock").unwrap();
            for id in [
                e.network,
                e.key,
                e.namespace,
                e.catalog,
                e.config,
                e.account,
                e.policy,
            ] {
                raw.extend(id);
            }
            raw.extend(e.max_events.to_be_bytes());
            raw.extend(1u64.to_be_bytes());
            let sign = |prefix: &[u8], body: &mut Vec<u8>| {
                let mut message = prefix.to_vec();
                message.push(1);
                message.extend((body.len() as u32).to_be_bytes());
                message.extend_from_slice(body);
                body.extend(keys[domain].sign(&message).to_bytes());
            };
            let mut discover = b"PNDRS11C\x01".to_vec();
            for id in [e.network, e.service, e.namespace, e.catalog, [101; 32]] {
                discover.extend(id);
            }
            discover.extend(1u64.to_be_bytes());
            discover.extend([1, 8]);
            sign(b"CEC-PNDR-S11-AUTH\x01", &mut discover);
            raw.extend(discover);
            let mut read = b"PNDRS09C\x03".to_vec();
            for id in [e.network, e.service, e.namespace, [111; 32]] {
                read.extend(id);
            }
            read.push(2);
            read.extend(max_object.to_be_bytes());
            read.extend(max_bytes.to_be_bytes());
            read.extend(max_objects.to_be_bytes());
            read.extend(1u64.to_be_bytes());
            sign(b"CEC-PNDR-S09-AUTH\x01", &mut read);
            raw.extend(read);
            contexts.extend([e.clone(), e]);
        }
        (raw, pair, contexts)
    }

    #[test]
    fn s28_discovery_authenticates_finite_read_grant_and_refuses_old_profile() {
        use cec_core::pndr_publication::{Capacity, S28Local};
        let object = S28Local::MAX_OBJECT_BYTES as u32;
        let bytes = S28Local::NAMESPACE_BYTES;
        let objects = S28Local::NAMESPACE_OBJECTS;
        let (raw, mut pair, contexts) = s28_discovery_fixture(object, bytes, objects);
        assert!(discovery_original(&raw, &pair, &contexts, 0).is_ok());
        pair.capacity = Capacity::DposI5LocalV1;
        assert!(discovery_original(&raw, &pair, &contexts, 0).is_err());
        for (object, bytes, objects) in [
            (object + 1, bytes, objects),
            (object, bytes + 1, objects),
            (object, bytes, objects + 1),
        ] {
            let (raw, pair, contexts) = s28_discovery_fixture(object, bytes, objects);
            assert!(discovery_original(&raw, &pair, &contexts, 0).is_err());
        }
    }

    #[test]
    fn outgoing_delivery_authenticates_selected_grant_within_signed_read_quota() {
        use cec_core::pndr_publication::Capacity;
        use ed25519_dalek::{Signer, SigningKey};
        let (raw, pair, contexts) = s28_discovery_fixture(65536, 8 * 65536, 8);
        // Both READ ceilings are provider-signed originals with the same
        // recipient namespace and generation as the outgoing PUT below.
        let reads = discovery_original(&raw, &pair, &contexts, 0).unwrap();
        let key = SigningKey::from_bytes(&[11; 32]);
        let expected = &contexts[0];
        let signed = |body: &[u8]| {
            let mut raw = body.to_vec();
            let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
            message.push(1);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(body);
            raw.extend(key.sign(&message).to_bytes());
            raw
        };
        let grant = |object: u32, bytes: u64, objects: u32| {
            let mut body = b"PNDRS09C\x03".to_vec();
            for id in [
                expected.network,
                expected.service,
                expected.namespace,
                [111; 32],
            ] {
                body.extend(id);
            }
            body.push(1);
            body.extend(object.to_be_bytes());
            body.extend(bytes.to_be_bytes());
            body.extend(objects.to_be_bytes());
            body.extend(1u64.to_be_bytes());
            signed(&body)
        };
        let raw_put = grant(65536, 8 * 65536, 8);
        let put = catalog_capability(&raw_put, pair.capacity, expected, 1, 1).unwrap();
        assert!(put.contained_by(reads[0]));
        // A larger but still correctly signed grant cannot acquire a ceiling
        // from a different or merely parsed READ record.
        for (object, bytes, objects) in [
            (65537, 8 * 65536, 8),
            (65536, 8 * 65536 + 1, 8),
            (65536, 8 * 65536, 9),
        ] {
            let larger = catalog_capability(
                &grant(object, bytes, objects),
                pair.capacity,
                expected,
                1,
                1,
            )
            .unwrap();
            assert!(!larger.contained_by(reads[0]));
        }
        for at in [9, 41, 73, 137, 154] {
            let mut changed = raw_put[..162].to_vec();
            changed[at] ^= 1;
            // Authentic signature does not repair wrong context, role or generation.
            assert!(catalog_capability(&signed(&changed), pair.capacity, expected, 1, 1).is_err());
        }
        let mut corrupt = raw_put.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(catalog_capability(&corrupt, pair.capacity, expected, 1, 1).is_err());
        assert!(catalog_capability(&raw_put, Capacity::DposI5LocalV1, expected, 1, 1).is_err());
        for malformed in [&raw_put[..225], &raw_put[..0]] {
            assert!(catalog_capability(malformed, pair.capacity, expected, 1, 1).is_err());
        }
        for (object, bytes, objects) in [(0, 8 * 65536, 8), (65536, 0, 8), (65536, 8 * 65536, 0)] {
            assert!(
                catalog_capability(
                    &grant(object, bytes, objects),
                    pair.capacity,
                    expected,
                    1,
                    1
                )
                .is_err()
            );
        }
        // Substituting a larger untrusted READ quota fails before it can be
        // used by service_recovery_structure as an outgoing capability bound.
        let mut changed_read = raw.clone();
        let first_record = 10 + 4 + b"/tmp/disposable-provider.sock".len();
        let first_read = first_record + 240 + 243;
        changed_read[first_read + 150..first_read + 154].copy_from_slice(&9u32.to_be_bytes());
        assert!(discovery_original(&changed_read, &pair, &contexts, 0).is_err());
    }

    #[test]
    fn distinct_owned_receive_and_outgoing_peer_keep_authenticated_scopes() {
        use cec_core::pndr_publication::Capacity;
        let (raw, sender, contexts) = s28_discovery_fixture(65536, 3 * 65536, 3);
        let mut peer = sender.clone();
        peer.original[128..].fill(42);
        assert!(check_outgoing_pair(&sender, &peer).is_ok());
        assert!(discovery_original(&raw, &peer, &contexts, 0).is_ok());
        // These are genuine provider-signed originals, but they cannot stand
        // in for the independently selected own receiving namespace.
        let mut own = contexts.clone();
        own[0].namespace = [151; 32];
        own[2].namespace = [152; 32];
        assert!(matches!(
            discovery_original(&raw, &sender, &own, 0),
            Err(WalletError::Network)
        ));
        for component in 0..4 {
            let mut wrong = peer.clone();
            wrong.original[component * 32] ^= 1;
            assert!(check_outgoing_pair(&sender, &wrong).is_err());
        }
        let mut wrong = peer.clone();
        wrong.capacity = Capacity::DposI5LocalV1;
        assert!(check_outgoing_pair(&sender, &wrong).is_err());
        let mut wrong = peer.clone();
        wrong.domains[1].service[0] ^= 1;
        assert!(check_outgoing_pair(&sender, &wrong).is_err());
        let mut wrong = peer;
        wrong.domains[0].key[0] ^= 1;
        assert!(check_outgoing_pair(&sender, &wrong).is_err());
    }

    #[test]
    fn critical_service_recovery_is_required_with_or_without_requests() {
        let mut files = [
            KitFileRole::Enrollment,
            KitFileRole::ReceiveDiscovery,
            KitFileRole::ChangeDiscovery,
            KitFileRole::ReceiveKeyCipher,
            KitFileRole::ChangeKeyCipher,
            KitFileRole::OwnerBootstrap,
            KitFileRole::HistoryTrust,
            KitFileRole::ServiceRecovery,
        ]
        .into_iter()
        .map(|role| (role, Zeroizing::new(vec![1])))
        .collect::<Vec<_>>();
        assert!(required(&files).is_ok());
        files.insert(7, (KitFileRole::RequestBootstrap, Zeroizing::new(vec![1])));
        assert!(required(&files).is_ok());
        files.pop();
        assert!(required(&files).is_err());
    }
    #[test]
    fn unsupported_routes_and_unknown_roles_refuse() {
        assert!(supported(&RecoveryFactor::LoginOnly).is_err());
        assert!(supported(&RecoveryFactor::Unsupported).is_err());
        assert!(supported(&RecoveryFactor::SoftwareRecoveryKitV1).is_ok());
        assert!(KitFileRole::parse(0).is_err());
        assert!(KitFileRole::parse(9).is_ok());
        assert!(KitFileRole::parse(10).is_ok());
        assert!(KitFileRole::parse(11).is_err());
        assert!(matches!(TransportMode::default(), TransportMode::Off));
    }
    #[test]
    fn bounded_reader_refuses_truncation_oversize_and_empty() {
        for raw in [
            &[0, 0, 0][..],
            &[0, 0, 0, 0],
            &[0, 0, 0, 2, 1],
            &[0, 0, 0, 3, 1, 2, 3],
        ] {
            assert!(Reader { raw, offset: 0 }.blob(2).is_err());
        }
        assert_eq!(
            Reader {
                raw: &[0, 0, 0, 1, 7],
                offset: 0
            }
            .blob(2)
            .unwrap(),
            &[7]
        );
    }
}
