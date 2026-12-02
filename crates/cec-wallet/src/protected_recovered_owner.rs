//! Destination-owned custody for an original Derived account recovered from a
//! checked current FullWallet package. This never manufactures SelectedOwner.
use crate::pndr_owner_setup as setup;
use crate::{
    Result, WalletError,
    native_catalog::ReceiverRestoreTrust,
    pndr_owner_restore::{OwnerRestoreReport, OwnerRestoreRequest},
    pndr_owner_runtime::{
        ArchiveCodecSettings, OpenMode, OwnerRuntimeConfig, PinnedFile, ProtectedRuntimeCustody,
        RecipientServiceSettings, ServiceSettings,
    },
    pndr_recovery_kit::{ExpectedKitAccount, SoftwareRecoveryKitV1},
    protected_records::SelectedRecordKey,
    protected_worker::OriginalBackendCredential,
    wallet_recovery_package::{FactorSummary, SelectedRecoveryAccount},
    wallet_store::WalletStore,
};
use age::x25519;
use cec_core::Id;
use cec_core::pndr_wallet_gui_s25_binding as s25;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Instant,
};
use zeroize::Zeroizing;
/// Recovered custody supports only its authenticated own receiving route.
/// Empty remains valid for observation-only callers; no foreign inherited
/// route, alias, or caller-provided ciphertext hash supplies an alternative.
fn check_self_recipient_routes(
    recipients: &BTreeMap<String, RecipientServiceSettings>,
    enrollment: &PinnedFile,
    key_cipher: &PinnedFile,
) -> Result<()> {
    if recipients.is_empty() {
        return Ok(());
    }
    if recipients.len() != 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    let recipient = recipients
        .get(&key_cipher.sha256_hex)
        .ok_or(WalletError::RecoveryGuarded)?;
    if recipient.enrollment.path != enrollment.path
        || recipient.enrollment.sha256_hex != enrollment.sha256_hex
        || recipient.key_cipher.path != key_cipher.path
        || recipient.key_cipher.sha256_hex != key_cipher.sha256_hex
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn b04_peer_recipient(route: &str, recipient: &RecipientServiceSettings) -> bool {
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    route.len() == 64
        && route
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && route == recipient.key_cipher.sha256_hex
        && recipient.enrollment.path.as_os_str()
            == root
                .join("p/routes")
                .join(route)
                .join("enrollment")
                .as_os_str()
        && recipient.key_cipher.path.as_os_str() == root.join("q/receive-key.cipher").as_os_str()
}

/// B04 adds only the independently admitted recipient's public service route.
/// Ciphertext hashes and signed namespace/contact bindings are rechecked by the
/// normal service/protection path; these paths alone create no recipient rights.
fn check_b04_recipient_routes(
    recipients: &BTreeMap<String, RecipientServiceSettings>,
    enrollment: &PinnedFile,
    key_cipher: &PinnedFile,
) -> Result<()> {
    let mut own = BTreeMap::new();
    let mut foreign = 0;
    for (route, recipient) in recipients {
        if b04_peer_recipient(route, recipient) {
            foreign += 1;
        } else {
            own.insert(route.clone(), recipient.clone());
        }
    }
    if foreign > 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    check_self_recipient_routes(&own, enrollment, key_cipher)
}

/// The one selected S18 onward recipient is Alice. This path is public
/// encrypted receiving DATA; normal contact verification and provider admission
/// still authenticate its fresh hashes and namespace before any payment effect.
fn s18_alice_recipient(
    directory: &Path,
    route: &str,
    recipient: &RecipientServiceSettings,
) -> bool {
    let Some(selected) = cec_core::pndr_swaps_s18_binding::for_restored(directory) else {
        return false;
    };
    let root = Path::new(selected.root);
    route.len() == 64
        && route
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && route == recipient.key_cipher.sha256_hex
        && recipient.enrollment.path.as_os_str()
            == root
                .join("q/routes")
                .join(route)
                .join("enrollment")
                .as_os_str()
        && recipient.key_cipher.path.as_os_str()
            == root
                .join("public-contacts/p/receive-key.cipher")
                .as_os_str()
}
fn check_s18_recipient_routes(
    directory: &Path,
    recipients: &BTreeMap<String, RecipientServiceSettings>,
    enrollment: &PinnedFile,
    key_cipher: &PinnedFile,
) -> Result<()> {
    if cec_core::pndr_swaps_s18_binding::for_restored(directory).is_none() {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut own = BTreeMap::new();
    let mut foreign = 0;
    for (route, recipient) in recipients {
        if s18_alice_recipient(directory, route, recipient) {
            foreign += 1;
        } else {
            own.insert(route.clone(), recipient.clone());
        }
    }
    if foreign > 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    check_self_recipient_routes(&own, enrollment, key_cipher)
}

fn s25_peer_recipient(route: &str, recipient: &RecipientServiceSettings) -> bool {
    let root = Path::new(s25::RUN_ROOT);
    route.len() == 64
        && route
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && route == recipient.key_cipher.sha256_hex
        && recipient.enrollment.path.as_os_str()
            == root.join("q/routes").join(route).join("enrollment").as_os_str()
        && recipient.key_cipher.path.as_os_str() == root.join("w/p/receive-key.cipher").as_os_str()
}

fn check_s25_recipient_routes(
    recipients: &BTreeMap<String, RecipientServiceSettings>,
    enrollment: &PinnedFile,
    key_cipher: &PinnedFile,
) -> Result<()> {
    let mut own = recipients.clone();
    own.retain(|route, recipient| !s25_peer_recipient(route, recipient));
    if recipients.len() - own.len() > 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    check_self_recipient_routes(&own, enrollment, key_cipher)
}

/// Apply only the fetch target to launch DATA. The owning wrapper authenticates
/// the restore floor before calling this and checks the returned configuration;
/// neither this target nor this helper establishes verified history.
fn configure_history_target(
    mut config: OwnerRuntimeConfig,
    verified_height: u64,
) -> OwnerRuntimeConfig {
    config.history_target = Some(
        config
            .history_target
            .unwrap_or(verified_height)
            .max(verified_height),
    );
    config
}

pub(crate) fn recovered_socket(directory: &Path) -> Result<PathBuf> {
    let profile = recovery_profile(directory)?;
    Ok(if s25::is_restored_owner_root(directory) {
        PathBuf::from(s25::RECOVERED_SOCKET)
    } else if profile.is_swaps_s18() {
        // Shared private tmpfs keeps the live endpoint visible both inside
        // the source-denied view and to the stopped-owner supervisor.
        profile.run_root().join("ipc/bob.sock")
    } else {
        profile.run_root().join("r")
    })
}
fn recovery_profile(directory: &Path) -> Result<crate::pndr_owner_restore::RecoveryProfile<'_>> {
    use crate::pndr_owner_restore::RecoveryProfile;
    let profile = RecoveryProfile::from_destination(directory)?;
    if matches!(
        profile,
        RecoveryProfile::WalletW06W10S09Primary
            | RecoveryProfile::WalletW06W10S09Replacement
            | RecoveryProfile::WalletW06W10S09Final
            | RecoveryProfile::WalletW06W10S09R2Primary
            | RecoveryProfile::WalletW06W10S09R2Replacement
            | RecoveryProfile::SwapsS18
            | RecoveryProfile::SwapsS18R3
            | RecoveryProfile::DposB04
            | RecoveryProfile::DposB06
            | RecoveryProfile::WalletW04W05S09
            | RecoveryProfile::WalletW04W05S10
            | RecoveryProfile::WalletW06W10S05b
            | RecoveryProfile::WalletGuiS11
            | RecoveryProfile::WalletGuiS25
            | RecoveryProfile::WalletW06W10S06R2Primary
            | RecoveryProfile::WalletW06W10S06R2Replacement
            | RecoveryProfile::WalletW06W10S06R3
            | RecoveryProfile::WalletW06W10S06R5Primary
            | RecoveryProfile::WalletW06W10S06R4Primary
            | RecoveryProfile::WalletW06W10S06R5Replacement
            | RecoveryProfile::WalletW06W10S06R4Replacement
            | RecoveryProfile::WalletW06W10S06R5Final
            | RecoveryProfile::WalletW06W10S06R4Final
            | RecoveryProfile::WalletW06W10S06
    ) {
        Ok(profile)
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

const READY: &str = "recovered-owner-selection";
const PENDING: &str = "recovered-owner-pending";
const MAX_READY: usize = 4096;
const LOCK: &str = "recovered-owner-runtime.lock";
fn read_record(
    records: &SelectedRecordKey,
    path: &Path,
    max: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    crate::private_authority_store::read_selected_protected(path, max, records)
        .map(|v| v.map(Zeroizing::new))
        .map_err(|_| WalletError::RecoveryGuarded)
}
fn retain_record(records: &SelectedRecordKey, path: &Path, bytes: &[u8], max: usize) -> Result<()> {
    crate::private_authority_store::accept_protected(path, bytes, max, records, |prior| {
        if prior.is_some_and(|p| p != bytes) {
            return Err(std::io::Error::other("RECOVERED_SELECTION_CHANGED"));
        }
        Ok(())
    })
    .map_err(|_| WalletError::RecoveryGuarded)
}
fn require_marker(path: &Path, vault: Id) -> Result<()> {
    if cec_abci::local_custody::read_marker(path).map_err(|_| WalletError::RecoveryGuarded)?
        != Some(vault)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
/// The replay builder creates public cache directories with the caller's
/// umask. Keep the recovered owner's promised private boundary at its exact
/// authenticated cache root, including continuation of a completed replay.
fn selected_recovered_public_cache(directory: &Path, cache: &Path) -> bool {
    let Ok(profile) = recovery_profile(directory) else {
        return false;
    };
    if profile == crate::pndr_owner_restore::RecoveryProfile::DposB04 {
        // These are the owning restore engine's bounded cache names. The
        // authenticated retained selection, rather than a caller, chooses one.
        cache.as_os_str() == directory.join("public-pages").as_os_str()
            || (1..=64).any(|index| {
                cache.as_os_str()
                    == directory
                        .join(format!("public-pages-resume-{index:02}"))
                        .as_os_str()
            })
    } else {
        cache == directory.join("public-pages")
    }
}

fn seal_recovered_public_cache(directory: &Path, cache: &Path) -> Result<()> {
    if !selected_recovered_public_cache(directory, cache) {
        return Err(WalletError::Permissions);
    }
    seal_recovered_public_cache_metadata(cache)
}

fn seal_recovered_public_cache_metadata(cache: &Path) -> Result<()> {
    if cache.canonicalize().map_err(|_| WalletError::Permissions)? != cache {
        return Err(WalletError::Permissions);
    }
    let before = fs::symlink_metadata(cache).map_err(|_| WalletError::Permissions)?;
    if !before.is_dir()
        || before.file_type().is_symlink()
        || before.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::Permissions);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(cache)
        .map_err(|_| WalletError::Permissions)?;
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    if !m.is_dir()
        || m.uid() != unsafe { libc::geteuid() }
        || m.dev() != before.dev()
        || m.ino() != before.ino()
        || !matches!(m.mode() & 0o7777, 0o700 | 0o775)
    {
        return Err(WalletError::Permissions);
    }
    if m.mode() & 0o7777 == 0o775 {
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|_| WalletError::Permissions)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
    }
    let selected = fs::symlink_metadata(cache).map_err(|_| WalletError::Permissions)?;
    if selected.dev() != m.dev() || selected.ino() != m.ino() {
        return Err(WalletError::RecoveryGuarded);
    }
    setup::private_directory(cache)
}

fn canonical_record_max(path: &Path, max: usize) -> usize {
    match path.file_name().and_then(|v| v.to_str()) {
        Some("history-trust") => crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
        Some("receive-discovery" | "change-discovery") => 4096,
        Some("software-backend" | "recovery-backend") => 234,
        _ => max,
    }
}
pub(crate) struct PendingRecoveredOwner {
    selected: SelectedRecoveryAccount,
    operation: Id,
    binding: Id,
    records: SelectedRecordKey,
    wrapping: x25519::Identity,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    operation: Id,
    binding: Id,
    original: Id,
    association: Id,
    clock: PathBuf,
    archive: PathBuf,
    archive_sha: Id,
    verifier: PathBuf,
    verifier_sha: Id,
    envelope: PathBuf,
    envelope_sha: Id,
    provider: PathBuf,
    provider_sha: Id,
    history: PathBuf,
    history_sha: Id,
    genesis: PathBuf,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    operation: Id,
    binding: Id,
    public_pages: PathBuf,
    verified_height: u64,
    writer_generation: u64,
    available_received: usize,
}
pub(crate) enum RecoveryProgressState {
    Pending,
    Selected {
        verified_height: u64,
        writer_generation: u64,
    },
}
/// Explicit authenticated retained-state acquisition. Selection is historical
/// progress, never current writer/readiness or automatic continuation authority.
pub(crate) fn recovery_progress(
    records: &SelectedRecordKey,
    operation: Id,
    binding: Id,
) -> Result<Option<RecoveryProgressState>> {
    let directory = records.root();
    require_marker(directory, records.vault_id())?;
    let Some(raw) = read_record(records, &directory.join(PENDING), MAX_READY)? else {
        if read_record(records, &directory.join(READY), MAX_READY)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        return Ok(None);
    };
    let pending: Pending =
        serde_json::from_slice(&raw).map_err(|_| WalletError::RecoveryGuarded)?;
    if pending.operation != operation || pending.binding != binding {
        return Err(WalletError::RecoveryGuarded);
    }
    let Some(raw) = read_record(records, &directory.join(READY), MAX_READY)? else {
        return Ok(Some(RecoveryProgressState::Pending));
    };
    let selected: Selection =
        serde_json::from_slice(&raw).map_err(|_| WalletError::RecoveryGuarded)?;
    if selected.operation != operation
        || selected.binding != binding
        || selected.public_pages != directory.join("public-pages")
        || selected.writer_generation == 0
        || crate::secret_store::read_private(&directory.join("restore-complete"), 64)?
            != b"CEC-S26-RESTORED-REOPENED\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let enrollment = read_record(records, &directory.join("owner/enrollment"), 16384)?
        .ok_or(WalletError::RecoveryGuarded)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if Id::from(Sha256::digest(pair.original)) != pending.original {
        return Err(WalletError::RecoveryGuarded);
    }
    let fence = crate::secret_store::read_private(
        &directory.join("same-pair-fence"),
        pair.capacity.max_body(),
    )?;
    let verified = crate::pndr_owner_restore::committed(&fence, &pair)?;
    let statement = verified.statement();
    let writer = read_record(records, &directory.join("writer-context"), 40)?
        .ok_or(WalletError::RecoveryGuarded)?;
    if writer.len() != 40
        || statement.kind != cec_core::pndr_publication::FENCE
        || statement.generation.checked_add(1) != Some(selected.writer_generation)
        || writer[..8] != selected.writer_generation.to_be_bytes()
        || writer[8..] != statement.next_session
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(Some(RecoveryProgressState::Selected {
        verified_height: selected.verified_height,
        writer_generation: selected.writer_generation,
    }))
}

impl PendingRecoveredOwner {
    pub(crate) fn new(
        selected: SelectedRecoveryAccount,
        operation: Id,
        binding: Id,
        records: SelectedRecordKey,
        wrapping: x25519::Identity,
    ) -> Result<Self> {
        if [operation, binding].contains(&[0; 32]) || recovery_profile(records.root()).is_err() {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(records.root(), records.vault_id())?;
        Ok(Self {
            selected,
            operation,
            binding,
            records,
            wrapping,
        })
    }
    pub(crate) fn restore(
        self,
        request: OwnerRestoreRequest,
        receiver: Option<ReceiverRestoreTrust<'_>>,
        before_new_fence: Option<&dyn Fn() -> Result<()>>,
    ) -> Result<RecoveredOwner> {
        if request.destination != self.records.root()
            || !matches!(
                request.kit.factor,
                crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1
            )
            || request.kit.trust != self.selected.summary().trust
            || (receiver.is_some()
                && crate::receiver_endpoint::installed_recovery_endpoint(self.records.root()).is_none())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let summary = self.selected.summary().clone();
        let installed = crate::receiver_endpoint::installed_recovery_endpoint(self.records.root()).is_some();
        let pending = Pending {
            operation: self.operation,
            binding: self.binding,
            original: Sha256::digest(summary.trust.original).into(),
            association: summary.association,
            clock: request.clock.clone(),
            archive: request.kit.worker.path.clone(),
            archive_sha: request.kit.worker.sha256,
            verifier: request.archive_verifier.path.clone(),
            verifier_sha: request.archive_verifier.sha256,
            envelope: request.envelope_worker.path.clone(),
            envelope_sha: request.envelope_worker.sha256,
            provider: request.provider_worker.path.clone(),
            provider_sha: request.provider_worker.sha256,
            history: request.history_helper.path.clone(),
            history_sha: request.history_helper.sha256,
            genesis: request.engine_genesis.clone(),
        };
        retain_record(
            &self.records,
            &request.destination.join(PENDING),
            &serde_json::to_vec(&pending).map_err(|_| WalletError::Artifact)?,
            MAX_READY,
        )
        .inspect_err(|error| {
            eprintln!("PNDR_RECOVERED_OWNER stage=PENDING_SELECTION class={error}")
        })?;
        let inputs = self
            .selected
            .with_original_material(|_leaf, summary, kit, card| {
                let c = summary.native_context;
                SoftwareRecoveryKitV1::materialize_recovered_original(
                    &summary.trust,
                    &ExpectedKitAccount {
                        owner: summary.owner,
                        network: c[0],
                        config: c[1],
                        profile: c[2],
                        genesis: c[3],
                        association: summary.association,
                    },
                    kit,
                    card,
                    &request.kit.worker,
                )
            })
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=ORIGINAL_INPUTS class={error}")
            })?;
        let backend = OriginalBackendCredential::from_custody(&crate::secret_store::read_private(
            &inputs.path().join("software-backend"),
            234,
        )?)?;
        let completed = crate::pndr_owner_restore::shared_restore_finished(&request.destination)?;
        if installed && !completed && receiver.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let service_kit = Zeroizing::new(crate::secret_store::read_private(
            &inputs.path().join("service-recovery"),
            16384,
        )?);
        let endpoint_evidence = if installed {
            Some(crate::receiver_endpoint::acquire_or_reopen_installed(
                &self.records,
                &summary.trust.original,
                &service_kit,
                receiver.map(|trust| trust.endpoint),
                completed,
            )?)
        } else {
            crate::receiver_endpoint::acquire_or_reopen(
                &self.records,
                &summary.trust.original,
                &service_kit,
                request
                    .coordinator
                    .parent()
                    .ok_or(WalletError::Permissions)?,
                completed,
            )?
        };
        if let Some(evidence) = &endpoint_evidence {
            evidence.retain(&self.records)?;
        }
        let directory = request.destination.clone();
        let clock = request.clock.clone();
        let report = if crate::pndr_owner_restore::shared_restore_finished(&directory).inspect_err(
            |error| eprintln!("PNDR_RECOVERED_OWNER stage=FINISHED_PHASE class={error}"),
        )? {
            let bytes = read_record(&self.records, &directory.join(READY), MAX_READY)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let saved: Selection =
                serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
            if saved.operation != self.operation || saved.binding != self.binding {
                return Err(WalletError::RecoveryGuarded);
            }
            saved.report(&directory)?
        } else {
            crate::pndr_owner_restore::restore_recovered_destination(
                request,
                &inputs,
                &self.records,
                &self.wrapping,
                &backend,
                &mut |store| check_store(store, &self.selected),
                &mut |report| {
                    if let Some(evidence) = &endpoint_evidence {
                        evidence.retain(&self.records)?;
                    }
                    retain_runtime_lock(&directory, &self.records)?;
                    let saved = Selection {
                        operation: self.operation,
                        binding: self.binding,
                        public_pages: report.public_pages.clone(),
                        verified_height: report.verified_height,
                        writer_generation: report.writer_generation,
                        available_received: report.available_received,
                    };
                    retain_record(
                        &self.records,
                        &directory.join(READY),
                        &serde_json::to_vec(&saved).map_err(|_| WalletError::Artifact)?,
                        MAX_READY,
                    )
                },
                endpoint_evidence.as_ref().filter(|_| installed),
                receiver.map(|trust| trust.archive_opener),
                before_new_fence,
            )
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=RESTORE_ENGINE class={error}")
            })?
        };
        seal_recovered_public_cache(self.records.root(), &report.public_pages)?;
        let epoch: [u8; 40] = read_record(&self.records, &report.writer_context, 40)?
            .ok_or(WalletError::RecoveryGuarded)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let inner =
            crate::pndr_owner_restore::read_shared_archive_opening(&self.records, &self.wrapping)?;
        let owner = RecoveredOwner {
            inner,
            report,
            records: self.records,
            selected: self.selected,
            summary,
            backend,
            clock,
            epoch,
            binding: self.binding,
            start_admitted: None,
            wrapping: self.wrapping,
        };
        owner.check_ready()?;
        Ok(owner)
    }
}
impl Selection {
    fn report(self, directory: &Path) -> Result<OwnerRestoreReport> {
        if self.public_pages.parent() != Some(directory)
            || self.verified_height == 0
            || self.writer_generation == 0
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(OwnerRestoreReport {
            destination: directory.into(),
            original_inputs: directory.join("owner"),
            indexed_wallet: directory.join("reconstruction/restored/data"),
            keyring: directory.join("reconstruction/restored/keyring"),
            writer_context: directory.join("writer-context"),
            public_pages: self.public_pages,
            history_cache: directory.join("history-cache"),
            verified_height: self.verified_height,
            writer_generation: self.writer_generation,
            available_received: self.available_received,
            disk_reopened: true,
            history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS",
        })
    }
}
fn check_store(store: &mut WalletStore, selected: &SelectedRecoveryAccount) -> Result<()> {
    selected.with_original_material(|leaf, summary, _, _| {
        if store.seed_copy()?.as_slice() != leaf
            || crate::wallet_store::pndr_recovery::joint_enrollment(store)?.0
                != summary.trust.original
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    })
}
fn runtime_lock(directory: &Path, create: bool) -> Result<(File, [u8; 16])> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let lock = OpenOptions::new()
        .create_new(create)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(LOCK))
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let stat = lock.metadata().map_err(|_| WalletError::Io)?;
    if !stat.is_file()
        || stat.uid() != unsafe { libc::geteuid() }
        || stat.mode() & 0o7777 != 0o600
        || stat.nlink() != 1
        || stat.len() != 0
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut identity = [0; 16];
    identity[..8].copy_from_slice(&stat.dev().to_be_bytes());
    identity[8..].copy_from_slice(&stat.ino().to_be_bytes());
    Ok((lock, identity))
}

fn retain_runtime_lock(directory: &Path, records: &SelectedRecordKey) -> Result<()> {
    let lock_path = directory.join(LOCK);
    let create = match fs::symlink_metadata(&lock_path) {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return Err(WalletError::Permissions),
    };
    let (lock, identity) = runtime_lock(directory, create)?;
    lock.sync_all().map_err(|_| WalletError::Io)?;
    File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| WalletError::Io)?;
    retain_record(
        records,
        &directory.join("recovered-owner-lock-selection"),
        &identity,
        16,
    )
}

pub(crate) fn current_services(
    custody: &dyn ProtectedRuntimeCustody,
    report: &OwnerRestoreReport,
    trust: &crate::pndr_recovery_kit::KitTrust,
    config: &OwnerRuntimeConfig,
    genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
) -> Result<(crate::pndr_owner_services::PndrOwnerServices, File)> {
    custody.check_config(config)?;
    let original = trust.original;
    let context = genesis.ledger().context();
    if original[..128]
        != [
            context.network,
            context.config,
            context.profile,
            genesis.ledger().genesis_hash(),
        ]
        .concat()
    {
        return Err(WalletError::Network);
    }
    config
        .engine_genesis
        .private_bytes(32 * 1024 * 1024)
        .map_err(|_| WalletError::Artifact)?;
    let settings = &config.services;
    for (pin, max) in [
        (&settings.original, 160),
        (&settings.enrollment, 16384),
        (&settings.receive_enrollment, 16384),
        (&settings.writer_context, 40),
        (&settings.recovery_backend, 234),
        (&settings.sender_key_cipher, 65536),
        (&settings.discovery_original, 4096),
        (&settings.discovery_key_cipher, 65536),
    ] {
        custody.read_pin(pin, max)?;
    }
    let lease = custody.setup_lease()?;
    let worker = |pin: &PinnedFile| pin.worker().map_err(|_| WalletError::Artifact);
    let recipients = settings
        .recipients
        .iter()
        .map(|(route, recipient)| {
            let route: Id = hex::decode(route)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            custody.read_pin(&recipient.enrollment, 16384)?;
            custody.read_pin(&recipient.key_cipher, 65536)?;
            Ok((
                route,
                crate::pndr_owner_services::RecipientServiceConfig {
                    enrollment: recipient.enrollment.path.clone(),
                    key_cipher: recipient.key_cipher.path.clone(),
                },
            ))
        })
        .collect::<Result<_>>()?;
    let services = crate::pndr_owner_services::PndrOwnerServices::new_protected(
        crate::pndr_owner_services::OwnerServiceConfig {
            current_local_plan: None,
            replacement_bootstrap: None,
            archive_codec: settings.archive_codec.into(),
            owner_root: custody.directory().to_owned(),
            original: settings.original.path.clone(),
            receive_enrollment: settings.receive_enrollment.path.clone(),
            recovery_backend: settings.recovery_backend.path.clone(),
            endpoint_root: settings.endpoint_root.clone(),
            writer_context: settings.writer_context.path.clone(),
            clock: settings.clock.clone(),
            recipients,
            sender_key_cipher: settings.sender_key_cipher.path.clone(),
            discovery_original: settings.discovery_original.path.clone(),
            discovery_key_cipher: settings.discovery_key_cipher.path.clone(),
            archive_worker: worker(&settings.archive_worker)?,
            archive_verifier: worker(&settings.archive_verifier)?,
            envelope_worker: worker(&settings.envelope_worker)?,
            provider_worker: worker(&settings.provider_worker)?,
            current_discovery_worker: settings
                .current_discovery_worker
                .as_ref()
                .map(worker)
                .transpose()?,
            directory_floor: None,
            history_helper: crate::pndr_owner_services::WorkerPin {
                path: config.history_helper.path.as_path().into(),
                sha256: config
                    .history_helper
                    .worker()
                    .map_err(|_| WalletError::Artifact)?
                    .sha256,
            },
            engine_genesis: config.engine_genesis.path.as_path().into(),
            history_blocks: report.history_cache.clone(),
            public_pages: report.public_pages.clone(),
            required_until: settings.required_until,
        },
        genesis.clone(),
        custody.service_custody(settings)?,
    )?;
    let services = if genesis.ledger().descriptor().dpos_b04_local() {
        services.with_pinned_writer(
            custody
                .shared_writer_epoch()
                .ok_or(WalletError::RecoveryGuarded)?,
        )?
    } else {
        services
    };
    Ok((services, lease))
}

pub(crate) struct RecoveredOwner {
    report: OwnerRestoreReport,
    records: SelectedRecordKey,
    binding: Id,
    start_admitted: Option<crate::native_session_recovered_master::StartAdmission>,
    wrapping: x25519::Identity,
    clock: PathBuf,
    selected: SelectedRecoveryAccount,
    summary: FactorSummary,
    inner: x25519::Identity,
    backend: OriginalBackendCredential,
    epoch: [u8; 40],
}

/// Checked original-side endpoint. Only genuine recovered custody can issue it.
pub(crate) struct SharedRecoveredBinding {
    pub(crate) commitment: Id,
    pub(crate) records: SelectedRecordKey,
    pub(crate) directory: PathBuf,
    pub(crate) identity: cec_wallet_catalog::ImportedIdentity,
    pub(crate) material: Id,
    pub(crate) original: [u8; 160],
    pub(crate) association: Id,
}

impl RecoveredOwner {
    pub(crate) fn check_chain_context(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        self.check_ready()?;
        let original = self.summary.trust.original;
        let context = genesis.ledger().context();
        if original[..32] != context.network
            || original[32..64] != context.config
            || original[64..96] != context.profile
            || original[96..128] != genesis.ledger().genesis_hash()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if s25::is_restored_owner_root(self.directory()) {
            let permit = genesis.ledger().descriptor().local_pndr_authorization()
                .ok_or(WalletError::Network)?;
            let checked = s25::verify_manifest(permit.manifest()).map_err(|_| WalletError::Network)?;
            let raw = self.read(
                &self.report.original_inputs.join("history-trust"),
                crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
            )?;
            let saved = recovery_profile(self.directory())?.history(&raw, &original)?;
            let authorization = cec_core::cj::encode(permit.manifest())
                .map_err(|_| WalletError::Artifact)?;
            if saved.history.authorization()? != authorization
                || checked.owners[1].owner_key != self.summary.owner
                || !genesis.ledger().descriptor().network_admission_allowed()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }

    fn shared_commitment(&self) -> Result<Id> {
        self.check_ready()?;
        let mut h = Sha256::new();
        h.update(b"CEC-W06-S09-RECOVERED-CUSTODY-v1\0");
        h.update(self.records.vault_id());
        h.update(self.binding);
        h.update(
            serde_json::to_vec(self.selected.allocation()).map_err(|_| WalletError::Artifact)?,
        );
        h.update(self.epoch);
        Ok(h.finalize().into())
    }

    pub(crate) fn check_shared_endpoint(
        &self,
        endpoint: &crate::native_session::shared_writer::Endpoint,
    ) -> Result<()> {
        if !endpoint.matches(
            self.shared_commitment()?,
            &self.records,
            self.records.root(),
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn shared_binding(
        &self,
        checker: &crate::wallet_recovery_package::OfflineChecker,
    ) -> Result<SharedRecoveredBinding> {
        let commitment = self.shared_commitment()?;
        self.selected
            .with_original_material(|leaf, summary, kit, card| {
                let c = summary.native_context;
                let capture = crate::selected_spending::SelectedSpending::from_custody(
                    leaf,
                    Zeroizing::new(kit.to_vec()),
                    Zeroizing::new(card.to_vec()),
                    ExpectedKitAccount {
                        owner: summary.owner,
                        network: c[0],
                        config: c[1],
                        profile: c[2],
                        genesis: c[3],
                        association: summary.association,
                    },
                    summary.trust.clone(),
                    checker,
                )?;
                Ok(SharedRecoveredBinding {
                    commitment,
                    records: self.records.clone(),
                    directory: self.records.root().to_owned(),
                    identity: capture.identity(),
                    material: capture.authority_digest(),
                    original: summary.trust.original,
                    association: summary.association,
                })
            })
    }

    /// Reuse the authenticated original factors with this destination's wrapping;
    /// the original recovery selection remains untouched through later returns.
    pub(crate) fn prepare_shared_return(
        &self,
        request: &OwnerRestoreRequest,
        operation: Id,
        predecessor_generation: u64,
    ) -> Result<crate::protected_setup::PendingSharedOwner> {
        use age::secrecy::ExposeSecret;
        let base =
            cec_core::pndr_wallet_w06_s09_binding::shared_base_for_recovered(self.records.root())
                .ok_or(WalletError::RecoveryGuarded)?;
        self.check_ready()?;
        if request.kit.trust != self.summary.trust
            || !matches!(
                request.kit.factor,
                crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.selected
            .with_original_material(|leaf, summary, kit, card| {
                let c = summary.native_context;
                let inputs = SoftwareRecoveryKitV1::materialize_recovered_original(
                    &summary.trust,
                    &ExpectedKitAccount {
                        owner: summary.owner,
                        network: c[0],
                        config: c[1],
                        profile: c[2],
                        genesis: c[3],
                        association: summary.association,
                    },
                    kit,
                    card,
                    &request.kit.worker,
                )?;
                let mut h = Sha256::new();
                h.update(b"CEC-W06-S09-RECOVERED-SHARED-KEY-v1\0");
                h.update(self.wrapping.to_string().expose_secret().as_bytes());
                let local_key = Zeroizing::new(<Id>::from(h.finalize()));
                crate::protected_setup::PendingSharedOwner::new_recovered(
                    operation,
                    self.shared_commitment()?,
                    self.records.vault_id(),
                    summary.association,
                    &summary.trust,
                    leaf,
                    self.wrapping.clone(),
                    &local_key,
                    inputs,
                    base,
                    predecessor_generation,
                )
            })
    }

    pub(crate) fn binding(&self) -> Id {
        self.binding
    }
    pub(crate) fn contact_root(&self) -> Id {
        self.summary.trust.receive_root
    }
    pub(crate) fn admit_recovered_start(
        &mut self,
        admission: crate::native_session_recovered_master::StartAdmission,
    ) {
        self.start_admitted = Some(admission);
    }
    pub(super) fn revoke_recovered_start(&mut self) {
        self.start_admitted = None;
    }
    /// Complete a separately checked external checkpoint only after this
    /// capability's genuine original-rooted FENCE and native disk reopen.
    pub(crate) fn attach_swap_recovery(
        &self,
        package: &crate::swap_recovery::InactivePackage,
        runtime: &crate::swap_recovery_activation::ExternalActivation,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        if !genesis.ledger().descriptor().swaps_s18_local()
            || cec_core::pndr_swaps_s18_binding::for_restored(self.directory()).is_none()
            || !self.report.disk_reopened
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut current = self
            .open_current(config, genesis, deadline)
            .inspect_err(|error| {
                crate::indexed_store::history_failure("S18_EXTERNAL_OPEN_CURRENT", error)
            })?;
        crate::swap_recovery_activation::attach_selected_external(
            package,
            runtime,
            &mut current.wallet.store,
            &self.records,
        )
    }
    pub(crate) fn records(&self) -> &SelectedRecordKey {
        &self.records
    }

    pub(crate) fn report(&self) -> &OwnerRestoreReport {
        &self.report
    }

    fn read(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = read_record(&self.records, path, canonical_record_max(path, max))?
            .ok_or(WalletError::RecoveryGuarded)?;
        if bytes.len() > max {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }

    fn pin_bytes(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        if path.starts_with(self.directory()) {
            self.read(path, max)
        } else {
            crate::protected_worker::require_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
            Ok(Zeroizing::new(setup::read(path, max)?.to_vec()))
        }
    }

    pub(crate) fn pin(&self, path: &Path, max: usize) -> Result<PinnedFile> {
        Ok(PinnedFile {
            path: path.to_owned(),
            sha256_hex: hex::encode(Sha256::digest(&*self.pin_bytes(path, max)?)),
        })
    }

    /// Check the actual protected service routes/capacity before retaining a
    /// payment. This holds destination custody but opens no financial wallet.
    pub(crate) fn preflight_proposed_payment(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        command: Id,
        request: &crate::NamPaymentRequest,
        recipients: &[crate::pndr_send_contact::CheckedReceivingPolicy],
        sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
        planned_changes: usize,
    ) -> Result<crate::pndr_owner_services::WorkflowCapacityPreflight> {
        let (services, _lease) =
            current_services(self, &self.report, &self.summary.trust, config, genesis)?;
        let result = services.preflight_proposed_payment(
            command,
            request,
            recipients,
            sender,
            planned_changes,
        )?;
        self.check_ready()?;
        Ok(result)
    }

    /// Open the genuine retained financial selection for policy preview. No
    /// actor is started and no previous Start approval is restored here.
    pub(crate) fn open_current(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<crate::CurrentWallet> {
        // The checked B06 route is the selected original SavedKit owner. This
        // independent master-catalog opener has no B06 native startup scope.
        if genesis.ledger().descriptor().dpos_b06_local() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.open_current_guarded(config, genesis, deadline, None)
            .map(|(current, _)| current)
    }

    /// Repeat the original config/pin/custody admission against a retained B04
    /// opening. It never takes a second financial writer or changes selection.
    pub(crate) fn recheck_prepared_b04_start(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        current: &mut crate::CurrentWallet,
    ) -> Result<()> {
        let expected = current.genesis.ledger();
        let requested = genesis.ledger();
        if !requested.descriptor().dpos_b04_local()
            || !requested.descriptor().network_admission_allowed()
            || self.directory().as_os_str()
                != Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT).as_os_str()
            || requested.context() != expected.context()
            || requested.genesis_hash() != expected.genesis_hash()
            || requested.descriptor().bytes() != expected.descriptor().bytes()
            || genesis.engine_sha256() != current.genesis.engine_sha256()
        {
            return Err(WalletError::Network);
        }
        // Reuse the exact pre-opening pin/worker/original-input checks; only
        // financial custody/history reopening is omitted while its lease lives.
        let (_services, lease) =
            current_services(self, &self.report, &self.summary.trust, config, genesis)?;
        check_store(&mut current.wallet.store, &self.selected)?;
        current
            .wallet
            .store
            .check_joint_selection(current.view.selection_hash())?;
        drop(lease);
        Ok(())
    }

    pub(crate) fn open_current_guarded(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
        authority: Option<std::sync::Arc<crate::interactive_authority::InteractiveAuthority>>,
    ) -> Result<(
        crate::CurrentWallet,
        Option<crate::protected_setup::owner::restore_owner::RestoredStartScope>,
    )> {
        if genesis.ledger().descriptor().dpos_b06_local() {
            return Err(WalletError::RecoveryGuarded);
        }
        let b04 = genesis.ledger().descriptor().dpos_b04_local();
        #[cfg(feature = "pndr-local-network-candidate")]
        let s25_catch_up = !b04 && s25::is_restored_owner_root(self.directory());
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let s25_catch_up = false;
        if (b04 && authority.is_none()) || (!b04 && !s25_catch_up && authority.is_some()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (services, lease) = current_services(
            self,
            &self.report,
            &self.summary.trust,
            config,
            genesis.clone(),
        )?;
        let services = std::sync::Arc::new(services);
        let report = &self.report;
        let wallet_id = self.summary.trust.original[128..]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        #[allow(unused_mut)]
        let mut native_scope = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        let opened = if let Some(authority) = authority.as_ref().filter(|_| b04) {
            let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
                authority.clone(),
                genesis.clone(),
            )?;
            let (opened, guard) = services.reopen_b06_for_start(
                &report.indexed_wallet,
                &report.keyring,
                wallet_id,
                deadline,
                chain.clone(),
            )?;
            native_scope = Some(
                crate::protected_setup::owner::restore_owner::RestoredStartScope::new(
                    guard,
                    services.clone(),
                    chain,
                    deadline,
                ),
            );
            opened
        } else {
            services.reopen_published(
                &report.indexed_wallet,
                &report.keyring,
                wallet_id,
                Some(deadline),
            )?
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let opened = services.reopen_published(
            &report.indexed_wallet,
            &report.keyring,
            wallet_id,
            Some(deadline),
        )?;
        #[allow(unused_mut)]
        let (mut wallet, mut view) = opened;
        self.check_ready()?;
        check_store(&mut wallet.store, &self.selected)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(authority) = authority.filter(|_| s25_catch_up) {
            let chain = crate::pndr_owner_backend::ChainDispatch::capture_installed_sync(
                authority, genesis.clone(),
            )?;
            services.catch_up_gui_s25_start_history(
                &mut wallet, &mut view, &chain, deadline, self.contact_root(),
                crate::pndr_owner_backend::gui_s25_local_original(self.binding()),
            )?;
        }
        drop(lease);
        Ok((
            crate::CurrentWallet {
                wallet,
                view,
                genesis: genesis.clone(),
                config: crate::cli::Config {
                    wallet_dir: report
                        .indexed_wallet
                        .parent()
                        .ok_or(WalletError::Artifact)?
                        .into(),
                    api_address: "127.0.0.1:1".parse().map_err(|_| WalletError::Artifact)?,
                    native_observer: config.history_helper.path.as_path().into(),
                    engine_genesis_file: config.engine_genesis.path.as_path().into(),
                    history_cache: report.history_cache.clone(),
                    public_pages_v2: Some(report.public_pages.clone()),
                },
            },
            native_scope,
        ))
    }

    pub(crate) fn configure_restored(
        &self,
        mut c: OwnerRuntimeConfig,
    ) -> Result<OwnerRuntimeConfig> {
        self.check_ready()?;
        let r = &self.report;
        let pin = |path: PathBuf, max| -> Result<PinnedFile> {
            Ok(PinnedFile {
                sha256_hex: hex::encode(Sha256::digest(&*self.read(&path, max)?)),
                path,
            })
        };
        c.owner_root = self.directory().to_owned();
        c.wallet_directory = r
            .indexed_wallet
            .parent()
            .ok_or(WalletError::Artifact)?
            .into();
        c.restored_indexed_directory = Some(r.indexed_wallet.clone());
        c.keyring_directory = r.keyring.clone();
        c.public_pages = r.public_pages.clone();
        c.history_blocks = r.history_cache.clone();
        c.socket = recovered_socket(self.directory())?;
        c.open_mode = crate::pndr_owner_runtime::OpenMode::Published;
        c.services.original = pin(r.original_inputs.join("original"), 160)?;
        c.services.receive_enrollment = pin(r.original_inputs.join("enrollment"), 16384)?;
        if crate::receiver_endpoint::selected(self.records.root()) {
            c.services.enrollment = c.services.receive_enrollment.clone();
        }
        c.services.recovery_backend = pin(r.original_inputs.join("software-backend"), 234)?;
        c.services.writer_context = pin(r.writer_context.clone(), 40)?;
        c.services.sender_key_cipher = pin(r.original_inputs.join("change-key-cipher"), 65536)?;
        c.services.discovery_original = pin(r.original_inputs.join("receive-discovery"), 4096)?;
        c.services.discovery_key_cipher = pin(r.original_inputs.join("receive-key-cipher"), 65536)?;
        c.services.current_local_plan = None;
        c.services.replacement_bootstrap = None;
        if recovery_profile(self.directory())?.is_swaps_s18() {
            // The current-discovery override owns source-account execution.
            // Restored Bob uses the normal provider with its imported factors.
            c.services.current_discovery_worker = None;
        }
        let peer_recipients = if recovery_profile(self.directory())?
            == crate::pndr_owner_restore::RecoveryProfile::DposB04
        {
            c.services
                .recipients
                .iter()
                .filter(|(route, recipient)| b04_peer_recipient(route, recipient))
                .map(|(route, recipient)| (route.clone(), recipient.clone()))
                .collect::<BTreeMap<_, _>>()
        } else if recovery_profile(self.directory())?.is_swaps_s18() {
            c.services
                .recipients
                .iter()
                .filter(|(route, recipient)| {
                    s18_alice_recipient(self.directory(), route, recipient)
                })
                .map(|(route, recipient)| (route.clone(), recipient.clone()))
                .collect::<BTreeMap<_, _>>()
        } else if s25::is_restored_owner_root(self.directory()) {
            c.services
                .recipients
                .iter()
                .filter(|(route, recipient)| s25_peer_recipient(route, recipient))
                .map(|(route, recipient)| (route.clone(), recipient.clone()))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        c.services.recipients.clear();
        c.services.recipients.extend(peer_recipients);
        // These two pins were derived above from this destination's authenticated
        // imported records. The immutable payment still names its original
        // locator; preflight refuses if it differs rather than retargeting it.
        c.services.recipients.insert(
            c.services.discovery_key_cipher.sha256_hex.clone(),
            RecipientServiceSettings {
                enrollment: c.services.receive_enrollment.clone(),
                key_cipher: c.services.discovery_key_cipher.clone(),
            },
        );
        c.own_contact_root_hex = hex::encode(self.summary.trust.receive_root);
        c.own_change_root_hex = hex::encode(self.summary.trust.change_root);
        // The restored selection authenticates a floor, not a ceiling on later
        // history. A caller's later target still has to pass ordinary download,
        // signed replay and private-state guards before any height is selected.
        c = configure_history_target(c, r.verified_height);
        self.check_config(&c)?;
        Ok(c)
    }
    fn check_ready(&self) -> Result<()> {
        self.checked_fence_certificate().map(|_| ())
    }

    /// Public signed recovery DATA from this authenticated completed owner.
    /// This grants neither a current writer nor authority to repeat FENCE.
    pub(crate) fn recovery_fence_certificate(&self) -> Result<Vec<u8>> {
        self.checked_fence_certificate()
    }

    fn checked_fence_certificate(&self) -> Result<Vec<u8>> {
        let report = &self.report;
        let directory = self.directory();
        require_marker(directory, self.records.vault_id())?;
        require_marker(&report.keyring, self.records.vault_id())?;
        for path in [
            &report.original_inputs,
            &report.indexed_wallet,
            &report.public_pages,
            &report.history_cache,
        ] {
            setup::private_directory(path)?;
        }
        if recovery_profile(directory).is_err()
            || report.original_inputs != directory.join("owner")
            || report.indexed_wallet != directory.join("reconstruction/restored/data")
            || report.keyring != directory.join("reconstruction/restored/keyring")
            || report.writer_context != directory.join("writer-context")
            || report.history_cache != directory.join("history-cache")
            || report.public_pages.parent() != Some(directory)
            || !report.disk_reopened
            || crate::secret_store::read_private(&directory.join("restore-complete"), 64)?
                != b"CEC-S26-RESTORED-REOPENED\n"
            || self.read(&report.writer_context, 40)?.as_slice() != self.epoch
            || self
                .read(&report.original_inputs.join("original"), 160)?
                .as_slice()
                != self.summary.trust.original
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for marker in [
            crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER,
            crate::pndr_owner_handoff::INCOMPLETE_MARKER,
        ] {
            match fs::symlink_metadata(report.keyring.join(marker)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        let enrollment = self.read(&report.original_inputs.join("enrollment"), 16384)?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if pair.original != self.summary.trust.original {
            return Err(WalletError::RecoveryGuarded);
        }
        let fence = crate::secret_store::read_private(
            &directory.join("same-pair-fence"),
            pair.capacity.max_body(),
        )?;
        let verified = crate::pndr_owner_restore::committed(&fence, &pair)?;
        let statement = verified.statement();
        if statement.kind != cec_core::pndr_publication::FENCE
            || statement.generation.checked_add(1) != Some(report.writer_generation)
            || statement.next_session != self.epoch[8..]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(fence)
    }

    fn check_services(&self, settings: &ServiceSettings) -> Result<()> {
        let report = &self.report;
        if settings.endpoint_root
            != recovery_profile(self.directory())?
                .run_root()
                .join(recovery_profile(self.directory())?.coordinator_role())
            || settings.enrollment.path
                != if crate::receiver_endpoint::selected(self.records.root()) {
                    report.original_inputs.join("enrollment")
                } else {
                    settings.endpoint_root.join("enrollment")
                }
            || settings.original.path != report.original_inputs.join("original")
            || settings.receive_enrollment.path != report.original_inputs.join("enrollment")
            || settings.recovery_backend.path != report.original_inputs.join("software-backend")
            || settings.writer_context.path != report.writer_context
            || settings.sender_key_cipher.path != report.original_inputs.join("change-key-cipher")
            || settings.discovery_original.path != report.original_inputs.join("receive-discovery")
            || settings.discovery_key_cipher.path
                != report.original_inputs.join("receive-key-cipher")
            || settings.clock != self.clock
            || settings.required_until != self.summary.trust.required_until
            || !matches!(settings.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
            || settings.replacement_bootstrap.is_some()
            || settings.current_local_plan.is_some()
            || (s25::is_restored_owner_root(self.directory())
                && settings.current_discovery_worker.is_none())
            || (recovery_profile(self.directory())?.is_swaps_s18()
                && settings.current_discovery_worker.is_some())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if !settings.recipients.is_empty() {
            let enrollment = self.pin(&report.original_inputs.join("enrollment"), 16384)?;
            let key_cipher = self.pin(&report.original_inputs.join("receive-key-cipher"), 65536)?;
            if recovery_profile(self.directory())?
                == crate::pndr_owner_restore::RecoveryProfile::DposB04
            {
                check_b04_recipient_routes(&settings.recipients, &enrollment, &key_cipher)?;
            } else if s25::is_restored_owner_root(self.directory()) {
                check_s25_recipient_routes(&settings.recipients, &enrollment, &key_cipher)?;
            } else if recovery_profile(self.directory())?.is_swaps_s18() {
                check_s18_recipient_routes(
                    self.directory(),
                    &settings.recipients,
                    &enrollment,
                    &key_cipher,
                )?;
            } else {
                check_self_recipient_routes(&settings.recipients, &enrollment, &key_cipher)?;
            }
        }
        Ok(())
    }
}

impl ProtectedRuntimeCustody for RecoveredOwner {
    fn directory(&self) -> &Path {
        &self.report.destination
    }

    fn check_config(&self, config: &OwnerRuntimeConfig) -> Result<()> {
        self.check_ready()?;
        let report = &self.report;
        let original = self.summary.trust.original;
        if config.schema != crate::pndr_owner_runtime::SCHEMA
            || config.socket != recovered_socket(self.directory())?
            || config.owner_root != self.directory()
            || config.wallet_directory
                != report
                    .indexed_wallet
                    .parent()
                    .ok_or(WalletError::Artifact)?
            || config.restored_indexed_directory.as_ref() != Some(&report.indexed_wallet)
            || config.keyring_directory != report.keyring
            || config.history_blocks != report.history_cache
            || config.public_pages != report.public_pages
            || !matches!(config.open_mode, OpenMode::Published)
            || config.expected.network_hex != hex::encode(&original[..32])
            || config.expected.config_hex != hex::encode(&original[32..64])
            || config.expected.profile_hex != hex::encode(&original[64..96])
            || config.expected.genesis_hex != hex::encode(&original[96..128])
            || config.own_contact_root_hex != hex::encode(self.summary.trust.receive_root)
            || config.own_change_root_hex != hex::encode(self.summary.trust.change_root)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::protected_worker::require_tmpfs(
            config.socket.parent().ok_or(WalletError::Permissions)?,
        )?;
        self.check_services(&config.services)
    }

    fn setup_lease(&self) -> Result<File> {
        let (lock, identity) = runtime_lock(self.directory(), false)?;
        if self
            .read(&self.directory().join("recovered-owner-lock-selection"), 16)?
            .as_slice()
            != identity
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_ready()?;
        Ok(lock)
    }

    fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        check_store(store, &self.selected)
    }

    fn read_pin(&self, pin: &PinnedFile, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = self.pin_bytes(&pin.path, max)?;
        if hex::encode(Sha256::digest(&*bytes)) != pin.sha256_hex {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(bytes)
    }

    fn identity(&self) -> &x25519::Identity {
        &self.inner
    }

    fn restored_inputs(&self) -> Option<&Path> {
        Some(&self.report.original_inputs)
    }

    fn restored_history_pin(&self) -> Result<Option<PinnedFile>> {
        let path = self.report.original_inputs.join("history-trust");
        let bytes = self.read(&path, crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES)?;
        Ok(Some(PinnedFile {
            path,
            sha256_hex: hex::encode(Sha256::digest(&*bytes)),
        }))
    }

    fn service_custody(
        &self,
        settings: &ServiceSettings,
    ) -> Result<crate::pndr_owner_services::SelectedServiceCustody> {
        self.check_services(settings)?;
        let mut encrypted_paths = BTreeSet::new();
        for name in [
            "original",
            "enrollment",
            "receive-discovery",
            "change-discovery",
            "receive-key-cipher",
            "change-key-cipher",
            "owner-bootstrap",
            "history-trust",
            "service-recovery",
            "software-backend",
        ] {
            encrypted_paths.insert(self.report.original_inputs.join(name));
        }
        encrypted_paths.insert(self.report.writer_context.clone());
        Ok(crate::pndr_owner_services::SelectedServiceCustody {
            financial_identity: self.inner.clone(),
            backend: self.backend.duplicate_for_worker(),
            records: self.records.clone(),
            encrypted_paths,
        })
    }

    fn shared_writer_epoch(&self) -> Option<[u8; 40]> {
        // This exact epoch is authenticated by the retained original FENCE and
        // checked against the destination-encrypted writer context in check_ready.
        Some(self.epoch)
    }

    fn recovered_start_admitted(&self) -> bool {
        self.start_admitted.is_some()
    }
    fn recovered_observation_only(&self) -> bool {
        self.start_admitted
            .as_ref()
            .is_some_and(|admission| admission.observation_only())
    }

    fn check_effect_capable_start(
        &self,
        store: &mut WalletStore,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        contact: Id,
    ) -> Result<()> {
        let admission = self
            .start_admitted
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if contact != self.contact_root() {
            return Err(WalletError::RecoveryGuarded);
        }
        check_store(store, &self.selected)?;
        let current = if self.recovered_observation_only() {
            crate::pndr_owner_backend::recovered_observation_checkpoint(store, view, contact)?
        } else {
            crate::pndr_owner_backend::recovered_start_checkpoint(store, view, contact)?
        };
        if admission.checkpoint() != current {
            return Err(WalletError::JournalRollback);
        }
        admission.check_catalog(self.directory())
    }

    fn check_effect_capable_start_with_genesis(
        &self,
        store: &mut WalletStore,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        contact: Id,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        let descriptor = view.network_descriptor();
        if !(descriptor.dpos_b04_local() || descriptor.swaps_s18_local())
            || self.recovered_observation_only()
        {
            return self.check_effect_capable_start(store, view, contact);
        }
        let restored = if descriptor.swaps_s18_local() {
            cec_core::pndr_swaps_s18_binding::for_restored(self.directory())
                .ok_or(WalletError::RecoveryGuarded)?
                .restored
        } else {
            cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT
        };
        let admission = self
            .start_admitted
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if contact != self.contact_root()
            || self.directory().as_os_str() != Path::new(restored).as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        check_store(store, &self.selected)?;
        let current = crate::pndr_owner_backend::recovered_native_start_checkpoint(
            store, view, contact, genesis,
        )?;
        if admission.checkpoint() != current {
            return Err(WalletError::JournalRollback);
        }
        admission.check_catalog(self.directory())
    }
}

#[cfg(test)]
mod recovered_cache_tests {
    use super::*;

    #[test]
    fn b04_completed_cache_keeps_exact_engine_resume_names_and_private_metadata() {
        let directory = Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT);
        for name in [
            "public-pages",
            "public-pages-resume-01",
            "public-pages-resume-64",
        ] {
            assert!(selected_recovered_public_cache(
                directory,
                &directory.join(name)
            ));
        }
        for name in [
            "public-pages-other",
            "public-pages-resume-00",
            "public-pages-resume-65",
            "public-pages-resume-1",
            "public-pages-resume-001",
            "public-pages-resume-01.original-sources",
            "public-pages-resume-01/child",
            "public-pages-resume-01/.",
        ] {
            assert!(
                !selected_recovered_public_cache(directory, &directory.join(name)),
                "accepted {name}"
            );
        }
        assert!(!selected_recovered_public_cache(
            directory,
            &directory.parent().unwrap().join("public-pages-resume-01")
        ));
        let historical = Path::new(cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT);
        assert!(selected_recovered_public_cache(
            historical,
            &historical.join("public-pages")
        ));
        assert!(!selected_recovered_public_cache(
            historical,
            &historical.join("public-pages-resume-01")
        ));

        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let base = scratch.path().join("public-pages");
        setup::new_directory(&base).unwrap();
        seal_recovered_public_cache_metadata(&base).unwrap();
        let resumed = scratch.path().join("public-pages-resume-01");
        setup::new_directory(&resumed).unwrap();
        fs::set_permissions(&resumed, fs::Permissions::from_mode(0o775)).unwrap();
        seal_recovered_public_cache_metadata(&resumed).unwrap();
        assert_eq!(fs::metadata(&resumed).unwrap().mode() & 0o7777, 0o700);
        let alias = scratch.path().join("public-pages-alias");
        std::os::unix::fs::symlink(&resumed, &alias).unwrap();
        assert!(matches!(
            seal_recovered_public_cache_metadata(&alias),
            Err(WalletError::Permissions)
        ));
        fs::set_permissions(&resumed, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            seal_recovered_public_cache_metadata(&resumed),
            Err(WalletError::Permissions)
        ));
        assert_eq!(fs::metadata(&resumed).unwrap().mode() & 0o7777, 0o777);
    }
}

#[cfg(test)]
mod history_config_tests {
    use super::*;
    use serde_json::json;

    // Launch DATA only: no selected owner, trusted floor, file or authority is
    // fabricated by this fixture. The owning wrapper and genuine replay have
    // separate authentication checks.
    fn config(target: Option<u64>) -> OwnerRuntimeConfig {
        let pin = json!({"path":"/component/pin", "sha256_hex":hex::encode([1; 32])});
        let mut services = json!({
            "archive_codec":"dpos_i5_local_v1", "endpoint_root":"/component/endpoint",
            "clock":"/component/clock", "recipients":{}, "required_until":10,
        });
        for name in [
            "enrollment",
            "receive_enrollment",
            "writer_context",
            "original",
            "recovery_backend",
            "sender_key_cipher",
            "discovery_original",
            "discovery_key_cipher",
            "archive_worker",
            "archive_verifier",
            "envelope_worker",
            "provider_worker",
        ] {
            services[name] = pin.clone();
        }
        serde_json::from_value(json!({
            "schema":crate::pndr_owner_runtime::SCHEMA,
            "owner_root":"/component/owner", "wallet_directory":"/component/wallet",
            "keyring_directory":"/component/keyring", "socket":"/component/socket",
            "open_mode":"published",
            "expected":{"network_hex":hex::encode([2;32]),"config_hex":hex::encode([3;32]),
                "profile_hex":hex::encode([4;32]),"genesis_hex":hex::encode([5;32])},
            "own_contact_root_hex":hex::encode([6;32]), "own_change_root_hex":hex::encode([7;32]),
            "engine_genesis":pin, "profile_directory":"/component/profile", "history_helper":pin,
            "history_blocks":"/component/history", "public_pages":"/component/pages",
            "contact_history_worker":pin, "seal_worker":pin, "escrow_worker":null,
            "services":services,
            "release":{"mode":"local","authorization":pin,"api_address":"127.0.0.1:1",
                "maximum_response_bytes":65536,"timeout_ms":30000}, "requests":null,
            "startup_timeout_seconds":300,"proof_timeout_seconds":300,"seal_timeout_ms":30000,
            "history_target":target,
        }))
        .unwrap()
    }

    #[test]
    fn returned_history_configuration_preserves_later_target_and_restore_floor() {
        for (requested, floor, expected) in [
            (Some(4), 2, 4),
            (None, 2, 2),
            (Some(0), 2, 2),
            (Some(1), 2, 2),
            (Some(2), 2, 2),
            (Some(4), 5, 5),
            (Some(u64::MAX), 2, u64::MAX),
        ] {
            let effective = configure_history_target(config(requested), floor);
            assert_eq!(effective.history_target, Some(expected));
            assert_eq!(effective.history_blocks, Path::new("/component/history"));
            assert_eq!(effective.public_pages, Path::new("/component/pages"));
            assert_eq!(effective.expected.genesis_hex, hex::encode([5; 32]));
        }
    }
}

#[cfg(test)]
mod self_recipient_tests {
    use super::*;
    #[test]
    fn s18_recovered_socket_keeps_exact_shared_ipc_and_legacy_routes() {
        for route in cec_core::pndr_swaps_s18_binding::ROUTES {
            let run = Path::new(route.root);
            let selected = Path::new(route.restored);
            assert_eq!(
                recovered_socket(selected).unwrap(),
                run.join("ipc/bob.sock")
            );
            assert!(
                recovered_socket(selected)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
                    .len()
                    < 108
            );
            for foreign in [
                run.with_file_name("r1").join("restored/bob"),
                run.with_file_name("r4").join("restored/bob"),
                run.join("restored/alice"),
                selected.join("child"),
                run.join("restored/./bob"),
                run.join("w/q/account"),
            ] {
                assert!(recovered_socket(&foreign).is_err());
            }
        }
        for profile in [
            crate::pndr_owner_restore::RecoveryProfile::DposB04,
            crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S09,
        ] {
            assert_eq!(
                recovered_socket(profile.restored_root()).unwrap(),
                profile.run_root().join("r")
            );
        }
    }
    #[test]
    fn s25_recovered_recipient_is_only_the_independently_enrolled_peer() {
        let root = Path::new(s25::RUN_ROOT);
        let directory = Path::new(s25::RESTORED_OWNER_ROOT);
        assert_eq!(recovered_socket(directory).unwrap(), Path::new(s25::RECOVERED_SOCKET));
        assert!(recovered_socket(Path::new(s25::OWNER_ROOT)).is_err());

        let pin = |path: PathBuf, byte: u8| PinnedFile {
            path,
            sha256_hex: hex::encode([byte; 32]),
        };
        let own_enrollment = pin(directory.join("owner/enrollment"), 1);
        let own_cipher = pin(directory.join("owner/receive-key-cipher"), 2);
        let locator = hex::encode([3; 32]);
        let peer = RecipientServiceSettings {
            enrollment: pin(root.join("q/routes").join(&locator).join("enrollment"), 4),
            key_cipher: pin(root.join("w/p/receive-key.cipher"), 3),
        };
        let mut recipients = BTreeMap::from([(locator.clone(), peer.clone())]);
        assert!(check_s25_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_ok());
        for crossed in [
            root.join("w/r/receive-key.cipher"),
            root.join("custody/p/account/receive-key.cipher"),
            root.join("w/p/./receive-key.cipher"),
        ] {
            let mut wrong = peer.clone();
            wrong.key_cipher.path = crossed;
            recipients.insert(locator.clone(), wrong);
            assert!(check_s25_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_err());
        }
        let mut wrong = peer;
        wrong.enrollment.path = root.join("q/enrollment");
        recipients.insert(locator, wrong);
        assert!(check_s25_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_err());
    }

    #[test]
    fn s18_recovered_onward_route_selects_only_exact_alice_public_data() {
        for selected in cec_core::pndr_swaps_s18_binding::ROUTES {
            let directory = Path::new(selected.restored);
            let root = Path::new(selected.root);
            let pin = |path: PathBuf, id: u8| PinnedFile {
                path,
                sha256_hex: hex::encode([id; 32]),
            };
            let own_enrollment = pin("/selected/enrollment".into(), 1);
            let own_cipher = pin("/selected/receive-key-cipher".into(), 2);
            let locator = hex::encode([3; 32]);
            let alice = RecipientServiceSettings {
                enrollment: pin(root.join("q/routes").join(&locator).join("enrollment"), 4),
                key_cipher: pin(root.join("public-contacts/p/receive-key.cipher"), 3),
            };
            let recipients = BTreeMap::from([(locator.clone(), alice.clone())]);
            assert!(
                check_s18_recipient_routes(directory, &recipients, &own_enrollment, &own_cipher)
                    .is_ok()
            );
            assert!(
                check_self_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_err()
            );
            for crossed in cec_core::pndr_swaps_s18_binding::ROUTES
                .into_iter()
                .filter(|other| *other != selected)
            {
                assert!(
                    check_s18_recipient_routes(
                        Path::new(crossed.restored),
                        &recipients,
                        &own_enrollment,
                        &own_cipher
                    )
                    .is_err()
                );
            }
            for altered in 0..5 {
                let mut bad = alice.clone();
                match altered {
                    0 => bad.key_cipher.path = root.join("public-contacts/r/receive-key.cipher"),
                    1 => {
                        bad.enrollment.path =
                            root.join("p/routes").join(&locator).join("enrollment")
                    }
                    2 => bad.key_cipher.sha256_hex = hex::encode([5; 32]),
                    3 => {
                        bad.key_cipher.path = PathBuf::from(format!(
                            "{}/public-contacts/p/./receive-key.cipher",
                            root.display()
                        ))
                    }
                    _ => bad.enrollment.path = root.join("q/own-receive-enrollment"),
                }
                assert!(
                    check_s18_recipient_routes(
                        directory,
                        &BTreeMap::from([(locator.clone(), bad)]),
                        &own_enrollment,
                        &own_cipher
                    )
                    .is_err()
                );
            }
        }
    }
    #[test]
    fn b04_recovered_recipient_requires_exact_public_route_and_cipher_locator() {
        let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
        let pin = |path: PathBuf, id: u8| PinnedFile {
            path,
            sha256_hex: hex::encode([id; 32]),
        };
        let own_enrollment = pin(PathBuf::from("/selected/enrollment"), 1);
        let own_cipher = pin(PathBuf::from("/selected/receive-key-cipher"), 2);
        let locator = hex::encode([3; 32]);
        let route_path = root.join("p/routes").join(&locator).join("enrollment");
        let original = RecipientServiceSettings {
            enrollment: pin(route_path.clone(), 4),
            key_cipher: pin(root.join("q/receive-key.cipher"), 3),
        };
        let recipients = BTreeMap::from([(locator.clone(), original.clone())]);
        assert!(check_b04_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_ok());
        assert!(check_self_recipient_routes(&recipients, &own_enrollment, &own_cipher).is_err());
        for changed in 0..8 {
            let mut recipient = original.clone();
            let mut route = locator.clone();
            match changed {
                0 => recipient.enrollment.path = root.join("q/own-receive-enrollment"),
                1 => {
                    recipient.enrollment.path =
                        root.join("q/routes").join(&locator).join("enrollment")
                }
                2 => {
                    recipient.enrollment.path = root
                        .join("p/routes")
                        .join(hex::encode([5; 32]))
                        .join("enrollment")
                }
                3 => recipient.key_cipher.path = root.join("recipient/account/receive-key.cipher"),
                4 => recipient.key_cipher.sha256_hex = hex::encode([5; 32]),
                5 => route = hex::encode([5; 32]),
                6 => {
                    recipient.enrollment.path = PathBuf::from(format!("{}/.", route_path.display()))
                }
                _ => {
                    route = "../q".into();
                    recipient.key_cipher.sha256_hex = route.clone();
                    recipient.enrollment.path =
                        root.join("p/routes").join(&route).join("enrollment");
                }
            }
            assert!(
                check_b04_recipient_routes(
                    &BTreeMap::from([(route, recipient)]),
                    &own_enrollment,
                    &own_cipher
                )
                .is_err(),
                "accepted altered route {changed}"
            );
        }
    }

    #[test]
    fn recovered_recipient_selection_allows_only_exact_authenticated_self_route() {
        let enrollment = PinnedFile {
            path: "/selected/recovered/original-inputs/enrollment".into(),
            sha256_hex: hex::encode([1; 32]),
        };
        let key_cipher = PinnedFile {
            path: "/selected/recovered/original-inputs/receive-key-cipher".into(),
            sha256_hex: hex::encode([2; 32]),
        };
        let selected = || RecipientServiceSettings {
            enrollment: enrollment.clone(),
            key_cipher: key_cipher.clone(),
        };
        let mut routes = BTreeMap::new();
        check_self_recipient_routes(&routes, &enrollment, &key_cipher).unwrap();
        routes.insert(key_cipher.sha256_hex.clone(), selected());
        check_self_recipient_routes(&routes, &enrollment, &key_cipher).unwrap();
        for changed in 0..5 {
            let mut recipient = selected();
            let mut route = key_cipher.sha256_hex.clone();
            match changed {
                0 => route = hex::encode([3; 32]),
                1 => recipient.enrollment.path = "/unavailable-source/enrollment".into(),
                2 => recipient.enrollment.sha256_hex = hex::encode([3; 32]),
                3 => recipient.key_cipher.path = "/other-account/receive-key-cipher".into(),
                _ => recipient.key_cipher.sha256_hex = hex::encode([3; 32]),
            }
            let changed = BTreeMap::from([(route, recipient)]);
            assert!(matches!(
                check_self_recipient_routes(&changed, &enrollment, &key_cipher),
                Err(WalletError::RecoveryGuarded)
            ));
        }
        routes.insert(hex::encode([3; 32]), selected());
        assert!(matches!(
            check_self_recipient_routes(&routes, &enrollment, &key_cipher),
            Err(WalletError::RecoveryGuarded)
        ));
    }
}

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod history_fixture;

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
mod history_target_tests {
    use super::*;
    use crate::{
        pndr_import_history::{HistoryPaths, advance_until, create_fresh, reopen},
        wallet_w04_w05_s01b_native::signed_fixture::{BlockRequest, Driver},
    };
    use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
    use ed25519_dalek::SigningKey;
    use rand_core::{OsRng, RngCore};
    use serde_json::{Value, json};
    use std::{sync::Arc, time::Duration};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
    }

    /// Fresh public signed empty blocks, an unrelated unfunded private wallet,
    /// and ordinary replay/cold opening. No recovery campaign or service starts.
    /// The existing S07 fixture deliberately retains its scripted one-second
    /// component timestamps; it grants no native runtime authority.
    #[test]
    #[ignore = "explicit matched observer/signed fixture; fresh unfunded history component"]
    fn later_signed_history_preserves_floors_refuses_bad_data_and_cold_reopens() {
        let helper = PathBuf::from(std::env::var_os("CEC_S07_OBSERVER").expect("pinned observer"));
        let signer =
            PathBuf::from(std::env::var_os("CEC_S07_FIXTURE_BIN").expect("matched signed fixture"));
        let scratch = Scratch(crate::tests::scratch().canonicalize().unwrap());
        let public = scratch.0.join("public");
        setup::new_directory(&public).unwrap();
        let fresh_key = || {
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(seed.as_mut());
            SigningKey::from_bytes(&seed)
        };
        let native: [SigningKey; 4] = std::array::from_fn(|_| fresh_key());
        let cec = std::array::from_fn(|_| fresh_key().verifying_key().to_bytes());
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        let mut fixture = history_fixture::financial_handover::fixture_with_native_keys(
            &cec,
            artifacts.clone(),
            &native,
        );
        let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        descriptor["schema_version"] = json!("cec-network-dpos-s07-core-v1");
        descriptor["staking"]["local_profile_hex"] =
            json!(hex::encode(cec_ledger::staking::s07_profile()));
        descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
        descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
        descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
        fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
        let initial = fixture.ledger(&cec_crypto::NativeCrypto::new());
        assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
        assert!(!initial.descriptor().network_admission_allowed());
        let app = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: initial.context().config,
        };
        let powers = initial.staking().unwrap().authority_at(1).unwrap();
        let validators = native.iter().map(|key| json!({
            "seed_hex": hex::encode(key.to_bytes()),
            "power": powers.iter().find(|power| power.consensus == key.verifying_key().to_bytes()).unwrap().power,
        })).collect::<Vec<_>>();
        let mut driver = Driver::new(&signer, &public);
        let initialized = driver.call(json!({
            "op":"init", "chain_id":initial.chain_id(),
            "app_state_hex":hex::encode(app.encode().unwrap()),
            "app_hash_hex":hex::encode(initial.state_hash()), "validators":validators,
        }));
        drop(native);
        let engine = public.join("engine-genesis.json");
        let blocks = public.join("blocks");
        let genesis = ApplicationGenesis::load_s07_component(
            &helper,
            &engine,
            &blocks,
            hex::decode(initialized["genesis_sha256"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            initial.context().config,
            artifacts,
            &fixture.trust,
        )
        .unwrap();
        driver.block(BlockRequest::new(1, genesis.ledger().state_hash(), &[]));
        let wallet_dir = scratch.0.join("wallet");
        let keyring = scratch.0.join("keyring");
        let pages = scratch.0.join("public-pages");
        setup::new_directory(&pages).unwrap();
        let paths = HistoryPaths {
            helper: &helper,
            engine_genesis: &engine,
            blocks: &blocks,
            pages: &pages,
        };
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(seed.as_mut());
        let (mut wallet, view) =
            create_fresh(&wallet_dir, &keyring, seed, &genesis, &paths, 1).unwrap();
        assert_eq!(view.height(), 1);
        assert!(wallet.store.nam_notes(None, 1).unwrap().is_empty());
        let state1 = view.state_hash();
        drop(view);
        drop(wallet);
        let (mut wallet, view) = reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
        assert_eq!(view.height(), 1);
        let selection1 = view.selection_hash();
        let unchanged = |wallet: &mut crate::wallet_v2::WalletV2| {
            let restored = cec_abci::incremental::VerifiedIncremental::restore(
                &genesis,
                wallet.store.joint_head().unwrap(),
                &pages,
            )
            .unwrap();
            assert_eq!(restored.height(), 1);
            assert_eq!(restored.selection_hash(), selection1);
            let metadata = wallet.store.metadata().unwrap();
            assert_eq!(metadata.observed_floor.as_ref().unwrap().height, 1);
            assert_eq!(metadata.private_floor.as_ref().unwrap().height, 1);
            assert_eq!(metadata.observed_floor.as_ref().unwrap().state_hash, state1);
            assert_eq!(metadata.private_floor.as_ref().unwrap().state_hash, state1);
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        // A requested height alone, before any signed suffix exists, cannot
        // advance the public selection or either authenticated private floor.
        assert!(advance_until(&mut wallet, &genesis, &paths, 2, deadline).is_err());
        unchanged(&mut wallet);
        driver.block(BlockRequest::new(2, state1, &[]));
        driver.finish();
        drop(driver);

        let foreign_engine = scratch.0.join("foreign-engine.json");
        let mut foreign: Value = serde_json::from_slice(&fs::read(&engine).unwrap()).unwrap();
        foreign["chain_id"] = json!("foreign-history-component");
        fs::write(&foreign_engine, serde_json::to_vec(&foreign).unwrap()).unwrap();
        fs::set_permissions(&foreign_engine, fs::Permissions::from_mode(0o400)).unwrap();
        let foreign_paths = HistoryPaths {
            engine_genesis: &foreign_engine,
            ..paths
        };
        assert!(advance_until(&mut wallet, &genesis, &foreign_paths, 2, deadline).is_err());
        unchanged(&mut wallet);

        let commit = blocks.join("commit-2.json");
        let raw = fs::read(&commit).unwrap();
        let mut unverified: Value = serde_json::from_slice(&raw).unwrap();
        let signature = &mut unverified["signed_header"]["commit"]["signatures"][0]["signature"];
        let mut signature_bytes = cec_api::decode(signature.as_str().unwrap(), 64).unwrap();
        signature_bytes[0] ^= 1;
        *signature = json!(cec_api::encode(&signature_bytes));
        let permissions = fs::metadata(&commit).unwrap().permissions();
        fs::set_permissions(&commit, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&commit, serde_json::to_vec(&unverified).unwrap()).unwrap();
        fs::set_permissions(&commit, permissions.clone()).unwrap();
        assert!(advance_until(&mut wallet, &genesis, &paths, 2, deadline).is_err());
        unchanged(&mut wallet);
        fs::set_permissions(&commit, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&commit, raw).unwrap();
        fs::set_permissions(&commit, permissions).unwrap();

        let later = advance_until(&mut wallet, &genesis, &paths, 2, deadline).unwrap();
        assert_eq!(later.height(), 2);
        let state2 = later.state_hash();
        assert!(advance_until(&mut wallet, &genesis, &paths, 1, deadline).is_err());
        drop(later);
        drop(view);
        drop(wallet);
        let (mut wallet, mut cold) = reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
        assert_eq!(cold.height(), 2);
        assert_eq!(cold.state_hash(), state2);
        assert_eq!(cold.state_hash_at(1).unwrap(), state1);
        assert_eq!(cold.payment_count(), 0);
        assert_eq!(cold.collected_fees().unwrap(), 0);
        assert!(wallet.store.nam_notes(None, 1).unwrap().is_empty());
        let metadata = wallet.store.metadata().unwrap();
        assert_eq!(metadata.observed_floor.as_ref().unwrap().height, 2);
        assert_eq!(metadata.private_floor.as_ref().unwrap().height, 2);
    }
}
