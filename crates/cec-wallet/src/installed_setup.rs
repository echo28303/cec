//! Trusted installer inputs for the isolated Linux first-run setup owner.
//!
//! The ordinary wallet authenticates installed inputs and publishes its own
//! enrollment request. The separately installed provider owns admission and
//! service processes. Their private signing keys never enter the wallet.

use crate::{
    Result, WalletError,
    native_network::{AccountRoute, NativeNetwork},
    native_session::{NativeTrustError, NativeTrustInput, NativeWallet, Session},
    native_setup::NativeSetup,
    pndr_owner_runtime::{
        ArchiveCodecSettings, OpenMode, OwnerRuntimeConfig, PinnedFile, RecipientServiceSettings,
        ReleaseSettings, ServiceSettings,
    },
    pndr_owner_setup::{self as setup, SetupEnvironment},
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::SelectedOwner,
    runtime_client::RuntimeClient,
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_abci::{
    cli::NamProfileFiles,
    client_trust::{ClientTrustError, CurrentObservation, GuardMode},
    genesis::ApplicationGenesis,
    observer::VerifiedReplay,
};
use cec_core::{
    Id, pndr_dpos_s06_binding as managed, pndr_wallet_gui_s25_binding as s25,
    pndr_wallet_installed_binding as operational, pndr_wallet_w06_s10_binding as route,
};
use cec_wallet_catalog::BackendReference;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "installed_setup_successor.rs"]
mod successor;
use successor::TermSuccessor;
pub use successor::{ManagedInitialView, ManagedPeerTermReview, ManagedStartReview, ManagedSuccessorView};
#[path = "installed_setup_receiving.rs"]
mod receiving;
pub(crate) use receiving::ManagedReceivingConnection;
pub use receiving::{ManagedReceivingReview, ManagedReceivingView};
pub use crate::native_receiving::ManagedReceivingResult;

const ORIGINAL_HEIGHT: u64 = 1;
const HISTORY_HEIGHT: u64 = 10;
const MAX_PUBLIC: usize = 262_144;
const ADMISSION_TAG: &[u8] = b"CEC-ISOLATED-SETUP-ADMISSION\x01";
const MANAGED_ADMISSION_TAG: &[u8] = b"CEC-ISOLATED-MANAGED-ADMISSION\x01";
const OPERATIONAL_ADMISSION_TAG: &[u8] = b"CEC-ISOLATED-OPERATIONAL-ADMISSION\x01";
const OPERATIONAL_FUNDING_FILE: &str = "provider-funding-v1.json";
const OPERATIONAL_FUNDING_SCHEMA: &str = "cec-wallet-installed-provider-funding-v1";
const MANAGED_HEADER_PIN_TAG: &[u8] = b"CEC-ISOLATED-MANAGED-HEADER-PIN\x01";
const RECEIVER_DISCOVERY_FILE: &str = "receiver-discovery-v1.json";
const RECEIVER_EVIDENCE_FILE: &str = "receiver-endpoint-evidence-v1";
const INITIAL_RECEIVER_DISCOVERY_FILE: &str = "receiver-discovery-initial-v1.json";
const INITIAL_RECEIVER_EVIDENCE_FILE: &str = "receiver-endpoint-evidence-initial-v1";
const SCHEMA: &str = "cec-isolated-linux-setup-installation-v1";
const MANAGED_SCHEMA: &str = "cec-isolated-linux-managed-installation-v1";
const MANAGED_INITIAL_RECEIVER_SCHEMA: &str = "cec-isolated-linux-managed-installation-v2";
const OPERATIONAL_SCHEMA: &str = "cec-isolated-linux-operational-installation-v1";
const MANAGED_ORIGINAL_TERM_SECONDS: u64 = 3600;
const S20_INITIAL_ACTION_SECONDS: u64 = 1800;

/// The native password slot selected by the ordinary Linux installation.
pub const INSTALLED_PASSWORD_SLOT: [u8; 16] = *b"CECGUI-S13-PASS!";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    #[serde(default, deserialize_with = "deserialize_instance")]
    instance_id_hex: Option<String>,
    bootstrap_permit_sha256: String,
    history_manifest_sha256: String,
    history_tip_hash: String,
    history_helper: PinnedFile,
    admission_public_key: String,
    clock_seconds: u64,
    #[serde(default)]
    funded_until: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_initial_action_seconds")]
    initial_action_seconds: Option<u64>,
}

struct OperationalTrust {
    issuer: Id,
    instance: Id,
}

fn deserialize_instance<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn deserialize_initial_action_seconds<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

impl Selection {
    fn check_launch(&self, trust: Option<&OperationalTrust>) -> Result<()> {
        match trust {
            Some(trust)
                if self.schema == OPERATIONAL_SCHEMA
                    && trust.issuer != [0; 32]
                    && trust.instance != [0; 32]
                    && id(&self.admission_public_key)? == trust.issuer
                    && self.instance_id_hex.as_deref().map(id).transpose()?
                        == Some(trust.instance) => Ok(()),
            None if self.schema != OPERATIONAL_SCHEMA && self.instance_id_hex.is_none() => Ok(()),
            _ => Err(WalletError::Artifact),
        }
    }

    fn managed_selection(
        &self,
        is_managed: bool,
        run: &Path,
        s25_profile: Option<s25::InitialActionProfile>,
    ) -> Result<Option<ManagedSelection>> {
        let schema = self.schema.as_str();
        let term_seconds = if s25::is_fixture_root(run) {
            let seconds = s25_profile.ok_or(WalletError::Artifact)?.seconds();
            if !is_managed
                || schema != MANAGED_INITIAL_RECEIVER_SCHEMA
                || self.initial_action_seconds != Some(seconds)
            {
                return Err(WalletError::Artifact);
            }
            Some(seconds)
        } else {
            if s25_profile.is_some() {
                return Err(WalletError::Artifact);
            }
            match (is_managed, schema, self.initial_action_seconds) {
                (false, SCHEMA, None) if self.funded_until.is_none() => return Ok(None),
                (true, MANAGED_SCHEMA, None) => None,
                (true, MANAGED_INITIAL_RECEIVER_SCHEMA, None) => Some(MANAGED_ORIGINAL_TERM_SECONDS),
                (true, MANAGED_INITIAL_RECEIVER_SCHEMA, Some(S20_INITIAL_ACTION_SECONDS)) => {
                    Some(S20_INITIAL_ACTION_SECONDS)
                }
                (true, OPERATIONAL_SCHEMA, Some(seconds @ (S20_INITIAL_ACTION_SECONDS | MANAGED_ORIGINAL_TERM_SECONDS)))
                    if operational::is_root(run) => Some(seconds),
                _ => return Err(WalletError::Artifact),
            }
        };
        let funded_until = self
            .funded_until
            .filter(|until| self.clock_seconds != 0 && *until > self.clock_seconds)
            .ok_or(WalletError::Artifact)?;
        if term_seconds
            .is_some_and(|seconds| self.clock_seconds.checked_add(seconds) != Some(funded_until))
        {
            return Err(WalletError::Artifact);
        }
        Ok(Some(ManagedSelection {
            live_history: run.join("history"),
            funded_until,
            require_initial_receiver_discovery: matches!(schema, MANAGED_INITIAL_RECEIVER_SCHEMA | OPERATIONAL_SCHEMA),
            require_reviewed_change: self.initial_action_seconds.is_some(),
        }))
    }
}

struct ManagedSelection {
    live_history: PathBuf,
    funded_until: u64,
    require_initial_receiver_discovery: bool,
    require_reviewed_change: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentPin {
    pin_b64: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationalProviderFacts {
    schema: String,
    original_sha256: String,
    enrollment_sha256: String,
    service_kit_sha256: String,
    receiver_evidence_sha256: String,
    wrapping_recipient: String,
    origin: u64,
    funded_until: u64,
    prepaid: [u64; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiverDiscovery {
    schema: String,
    evidence_sha256: String,
    worker: PinnedFile,
    signature_hex: String,
}

enum ReceiverDiscoverySource {
    Legacy,
    Initial { admission_sha256: Id },
    Successor { selection_sha256: Id },
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct InitialReceiverBinding {
    selection_sha256: Id,
    evidence_sha256: Id,
}

impl InitialReceiverBinding {
    fn check_current(self, admission: &Path) -> Result<()> {
        let selection = setup::read(&admission.join(INITIAL_RECEIVER_DISCOVERY_FILE), 8192)?;
        let evidence = setup::read(&admission.join(INITIAL_RECEIVER_EVIDENCE_FILE), MAX_PUBLIC)?;
        if digest(&selection) != self.selection_sha256 || digest(&evidence) != self.evidence_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

pub struct InstalledSetup {
    installation: PathBuf,
    owner: PathBuf,
    run: PathBuf,
    engine: PathBuf,
    history: PathBuf,
    helper: PathBuf,
    history_manifest: Id,
    history_tip: Id,
    history_helper: Id,
    binding: route::Binding,
    genesis: Arc<ApplicationGenesis>,
    selection: Id,
    signer: VerifyingKey,
    clock_seconds: u64,
    managed: Option<ManagedSelection>,
}

pub struct InstalledProtection<'a> {
    pub environment: SetupEnvironment<'a>,
    pub settings: ServiceSettings,
    pub history: PathBuf,
}

/// Native-only handles for the same selected protected owner after Start.
pub struct InstalledManaged {
    pub client: RuntimeClient,
    pub engine: PathBuf,
    pub history: PathBuf,
    pub deadline: Instant,
}

/// The exact original installed route and client accepted by native Start.
/// This is local memory and conveys no session, spending or renewal authority.
pub(crate) struct ManagedChainBinding {
    installation: Id,
    account: Id,
    direct_route: Option<Id>,
    client: Id,
    admission: AdmissionFiles,
    deadline: Instant,
    valid_from: u64,
    valid_until: u64,
    renewal: Option<Id>,
    initial_receiver: Option<InitialReceiverBinding>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManagedChainTrustError {
    #[error("installed payment service term expired")]
    ServiceExpired,
    #[error("installed payment route unavailable or retired")]
    Unavailable,
    #[error("independent installed history pin unavailable: {0}")]
    Pin(WalletError),
    #[error(transparent)]
    Trust(#[from] NativeTrustError),
}

type ManagedChainResult<T> = std::result::Result<T, ManagedChainTrustError>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct AdmissionFiles {
    history: Id,
    runtime: Option<Id>,
    signature: Id,
    operational_reader: Option<InitialReceiverBinding>,
    operational_funding: Option<Id>,
}

impl AdmissionFiles {
    fn check_current(self, admission: &Path) -> Result<()> {
        let history = setup::read(&admission.join("history-trust"), MAX_PUBLIC)?;
        let runtime = setup::read(&admission.join("runtime.json"), MAX_PUBLIC)?;
        let signature = setup::read(&admission.join("signature"), 64)?;
        if digest(&history) != self.history
            || Some(digest(&runtime)) != self.runtime
            || digest(&signature) != self.signature
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(reader) = self.operational_reader {
            reader.check_current(admission)?;
        }
        if let Some(expected) = self.operational_funding {
            if digest(&setup::read(&admission.join(OPERATIONAL_FUNDING_FILE), 8192)?) != expected {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
}

struct OwnerAdmission {
    genesis: Arc<ApplicationGenesis>,
    history: PathBuf,
    runtime: Option<OwnerRuntimeConfig>,
    admission_sha256: Id,
    authority_sha256: Id,
    runtime_sha256: Option<Id>,
    files: AdmissionFiles,
}

struct AuthenticatedAdmission {
    authorization: Vec<u8>,
    history: PathBuf,
    runtime: Option<Zeroizing<Vec<u8>>>,
    admission_sha256: Id,
    authority_sha256: Id,
    runtime_sha256: Option<Id>,
    files: AdmissionFiles,
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn admission_message(
    selection: Id,
    owner: Id,
    original_sha256: Id,
    history_sha256: Id,
    runtime_sha256: Option<Id>,
) -> Vec<u8> {
    let mut message = if runtime_sha256.is_some() {
        MANAGED_ADMISSION_TAG
    } else {
        ADMISSION_TAG
    }
    .to_vec();
    message.extend(selection);
    message.extend(owner);
    message.extend(original_sha256);
    message.extend(history_sha256);
    if let Some(runtime_sha256) = runtime_sha256 {
        message.extend(runtime_sha256);
    }
    message
}

fn operational_admission_message(base: Id, reader: InitialReceiverBinding, funding: Id) -> Vec<u8> {
    [
        OPERATIONAL_ADMISSION_TAG,
        base.as_slice(),
        reader.selection_sha256.as_slice(),
        reader.evidence_sha256.as_slice(),
        funding.as_slice(),
    ]
    .concat()
}

fn operational_reader_files(admission: &Path) -> Result<InitialReceiverBinding> {
    Ok(InitialReceiverBinding {
        selection_sha256: digest(&setup::read(&admission.join(INITIAL_RECEIVER_DISCOVERY_FILE), 8192)?),
        evidence_sha256: digest(&setup::read(&admission.join(INITIAL_RECEIVER_EVIDENCE_FILE), MAX_PUBLIC)?),
    })
}

/// Authenticate the installed q's original recipient directly from the same
/// held admission used at Start. The peer opens no q custody or effect route.
pub(crate) fn verify_managed_funding_recipient(
    run: &Path,
    selection: Id,
    signer: Id,
    destination: Id,
    contact_root: Id,
    required_until: u64,
) -> Result<()> {
    if run.as_os_str() != Path::new(managed::GUI_S18_R1_ROOT).as_os_str()
        && !cec_core::pndr_wallet_gui_s25_binding::is_fixture_root(run)
        && !operational::is_root(run)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let setup_admission = setup::read(&run.join("w/q/setup-admission"), 160)?;
    let [selected, owner, original, root, _]: [Id; 5] =
        std::array::from_fn(|i| {
            setup_admission.get(i * 32..(i + 1) * 32)
                .and_then(|bytes| bytes.try_into().ok())
                .unwrap_or([0; 32])
        });
    if setup_admission.len() != 160 || selected != selection || owner != destination
        || root != contact_root || original == [0; 32]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let admission = run.join("admission");
    let history = setup::read(&admission.join("history-trust"), MAX_PUBLIC)?;
    let runtime = setup::read(&admission.join("runtime.json"), MAX_PUBLIC)?;
    let signature = setup::read(&admission.join("signature"), 64)?;
    let signature = Signature::from_slice(&signature).map_err(|_| WalletError::Artifact)?;
    let base = admission_message(selected, owner, original, digest(&history), Some(digest(&runtime)));
    let message = if operational::is_root(run) {
        operational_admission_message(
            digest(&base), operational_reader_files(&admission)?,
            digest(&setup::read(&admission.join(OPERATIONAL_FUNDING_FILE), 8192)?),
        )
    } else {
        base
    };
    VerifyingKey::from_bytes(&signer).map_err(|_| WalletError::Artifact)?
        .verify_strict(&message, &signature)
        .map_err(|_| WalletError::Network)?;
    let config: OwnerRuntimeConfig = serde_json::from_slice(&runtime)
        .map_err(|_| WalletError::Artifact)?;
    if config.owner_root != managed::financial_owner_root(run, "q")
        || id(&config.own_contact_root_hex)? != contact_root
        || config.services.required_until != required_until
        || config.s22_initial_funding.is_some()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn id(value: &str) -> Result<Id> {
    let bytes: Id = hex::decode(value)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if bytes == [0; 32] || hex::encode(bytes) != value {
        return Err(WalletError::Artifact);
    }
    Ok(bytes)
}

fn value_id(value: &Value) -> Result<Id> {
    id(value.as_str().ok_or(WalletError::Artifact)?)
}

fn pin(path: PathBuf, bytes: &[u8]) -> PinnedFile {
    PinnedFile {
        path,
        sha256_hex: hex::encode(digest(bytes)),
    }
}

fn physical_pin(path: PathBuf, max: usize) -> Result<PinnedFile> {
    let raw = setup::read(&path, max)?;
    Ok(pin(path, &raw))
}

fn worker_pin(worker: &route::Worker) -> PinnedFile {
    PinnedFile {
        path: worker.path.clone(),
        sha256_hex: hex::encode(worker.sha256),
    }
}

fn write_exact(path: &Path, bytes: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A concurrent exact retry may have won the atomic publication.
            let result = setup::write_new(path, bytes);
            if result.is_err() && fs::symlink_metadata(path).is_err() {
                result?;
            }
        }
        Ok(_) => {}
        Err(_) => return Err(WalletError::Io),
    }
    if setup::read(path, bytes.len())?.as_slice() != bytes {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn private_tmpfs(path: &Path) -> Result<()> {
    setup::private_directory(path)?;
    crate::protected_worker::require_tmpfs(path)
}

fn private_durable_directory(path: &Path) -> Result<()> {
    setup::private_directory(path)?;
    crate::protected_worker::require_non_tmpfs(path)
}

impl InstalledSetup {
    /// The authenticated installer selects the closed installed recovery
    /// purpose. Catalog enrollment and source capture still need their own
    /// protected-wallet authentication and deliberate approvals.
    pub fn supports_financial_recovery(&self) -> bool {
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        s25::is_fixture_root(&self.run)
            && self.genesis.ledger().descriptor().local_pndr_authorization()
                .is_some_and(|permit| s25::verify_manifest(permit.manifest()).is_ok())
    }

    /// `expected_sha256` comes from the trusted native installer or launcher.
    /// Select exactly the bounded local worker route and its pinned public history.
    pub fn load(path: &Path, expected_sha256: Id) -> Result<Self> {
        Self::load_selected(path, expected_sha256, None)
    }

    /// Load the instance mapped by the trusted operational launcher. The
    /// descriptor supplies neither its expected digest nor its issuer anchor.
    pub fn load_operational(path: &Path, expected_sha256: Id, issuer: Id, instance: Id) -> Result<Self> {
        Self::load_selected(path, expected_sha256, Some(OperationalTrust { issuer, instance }))
    }

    fn load_selected(path: &Path, expected_sha256: Id, launch: Option<OperationalTrust>) -> Result<Self> {
        let route = route::ROUTES[0];
        let managed_root = if launch.is_some() {
            Some(Path::new(operational::RUN_ROOT))
        } else {
            [managed::GUI_S18_R1_ROOT, s25::RUN_ROOT]
                .into_iter()
                .map(Path::new)
                .find(|root| path.as_os_str() == root.join("public-retained/installation.json").as_os_str())
        };
        let is_managed = managed_root.is_some();
        let run = PathBuf::from(managed_root.unwrap_or_else(|| Path::new(route.root)));
        let installation = run.join("desktop");
        let public = run.join("public-retained");
        if path.as_os_str() != public.join("installation.json").as_os_str() {
            return Err(WalletError::Permissions);
        }
        if launch.is_some() {
            private_durable_directory(&installation)?;
            private_durable_directory(&public)?;
            private_durable_directory(&run.join("admission"))?;
            private_tmpfs(&run.join("runtime/account"))?;
            private_tmpfs(&run.join("runtime/relay"))?;
            private_tmpfs(&run.join("runtime/work"))?;
            let source = installation.join("source");
            match fs::symlink_metadata(&source) {
                Ok(_) => private_durable_directory(&source)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(WalletError::Io),
            }
        } else if is_managed {
            private_tmpfs(&installation)?;
            let source = installation.join("source");
            match fs::symlink_metadata(&source) {
                Ok(_) => private_tmpfs(&source)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(WalletError::Io),
            }
        } else {
            setup::private_directory(&installation)?;
            crate::protected_worker::require_tmpfs(&run)?;
        }
        let raw = setup::read(path, MAX_PUBLIC)?;
        if digest(&raw) != expected_sha256 {
            return Err(WalletError::Artifact);
        }
        let selected: Selection =
            serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        selected.check_launch(launch.as_ref())?;
        let signer = VerifyingKey::from_bytes(&id(&selected.admission_public_key)?)
            .map_err(|_| WalletError::Artifact)?;
        let authorization = setup::read(&public.join("pndr-local-authorization.json"), MAX_PUBLIC)?;
        if digest(&authorization) != id(&selected.bootstrap_permit_sha256)? {
            return Err(WalletError::Artifact);
        }
        let permit =
            cec_core::cj::parse(&authorization, MAX_PUBLIC).map_err(|_| WalletError::Artifact)?;
        let s25_profile = s25::is_fixture_root(&run)
            .then(|| s25::initial_action_profile(&permit))
            .transpose()
            .map_err(|_| WalletError::Network)?;
        let managed_selection = selected.managed_selection(is_managed, &run, s25_profile)?;
        let (schema, binding, index, role, owner_root) = if launch.is_some() {
            (
                operational::AUTHORIZATION_SCHEMA,
                operational::verify_manifest(&permit),
                1,
                "q",
                run.join("desktop/source/account"),
            )
        } else if is_managed {
            (
                if cec_core::pndr_wallet_gui_s25_binding::is_fixture_root(&run) {
                    cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                } else {
                    managed::GUI_S18_AUTHORIZATION_SCHEMA
                },
                managed::verify(&permit["pndr_binding"]),
                1,
                "q",
                managed::financial_owner_root(&run, "q"),
            )
        } else {
            (
                route::AUTHORIZATION_SCHEMA,
                route::verify(&permit["pndr_binding"]),
                0,
                "p",
                PathBuf::from(route.owner),
            )
        };
        let binding = binding.map_err(|_| WalletError::Network)?;
        let installed_owner = binding.owners.get(index).ok_or(WalletError::Network)?;
        if permit["schema_version"] != schema
            || (is_managed && launch.is_none() && managed::installed_payment_root(&permit) != Some(run.as_path()))
            || installed_owner.owner_root != owner_root
            || installed_owner.endpoint_root != run.join(role)
            || installed_owner.owner_key != signer.to_bytes()
        {
            return Err(WalletError::Network);
        }
        for worker in binding.workers.values() {
            worker_pin(worker)
                .worker()
                .map_err(|_| WalletError::Artifact)?;
        }
        if id(&selected.history_helper.sha256_hex)?
            != value_id(&permit["native_artifacts"]["observer_sha256_hex"])?
        {
            return Err(WalletError::Artifact);
        }
        selected
            .history_helper
            .worker()
            .map_err(|_| WalletError::Artifact)?;
        let history_helper = id(&selected.history_helper.sha256_hex)?;
        let helper = selected.history_helper.path;
        if s25_profile.is_some() {
            let expected = &binding.workers["history_helper"];
            if helper != expected.path || history_helper != expected.sha256 {
                return Err(WalletError::Artifact);
            }
        }
        let profile =
            NamProfileFiles::load(&public.join("profile")).map_err(|_| WalletError::Artifact)?;
        let engine = public.join("engine-genesis.json");
        let history = public.join("history");
        let genesis = Arc::new(
            ApplicationGenesis::load_dpos_s06_local(
                &helper,
                &engine,
                value_id(&permit["engine_genesis_sha256_hex"])?,
                value_id(&permit["config_hash_hex"])?,
                profile.artifacts(),
                profile.trust(),
                &authorization,
            )
            .map_err(|_| WalletError::History)?,
        );
        let manifest = setup::read(&history.join("manifest.json"), MAX_PUBLIC)?;
        let history_manifest = id(&selected.history_manifest_sha256)?;
        let history_tip = id(&selected.history_tip_hash)?;
        if digest(&manifest) != history_manifest
            || genesis
                .ledger()
                .staking()
                .map(|staking| staking.config().epoch_blocks())
                != Some(5)
            || !genesis.ledger().descriptor().dpos_s06_local()
            || value_id(&permit["local_profile_hex"])?
                != cec_core::pndr_s28_capacity::DposS06Local::identity()
        {
            return Err(WalletError::History);
        }
        let replay = VerifiedReplay::replay_until(
            &genesis,
            &helper,
            &engine,
            &history,
            HISTORY_HEIGHT,
            Instant::now() + Duration::from_secs(120),
        )
        .map_err(|_| WalletError::History)?;
        if replay.ledger().height() != HISTORY_HEIGHT
            || replay.blocks().last().map(|block| block.block_hash) != Some(history_tip)
            || !replay.ledger().committed_payments().is_empty()
            || selected.clock_seconds == 0
        {
            return Err(WalletError::History);
        }
        Ok(Self {
            installation,
            owner: owner_root
                .parent()
                .ok_or(WalletError::Permissions)?
                .to_path_buf(),
            run,
            engine,
            history,
            helper,
            history_manifest,
            history_tip,
            history_helper,
            binding,
            genesis,
            selection: expected_sha256,
            signer,
            clock_seconds: selected.clock_seconds,
            managed: managed_selection,
        })
    }

    pub fn installation_directory(&self) -> &Path {
        &self.installation
    }

    pub fn desktop_lifecycle_directory(&self) -> PathBuf {
        if self.is_operational() {
            self.run.join("runtime/relay")
        } else {
            self.installation.clone()
        }
    }

    fn is_operational(&self) -> bool {
        operational::is_root(&self.run)
    }

    fn check_operational_descriptor(&self) -> Result<()> {
        let raw = setup::read(&self.run.join("public-retained/installation.json"), MAX_PUBLIC)?;
        if digest(&raw) != self.selection {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn provider_funding(&self) -> Result<cec_core::pndr_s28_grant::AuthoritySummary> {
        if self.is_operational() {
            let facts = self.operational_facts()?;
            return Ok(cec_core::pndr_s28_grant::AuthoritySummary {
                origin: facts.origin,
                max_funded_until: facts.funded_until,
                prepaid: facts.prepaid,
            });
        }
        cec_core::pndr_s28_grant::verify_local_endpoint_files(
            &self.run.join("q/c.sock"), self.binding.capacity,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }

    fn operational_facts(&self) -> Result<OperationalProviderFacts> {
        let raw = setup::read(&self.run.join("admission").join(OPERATIONAL_FUNDING_FILE), 8192)?;
        let facts: OperationalProviderFacts = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if facts.schema != OPERATIONAL_FUNDING_SCHEMA || facts.origin != self.clock_seconds
            || facts.funded_until <= facts.origin || facts.prepaid.contains(&0)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(facts)
    }

    fn open_operational_capsule(
        &self,
        selected: &SelectedOwner,
        ciphertext: &[u8],
    ) -> Result<crate::receiver_endpoint::Evidence> {
        let facts = self.operational_facts()?;
        let original = selected.original()?.0;
        if facts.wrapping_recipient != selected.identity().to_public().to_string()
            || id(&facts.original_sha256)? != digest(&original)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut plaintext = Zeroizing::new(Vec::new());
        age::Decryptor::new(ciphertext)
            .and_then(|decryptor| decryptor.decrypt(std::iter::once(selected.identity() as &dyn age::Identity)))
            .map_err(|_| WalletError::RecoveryGuarded)?
            .take((crate::receiver_endpoint::MAX + 1) as u64)
            .read_to_end(&mut plaintext)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let expected = cec_core::pndr_s28_grant::ReceiverEndpointExpectations {
            original,
            original_kit_digest: id(&facts.service_kit_sha256)?,
            enrollment_digest: id(&facts.enrollment_sha256)?,
            evidence_digest: id(&facts.receiver_evidence_sha256)?,
        };
        let funding = cec_core::pndr_s28_grant::verify_dpos_receiver_endpoint_evidence(&plaintext, &expected)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if funding.origin != facts.origin || funding.max_funded_until != facts.funded_until
            || funding.prepaid != facts.prepaid
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(crate::receiver_endpoint::Evidence { bytes: Arc::new(plaintext), expected })
    }

    pub fn owner_directory(&self) -> &Path {
        &self.owner
    }

    pub fn selection_digest(&self) -> Id {
        self.selection
    }

    pub fn supports_managed(&self) -> bool {
        self.managed.is_some()
    }

    /// The exact initial payment interval selected by the trusted installer.
    pub fn initial_managed_interval(&self) -> Option<(u64, u64)> {
        self.managed
            .as_ref()
            .map(|live| (self.clock_seconds, live.funded_until))
    }

    /// Whether the authenticated installation's initial payment term elapsed.
    /// This local status neither authenticates a renewal nor opens a service.
    pub fn initial_managed_term_expired(&self) -> bool {
        self.initial_managed_interval()
            .is_some_and(|(origin, end)| {
                matches!(
                    managed_deadline(end, origin),
                    Err(WalletError::RecoveryGuarded)
                )
            })
    }

    fn owner_index(&self) -> usize {
        usize::from(self.supports_managed())
    }

    pub fn environment(&self) -> SetupEnvironment<'_> {
        self.environment_for(Arc::clone(&self.genesis))
    }

    /// Check a historical public-service cut and its signed successor within
    /// the independently selected installed history.
    pub fn authenticate_service_checkpoint(
        &self,
        height: u64,
        deadline: Instant,
    ) -> Result<crate::native_network::HistoryCheckpoint> {
        if height == 0 || height >= HISTORY_HEIGHT {
            return Err(WalletError::History);
        }
        let check_manifest = || {
            let manifest = setup::read(&self.history.join("manifest.json"), MAX_PUBLIC)?;
            if digest(&manifest) != self.history_manifest {
                return Err(WalletError::History);
            }
            Ok(())
        };
        check_manifest()?;
        PinnedFile {
            path: self.helper.clone(),
            sha256_hex: hex::encode(self.history_helper),
        }
        .worker()
        .map_err(|_| WalletError::Artifact)?;
        let replay = VerifiedReplay::replay_until(
            &self.genesis,
            &self.helper,
            &self.engine,
            &self.history,
            height,
            deadline,
        )
        .map_err(|_| WalletError::History)?;
        let checkpoint = crate::native_network::HistoryCheckpoint::authenticate(
            &self.genesis,
            &replay,
            &self.helper,
            &self.engine,
            &self.history,
            deadline,
        )?;
        check_manifest()?;
        Ok(checkpoint)
    }

    fn environment_for(&self, genesis: Arc<ApplicationGenesis>) -> SetupEnvironment<'_> {
        let archive = &self.binding.workers["archive"];
        SetupEnvironment {
            genesis,
            history_helper: &self.helper,
            engine_genesis: &self.engine,
            // Create, reopen and the exact initial protection request share
            // the installer-selected H1/H10 history. Only Start and the
            // runtime use the independently joined current history.
            history_blocks: &self.history,
            original_height: ORIGINAL_HEIGHT,
            archive_worker: ArchiveWorkerPin {
                path: archive.path.clone(),
                sha256: archive.sha256,
            },
        }
    }

    pub fn account_binding(&self, backend_id: Id) -> AccountBinding {
        let context = AccountContext::from_setup(&self.environment());
        AccountBinding {
            context,
            backend: BackendReference {
                opaque_id: backend_id,
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
        }
    }

    fn selected<'a>(
        &self,
        wallet: &'a NativeWallet,
        session: &Session,
    ) -> Result<&'a SelectedOwner> {
        let selected = wallet.selected(session)?;
        if selected.directory() != self.binding.owners[self.owner_index()].owner_root
            || selected.public_owner()? == self.signer.to_bytes()
        {
            return Err(WalletError::Network);
        }
        if self.is_operational() {
            private_durable_directory(&self.owner)?;
            private_durable_directory(selected.directory())?;
        } else if self.supports_managed() {
            private_tmpfs(&self.owner)?;
            private_tmpfs(selected.directory())?;
        }
        Ok(selected)
    }

    /// A deliberate setup request can publish only the already enrolled
    /// original. The provider processes must be provisioned independently.
    pub fn prepare_protection(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<Option<InstalledProtection<'_>>> {
        let selected = self.selected(wallet, session)?;
        let (staging, admitted) = if self.supports_managed() {
            ("w/q", "admission/signature")
        } else {
            ("w/p", "admission/history-trust")
        };
        self.stage_provider_bootstrap(wallet, session, selected, &self.run.join(staging), None, || Ok(()))?;
        match fs::symlink_metadata(self.run.join(admitted)) {
            Ok(_) => self.existing_protection(wallet, session).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                wallet.selected(session)?;
                Ok(None)
            }
            Err(_) => Err(WalletError::Io),
        }
    }

    /// An explicitly invoked stopped-owner maintenance operation can recreate
    /// the provider's exact memory-only inputs from encrypted custody. It
    /// neither approves a term nor opens a provider or wallet runtime.
    pub fn reproject_provider_bootstrap(&self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        if !self.is_operational() || !wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(wallet, session)?;
        let admission = self.owner_admission(selected)?;
        let config = admission.runtime.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let durable = self.run.join("admission");
        let check = || {
            self.check_operational_descriptor()?;
            admission.files.check_current(&durable)
        };
        check()?;
        self.stage_provider_bootstrap(wallet, session, selected, &self.run.join("w/q"), Some(config), check)
    }

    fn stage_provider_bootstrap(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        selected: &SelectedOwner,
        staging: &Path,
        expected: Option<&OwnerRuntimeConfig>,
        check: impl Fn() -> Result<()>,
    ) -> Result<()> {
        private_tmpfs(staging)?;
        wallet
            .authority
            .publish_session(session, || {
                check()?;
                selected.with_service_bootstrap(|original, backend, receive, change, owner| {
                    if let Some(expected) = expected {
                        for (bytes, pin) in [
                            (original.as_slice(), &expected.services.original),
                            (backend.as_slice(), &expected.services.recovery_backend),
                            (receive, &expected.services.discovery_key_cipher),
                            (change, &expected.services.sender_key_cipher),
                        ] {
                            if digest(bytes) != id(&pin.sha256_hex)? {
                                return Err(WalletError::RecoveryGuarded);
                            }
                        }
                    }
                    for (name, bytes) in [
                        ("original", original.as_slice()),
                        ("recovery-backend", backend.as_slice()),
                        ("receive-key.cipher", receive),
                        ("change-key.cipher", change),
                    ] {
                        write_exact(&staging.join(name), bytes)?;
                    }
                    let mut request = Vec::with_capacity(160);
                    request.extend(self.selection);
                    request.extend(owner);
                    request.extend(digest(original));
                    if self.supports_managed() {
                        request.extend(&selected.secrets()[128..160]);
                        request.extend(&selected.secrets()[192..224]);
                    }
                    if self.is_operational() {
                        write_exact(&staging.join("setup-authority-recipient"),
                            selected.identity().to_public().to_string().as_bytes())?;
                    }
                    check()?;
                    write_exact(&staging.join("setup-admission"), &request)
                })
            })
            .map_err(|_| WalletError::RecoveryGuarded)?
    }

    /// Cold reopen only reads and verifies the matching original provider
    /// admission. No staged request, bootstrap secret or warm process is read.
    pub fn existing_protection(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<InstalledProtection<'_>> {
        let selected = self.selected(wallet, session)?;
        // The original protection authority remains on its original term.
        if let Some(live) = &self.managed {
            managed_deadline(live.funded_until, self.clock_seconds)?;
        }
        let admission = self.owner_admission(selected)?;
        if self.is_operational() {
            let directory = self.run.join("admission");
            let ciphertext = setup::read(&directory.join(INITIAL_RECEIVER_EVIDENCE_FILE), MAX_PUBLIC)?;
            let proof = self.open_operational_capsule(selected, &ciphertext)?;
            wallet.authority.publish_session(session, || {
                admission.files.check_current(&directory)?;
                proof.retain(selected.records())
            }).map_err(|_| WalletError::RecoveryGuarded)??;
        }
        let settings = match admission.runtime {
            Some(runtime) => runtime.services,
            None => self.checkpoint_service_settings(selected)?,
        };
        wallet.selected(session)?;
        Ok(InstalledProtection {
            environment: self.environment_for(admission.genesis),
            settings,
            history: admission.history,
        })
    }

    /// Read a settled S18 original from its stopped protected store. The
    /// signed admission binds the audit environment after the original action
    /// term expires. This path cannot start the actor or open a service.
    #[doc(hidden)]
    pub fn fixture_guarded_installed_accounting(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        original: [u8; 16],
    ) -> Result<crate::s03_financial_fixture::GuiS02Accounting> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if !wallet.runtime_is_finished() {
            return Err(WalletError::Busy);
        }
        let admission = self.owner_admission(self.selected(wallet, session)?)?;
        let environment = SetupEnvironment {
            history_blocks: &live.live_history,
            ..self.environment_for(admission.genesis)
        };
        wallet.fixture_guarded_gui_s02_accounting(session, &environment, original)
    }

    /// Authenticate the exact stopped S25 original for historical accounting.
    /// Returns the signed history environment and original receiving package
    /// digest without exposing a runtime configuration or requesting a service.
    #[doc(hidden)]
    pub fn fixture_guarded_s25_stopped_admission(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<(SetupEnvironment<'_>, Id)> {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        use crate::pndr_send_contact::CheckedReceivingPolicy;

        if !self.supports_financial_recovery() || !wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(wallet, session)?;
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let socket = selected.directory().join("actor.sock");
        let check_stopped = || match fs::symlink_metadata(&socket) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(WalletError::Io),
            Ok(_) => Err(WalletError::Busy),
        };
        check_stopped()?;
        let admission = self.owner_admission(selected)?;
        let environment = SetupEnvironment {
            history_blocks: &live.live_history,
            ..self.environment_for(admission.genesis)
        };
        let ledger = environment.genesis.ledger();
        let native = ledger.context();
        let delivery = Context::new(
            native.network,
            native.config,
            native.profile,
            ledger.genesis_hash(),
            Purpose::Delivery,
            1,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        let issued = selected.receiving_observation()?;
        let bundle = issued.bundle.as_deref().ok_or(WalletError::RecoveryGuarded)?;
        let policy = CheckedReceivingPolicy::verify_archival_original(bundle, issued.root, &delivery)?;
        if issued.setup_state != setup::SetupState::ReadyToReceive
            || issued.managed_successor.is_some()
            || policy.generation() != 1
            || policy.parent() != [0; 32]
            || policy.destination() != issued.destination
            || policy.valid_until() != live.funded_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let package = crate::native_share::encode_complete_receiving(bundle)
            .map_err(|_| WalletError::Artifact)?;
        check_stopped()?;
        self.selected(wallet, session)?;
        Ok((environment, digest(&package)))
    }

    /// Inspect the exact installed q's stopped outbox and signed context.
    /// This fixture reader has no live service or chain publication handle.
    #[doc(hidden)]
    pub fn fixture_guarded_installed_outbox(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        original: [u8; 16],
        request_sha256: Id,
    ) -> Result<crate::s03_financial_fixture::GuiS18GuardedOutbox> {
        if !self.supports_managed() || !wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        let admission = self.owner_admission(self.selected(wallet, session)?)?;
        wallet.fixture_guarded_gui_s18_outbox(session, &admission.genesis, original, request_sha256)
    }

    /// Read the reduced adjunct already approved by the installed issuer.
    /// It carries no original writer or provider configuration.
    pub(crate) fn fixture_guarded_s25_receiver_evidence(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<Zeroizing<Vec<u8>>> {
        use cec_core::pndr_s28_grant::ReceiverEndpointExpectations;

        if !self.supports_financial_recovery() || !wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(wallet, session)?;
        let admission = self.owner_admission(selected)?;
        let checked = self
            .attach_receiver_discovery(
                selected,
                admission.runtime_sha256.ok_or(WalletError::RecoveryGuarded)?,
                ReceiverDiscoverySource::Initial {
                    admission_sha256: admission.admission_sha256,
                },
                None,
            )?
            .ok_or(WalletError::RecoveryGuarded)?;
        let admission_files = self.run.join("admission");
        let endpoint = self.run.join("q");
        let bytes = setup::read(
            &admission_files.join(INITIAL_RECEIVER_EVIDENCE_FILE),
            crate::receiver_endpoint::MAX,
        )?;
        let evidence = crate::receiver_endpoint::Evidence {
            bytes: Arc::new(bytes),
            expected: ReceiverEndpointExpectations {
                original: selected.original()?.0,
                original_kit_digest: digest(&setup::read(&endpoint.join("original-recovery-kit"), 16384)?),
                enrollment_digest: digest(&setup::read(&endpoint.join("enrollment"), 16384)?),
                evidence_digest: checked.evidence_sha256,
            },
        };
        evidence.verify()?;
        let encoded = evidence.encode();
        if encoded.len() > crate::receiver_endpoint::MAX {
            return Err(WalletError::Limit);
        }
        checked.check_current(&admission_files)?;
        Ok(encoded)
    }

    fn owner_admission(&self, selected: &SelectedOwner) -> Result<OwnerAdmission> {
        let evidence =
            self.authenticate_admission(selected.public_owner()?, digest(&selected.original()?.0))?;
        let runtime = evidence
            .runtime
            .map(|bytes| {
                let config: OwnerRuntimeConfig =
                    serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
                self.check_managed_config(selected, &config, &evidence.authorization)?;
                Ok::<_, WalletError>(config)
            })
            .transpose()?;
        Ok(OwnerAdmission {
            genesis: Arc::new(self.admission_genesis(&evidence.authorization)?),
            history: evidence.history,
            runtime,
            admission_sha256: evidence.admission_sha256,
            authority_sha256: evidence.authority_sha256,
            runtime_sha256: evidence.runtime_sha256,
            files: evidence.files,
        })
    }

    fn admission_genesis(&self, authorization: &[u8]) -> Result<ApplicationGenesis> {
        let profile = NamProfileFiles::load(&self.run.join("public-retained/profile"))
            .map_err(|_| WalletError::Artifact)?;
        ApplicationGenesis::load_dpos_s06_local(
            &self.helper,
            &self.engine,
            self.genesis.engine_sha256(),
            self.genesis.ledger().context().config,
            profile.artifacts(),
            profile.trust(),
            authorization,
        )
        .map_err(|_| WalletError::History)
    }

    fn authenticate_admission(
        &self,
        owner: Id,
        original_sha256: Id,
    ) -> Result<AuthenticatedAdmission> {
        let admission = self.run.join("admission");
        if self.is_operational() {
            private_durable_directory(&admission)?;
        } else if self.supports_managed() {
            private_tmpfs(&admission)?;
            private_tmpfs(&self.run.join("q"))?;
        }
        let history = admission.join("history-trust");
        if !history.is_file() {
            return Err(WalletError::RecoveryGuarded);
        }
        let raw = setup::read(&history, MAX_PUBLIC)?;
        let runtime = self
            .supports_managed()
            .then(|| setup::read(&admission.join("runtime.json"), MAX_PUBLIC))
            .transpose()?;
        let signature: [u8; 64] = setup::read(&admission.join("signature"), 64)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let runtime_sha256 = runtime.as_ref().map(|bytes| digest(bytes));
        let files = AdmissionFiles {
            history: digest(&raw),
            runtime: runtime_sha256,
            signature: digest(&signature),
            operational_reader: self.is_operational()
                .then(|| operational_reader_files(&admission))
                .transpose()?,
            operational_funding: self.is_operational()
                .then(|| setup::read(&admission.join(OPERATIONAL_FUNDING_FILE), 8192).map(|raw| digest(&raw)))
                .transpose()?,
        };
        let message = admission_message(
            self.selection,
            owner,
            original_sha256,
            files.history,
            runtime_sha256,
        );
        let admission_sha256 = digest(&message);
        let authority_message = files.operational_reader.zip(files.operational_funding).map(|(reader, funding)| {
            operational_admission_message(admission_sha256, reader, funding)
        });
        let authority_message = authority_message.as_deref().unwrap_or(&message);
        self.signer
            .verify_strict(authority_message, &Signature::from_bytes(&signature))
            .map_err(|_| WalletError::Network)?;
        let retained: Value = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        let encoded = retained["history"]["local_authorization_b64"]
            .as_str()
            .ok_or(WalletError::Artifact)?;
        let authorization =
            cec_api::decode(encoded, MAX_PUBLIC).map_err(|_| WalletError::Artifact)?;
        let permit =
            cec_core::cj::parse(&authorization, MAX_PUBLIC).map_err(|_| WalletError::Artifact)?;
        let mut expected = self
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?
            .manifest()
            .clone();
        expected["pndr_binding"]["owners"][self.owner_index()]["owner_key_hex"] =
            Value::String(hex::encode(owner));
        if permit != expected || retained["binding"] != permit["pndr_binding"] {
            return Err(WalletError::Network);
        }
        Ok(AuthenticatedAdmission {
            authorization,
            history,
            runtime,
            admission_sha256,
            authority_sha256: digest(authority_message),
            runtime_sha256,
            files,
        })
    }

    fn attach_receiver_discovery(
        &self,
        selected: &SelectedOwner,
        runtime_sha256: Id,
        source: ReceiverDiscoverySource,
        config: Option<&mut OwnerRuntimeConfig>,
    ) -> Result<Option<InitialReceiverBinding>> {
        let (original_admission, expected_sha256) = match source {
            ReceiverDiscoverySource::Legacy => (None, None),
            ReceiverDiscoverySource::Initial { admission_sha256 } => (Some(admission_sha256), None),
            ReceiverDiscoverySource::Successor { selection_sha256 } => {
                (None, Some(selection_sha256))
            }
        };
        let (file, evidence_file, schema, tag) = if original_admission.is_some() {
            (
                INITIAL_RECEIVER_DISCOVERY_FILE,
                INITIAL_RECEIVER_EVIDENCE_FILE,
                "cec-gui-s18-receiver-discovery-initial-v1",
                b"CEC-GUI-S18-INITIAL-RECEIVER-DISCOVERY\x01".as_slice(),
            )
        } else {
            (
                RECEIVER_DISCOVERY_FILE,
                RECEIVER_EVIDENCE_FILE,
                "cec-gui-s18-receiver-discovery-v1",
                b"CEC-GUI-S18-RECEIVER-DISCOVERY\x01".as_slice(),
            )
        };
        let admission = self.run.join("admission");
        let selection = admission.join(file);
        match fs::symlink_metadata(&selection) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return if original_admission.is_none() && expected_sha256.is_none() {
                    Ok(None)
                } else {
                    Err(WalletError::RecoveryGuarded)
                };
            }
            Err(_) => return Err(WalletError::Io),
            Ok(_) => {}
        }
        let bytes = setup::read(&selection, 8192)?;
        let selection_sha256 = digest(&bytes);
        if expected_sha256.is_some_and(|expected| selection_sha256 != expected) {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected_discovery: ReceiverDiscovery =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if selected_discovery.schema != schema {
            return Err(WalletError::Artifact);
        }
        let evidence = setup::read(&admission.join(evidence_file), MAX_PUBLIC)?;
        let evidence_sha256 = id(&selected_discovery.evidence_sha256)?;
        if digest(&evidence) != evidence_sha256 {
            return Err(WalletError::Artifact);
        }
        let path = selected_discovery
            .worker
            .path
            .to_str()
            .ok_or(WalletError::Artifact)?;
        if self.is_operational() || self.supports_financial_recovery() {
            let reader = &self.binding.workers["current_discovery"];
            if selected_discovery.worker.path != reader.path
                || id(&selected_discovery.worker.sha256_hex)? != reader.sha256
            {
                return Err(WalletError::Artifact);
            }
        }
        let original = selected.original()?;
        let mut message = tag.to_vec();
        message.extend(self.selection);
        message.extend(selected.public_owner()?);
        message.extend(digest(&original.0));
        message.extend(original_admission.into_iter().flatten());
        message.extend(runtime_sha256);
        message.extend(evidence_sha256);
        message.extend(id(&selected_discovery.worker.sha256_hex)?);
        message.extend(digest(path.as_bytes()));
        let signature: [u8; 64] = hex::decode(&selected_discovery.signature_hex)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        self.signer
            .verify_strict(&message, &Signature::from_bytes(&signature))
            .map_err(|_| WalletError::Network)?;
        if self.is_operational() {
            let proof = self.open_operational_capsule(selected, &evidence)?;
            let retained = crate::receiver_endpoint::reopen_custody(
                selected.records(), digest(&proof.expected.original),
            )?;
            if retained.expected.evidence_digest != proof.expected.evidence_digest {
                return Err(WalletError::RecoveryGuarded);
            }
            selected_discovery.worker.worker().map_err(|_| WalletError::Artifact)?;
            return Ok(original_admission.is_some().then_some(InitialReceiverBinding {
                selection_sha256,
                evidence_sha256,
            }));
        }
        let initial = if original_admission.is_some() {
            use cec_core::pndr_s28_grant::{
                ReceiverEndpointExpectations, verify_dpos_receiver_endpoint_evidence,
            };
            let endpoint = self.run.join("q");
            let kit = setup::read(&endpoint.join("original-recovery-kit"), 16384)?;
            let enrollment = setup::read(&endpoint.join("enrollment"), 16384)?;
            let funding = verify_dpos_receiver_endpoint_evidence(
                &evidence,
                &ReceiverEndpointExpectations {
                    original: original.0,
                    original_kit_digest: digest(&kit),
                    enrollment_digest: digest(&enrollment),
                    evidence_digest: evidence_sha256,
                },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if funding.origin != self.clock_seconds
                || !crate::pndr_owner_services::within_half_open_provider_term(
                    live.funded_until,
                    funding.max_funded_until,
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            Some(InitialReceiverBinding {
                selection_sha256,
                evidence_sha256,
            })
        } else {
            None
        };
        if let Some(config) = config {
            config.set_gui_s18_receiver_discovery(
                selected_discovery.worker,
                evidence.to_vec(),
                evidence_sha256,
            )?;
        } else {
            selected_discovery
                .worker
                .worker()
                .map_err(|_| WalletError::Artifact)?;
        }
        Ok(initial)
    }

    fn checkpoint_service_settings(&self, selected: &SelectedOwner) -> Result<ServiceSettings> {
        let endpoint = self.run.join("p");
        crate::protected_worker::require_tmpfs(&endpoint)?;
        let clock = self.run.join("clock");
        if setup::read(&clock, 8)?.as_slice() != self.clock_seconds.to_be_bytes() {
            return Err(WalletError::Network);
        }
        let required_until = self
            .clock_seconds
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1)
            .ok_or(WalletError::Network)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WalletError::Network)?
            .as_secs();
        if now < self.clock_seconds || now >= required_until {
            return Err(WalletError::RecoveryGuarded);
        }
        let account = selected.directory();
        let selected_pin = |name, max| {
            let path = account.join(name);
            let bytes = selected.read(&path, max)?;
            Ok::<_, WalletError>(pin(path, &bytes))
        };
        let receive = selected_pin("receive-key.cipher", 65536)?;
        let receive_enrollment = physical_pin(endpoint.join("own-receive-enrollment"), 16384)?;
        Ok(ServiceSettings {
            archive_codec: ArchiveCodecSettings::DposI5LocalV1,
            current_local_plan: Some(physical_pin(
                self.run.join("provider-setup-plan-p"),
                MAX_PUBLIC,
            )?),
            endpoint_root: endpoint.clone(),
            enrollment: physical_pin(endpoint.join("enrollment"), 16384)?,
            receive_enrollment: receive_enrollment.clone(),
            writer_context: physical_pin(endpoint.join("writer-context"), 40)?,
            original: selected_pin("original", 160)?,
            replacement_bootstrap: None,
            recovery_backend: selected_pin("recovery-backend", 234)?,
            clock,
            recipients: [(
                receive.sha256_hex.clone(),
                RecipientServiceSettings {
                    enrollment: receive_enrollment,
                    key_cipher: receive.clone(),
                },
            )]
            .into(),
            sender_key_cipher: selected_pin("change-key.cipher", 65536)?,
            discovery_original: physical_pin(endpoint.join("own-receive-original"), 16384)?,
            discovery_key_cipher: receive,
            archive_worker: worker_pin(&self.binding.workers["archive"]),
            archive_verifier: worker_pin(&self.binding.workers["verifier"]),
            envelope_worker: worker_pin(&self.binding.workers["envelope"]),
            provider_worker: worker_pin(&self.binding.workers["provider"]),
            current_discovery_worker: Some(worker_pin(&self.binding.workers["current_discovery"])),
            required_until,
        })
    }

    fn check_managed_config(
        &self,
        selected: &SelectedOwner,
        config: &OwnerRuntimeConfig,
        authorization_bytes: &[u8],
    ) -> Result<()> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let ReleaseSettings::Local {
            authorization,
            api_address,
            ..
        } = &config.release
        else {
            return Err(WalletError::Network);
        };
        let address: SocketAddr = api_address.parse().map_err(|_| WalletError::Network)?;
        let permit = self
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?
            .manifest();
        let nodes = permit["nodes"].as_array().ok_or(WalletError::Network)?;
        let account = selected.directory();
        let public = self.run.join("public-retained");
        let endpoint = self.run.join("q");
        let services = &config.services;
        let context = AccountContext::from_setup(&self.environment());
        let socket = if self.is_operational() {
            let runtime = self.run.join("runtime/account");
            private_tmpfs(&runtime)?;
            runtime.join("actor.sock")
        } else {
            account.join("actor.sock")
        };
        if !address.ip().is_loopback()
            || address.port() == 0
            || address.to_string() != *api_address
            || !nodes.iter().any(|node| node["api_address"] == *api_address)
            || authorization.path != self.run.join("admission/live-authorization.json")
            || authorization.sha256_hex != hex::encode(digest(authorization_bytes))
            || config.schema != crate::pndr_owner_runtime::SCHEMA
            || config.owner_root != account
            || config.wallet_directory != account.join("wallet")
            || config.keyring_directory != account.join("keyring")
            || config.public_pages != account.join("public-pages")
            || config.socket != socket
            || config.profile_directory != public.join("profile")
            || config.history_blocks != live.live_history
            || config.history_helper.path != self.helper
            || config.history_helper.sha256_hex != hex::encode(self.history_helper)
            || config.engine_genesis.path != self.engine
            || config.engine_genesis.sha256_hex != hex::encode(self.genesis.engine_sha256())
            || !matches!(config.open_mode, OpenMode::Published)
            || config.expected.network_hex != hex::encode(context.network)
            || config.expected.config_hex != hex::encode(context.configuration)
            || config.expected.profile_hex != hex::encode(context.profile)
            || config.expected.genesis_hex != hex::encode(context.genesis)
            || config.own_contact_root_hex != hex::encode(&selected.secrets()[128..160])
            || config.own_change_root_hex != hex::encode(&selected.secrets()[192..224])
            || config.restored_indexed_directory.is_some()
            || config.receive_only
            || config.receive_only_external_abort_trade_hex.is_some()
            || config.s22_initial_funding.is_some()
            || config.escrow_worker.is_some()
            || config.swap_external.is_some()
            || config.swap_claim_continuation.is_some()
            || config.swap_fund_continuation.is_some()
            || config.requests.is_some()
            || config.history_target.is_some()
            || services.endpoint_root != endpoint
            || !matches!(services.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
            || services.replacement_bootstrap.is_some()
            || services.clock != self.run.join("clock")
            || services.required_until != live.funded_until
            || services.enrollment.path != endpoint.join("enrollment")
            || services.receive_enrollment.path != endpoint.join("own-receive-enrollment")
            || services.writer_context.path != endpoint.join("writer-context")
            || services.original.path != account.join("original")
            || services.recovery_backend.path != account.join("recovery-backend")
            || services.sender_key_cipher.path != account.join("change-key.cipher")
            || services.discovery_original.path != endpoint.join("own-receive-original")
            || services.discovery_key_cipher.path != account.join("receive-key.cipher")
            || services
                .current_local_plan
                .as_ref()
                .is_none_or(|plan| plan.path != self.run.join("provider-setup-plan"))
        {
            return Err(WalletError::Network);
        }
        for (role, selected) in [
            ("provider", &services.provider_worker),
            ("archive", &services.archive_worker),
            ("envelope", &services.envelope_worker),
            ("verifier", &services.archive_verifier),
            ("seal", &config.seal_worker),
            ("contact", &config.contact_history_worker),
            (
                "current_discovery",
                services
                    .current_discovery_worker
                    .as_ref()
                    .ok_or(WalletError::Artifact)?,
            ),
        ] {
            let expected = &self.binding.workers[role];
            if selected.path != expected.path || selected.sha256_hex != hex::encode(expected.sha256)
            {
                return Err(WalletError::Artifact);
            }
        }
        // The current coordinator gives q its initial protection enrollment
        // with r, and the independently enrolled p route for the live journey.
        // The own-receive arrangement is checked separately above.
        let recipients_match = services.recipients.len() == 2
            && ["p", "r"].into_iter().all(|role| {
                let cipher = self.run.join("w").join(role).join("receive-key.cipher");
                services.recipients.iter().any(|(locator, recipient)| {
                    id(locator).is_ok()
                        && recipient.key_cipher.path == cipher
                        && recipient.key_cipher.sha256_hex == *locator
                        && recipient.enrollment.path
                            == endpoint.join("routes").join(locator).join("enrollment")
                })
            });
        if !recipients_match
            || setup::read(&authorization.path, MAX_PUBLIC)?.as_slice() != authorization_bytes
            || setup::read(&self.run.join("funding-origin"), 8)?.as_slice()
                != self.clock_seconds.to_be_bytes()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }

    /// Prepare exactly the term the trusted native host must review. No wallet
    /// writer, chain guard, provider connection or signature is opened here.
    pub fn review_managed_start(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<ManagedStartReview> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let context = AccountContext::from_setup(&self.environment());
        setup.check_installed_managed_start(wallet, session, self.selection, context)?;
        let (_, account, _, _) = network.receiving_binding(wallet, session, account)?;
        let selected = self.selected(wallet, session)?;
        let route_revision = selected.direct_service_route_revision()?;
        if !wallet.runtime_is_finished() {
            return Err(WalletError::Busy);
        }
        if self.is_operational() {
            self.check_operational_descriptor()?;
            let admission = self.owner_admission(selected)?;
            let runtime = admission.runtime_sha256.ok_or(WalletError::RecoveryGuarded)?;
            let (term, initial_receiver, operational_initial) =
                match managed_deadline(live.funded_until, self.clock_seconds) {
                    Ok(_) => {
                        let receiver = self.attach_receiver_discovery(
                            selected,
                            runtime,
                            ReceiverDiscoverySource::Initial {
                                admission_sha256: admission.admission_sha256,
                            },
                            None,
                        )?;
                        if receiver != admission.files.operational_reader {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let funding = self.provider_funding()?;
                        let initial = ManagedInitialView {
                            proposal_sha256: admission.authority_sha256,
                            not_before: self.clock_seconds,
                            valid_until: live.funded_until,
                            provider_funded_until: funding.max_funded_until,
                            provider_prepaid: funding.prepaid,
                        };
                        self.check_initial_provider_funding(&initial)?;
                        (None, receiver, Some(initial))
                    }
                    Err(WalletError::RecoveryGuarded) => {
                        let term = TermSuccessor::load(self, selected, &admission)?;
                        self.attach_receiver_discovery(
                            selected,
                            runtime,
                            ReceiverDiscoverySource::Successor {
                                selection_sha256: term.receiver_discovery_sha256,
                            },
                            None,
                        )?;
                        (Some(term), None, None)
                    }
                    Err(error) => return Err(error),
                };
            admission.files.check_current(&self.run.join("admission"))?;
            wallet.selected(session)?;
            return Ok(ManagedStartReview {
                session: session.clone(),
                selection: self.selection,
                account,
                route_revision,
                term,
                initial_receiver,
                operational_initial,
                operational_admission: Some(admission.files),
            });
        }
        let term = match managed_deadline(live.funded_until, self.clock_seconds) {
            Ok(_) => None,
            Err(WalletError::RecoveryGuarded) => Some(TermSuccessor::load(
                self,
                selected,
                &self.owner_admission(selected)?,
            )?),
            Err(error) => return Err(error),
        };
        let initial_receiver = if term.is_none() && live.require_initial_receiver_discovery {
            let admission = self.authenticate_admission(
                selected.public_owner()?,
                digest(&selected.original()?.0),
            )?;
            self.attach_receiver_discovery(
                selected,
                admission
                    .runtime_sha256
                    .ok_or(WalletError::RecoveryGuarded)?,
                ReceiverDiscoverySource::Initial {
                    admission_sha256: admission.admission_sha256,
                },
                None,
            )?
        } else {
            None
        };
        Ok(ManagedStartReview {
            session: session.clone(),
            selection: self.selection,
            account,
            route_revision,
            term,
            initial_receiver,
            operational_initial: None,
            operational_admission: None,
        })
    }

    fn check_initial_provider_funding(&self, review: &ManagedInitialView) -> Result<()> {
        let funding = self.provider_funding()?;
        if funding.origin != review.not_before
            || funding.max_funded_until != review.provider_funded_until
            || funding.prepaid != review.provider_prepaid
            || !crate::pndr_owner_services::within_half_open_provider_term(
                review.valid_until, funding.max_funded_until,
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    /// Scoped review for the peer's own receiving-policy successor. The
    /// stopped peer authenticates its custody and the installed admission's
    /// public evidence. It cannot read or operate the installed wallet.
    pub fn review_managed_peer_term(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<ManagedPeerTermReview> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let term = TermSuccessor::read(self)?;
        self.check_peer_binding(wallet, session, &term)?;
        let predecessor = self.authenticate_admission(term.owner_q, term.original_q_sha256)?;
        if predecessor.authority_sha256 != term.predecessor_admission_sha256 {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = managed_deadline(term.view.valid_until, term.view.not_before)?;
        term.check_settlement(
            self,
            &self.admission_genesis(&predecessor.authorization)?,
            &live.live_history,
            (Instant::now() + Duration::from_secs(120)).min(deadline),
        )?;
        self.check_peer_binding(wallet, session, &term)?;
        Ok(ManagedPeerTermReview {
            session: session.clone(),
            term,
        })
    }

    pub(crate) fn check_managed_peer_term(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        review: &ManagedPeerTermReview,
    ) -> Result<()> {
        wallet
            .authority
            .check_session(&review.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_peer_binding(wallet, session, &review.term)
    }

    fn check_peer_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        term: &TermSuccessor,
    ) -> Result<()> {
        let selected = wallet.selected(session)?;
        if !wallet.runtime_is_finished()
            || selected.directory() != self.binding.owners[0].owner_root
            || selected.public_owner()? != term.owner_p
            || digest(&selected.original()?.0) != term.original_p_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        term.check_current(self)
    }

    /// Start only the authenticated installed original after deliberate host
    /// consent. `current` is the host's revocation-only presentation guard.
    pub fn start_managed(
        &self,
        setup: &NativeSetup,
        wallet: &mut NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: impl Fn() -> bool,
    ) -> Result<InstalledManaged> {
        self.start_managed_inner(setup, wallet, session, network, account, None, current)
    }

    /// Consume the exact native review after the current owner confirms it.
    /// The original-only Start never accepts an operational successor.
    pub fn start_managed_reviewed(
        &self,
        setup: &NativeSetup,
        wallet: &mut NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: ManagedStartReview,
        current: impl Fn() -> bool,
    ) -> Result<InstalledManaged> {
        self.start_managed_inner(
            setup,
            wallet,
            session,
            network,
            account,
            Some(review),
            current,
        )
    }

    fn start_managed_inner(
        &self,
        setup: &NativeSetup,
        wallet: &mut NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: Option<ManagedStartReview>,
        current: impl Fn() -> bool,
    ) -> Result<InstalledManaged> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let context = AccountContext::from_setup(&self.environment());
        let term = review.as_ref().and_then(|review| review.term.as_ref());
        let reviewed_receiver = review.as_ref().and_then(|review| review.initial_receiver);
        let reviewed_admission = review.as_ref().and_then(|review| review.operational_admission);
        if self.is_operational() && reviewed_admission.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let route_revision = self
            .selected(wallet, session)?
            .direct_service_route_revision()?;
        macro_rules! stage {
            ($name:literal, $result:expr) => {
                $result.inspect_err(|error| {
                    if term.is_some() || live.require_initial_receiver_discovery {
                        eprintln!(
                            concat!("INSTALLED_PAYMENTS_START stage=", $name, " class={}"),
                            error
                        );
                    }
                })
            };
        }
        let check_term = |initial_receiver: Option<InitialReceiverBinding>| {
            if !current() {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some(admission) = reviewed_admission {
                self.check_operational_descriptor()?;
                admission.check_current(&self.run.join("admission"))?;
                if let Some(initial) = review.as_ref().and_then(|review| review.operational_initial.as_ref()) {
                    self.check_initial_provider_funding(initial)?;
                }
            }
            if let Some(term) = term {
                term.check_current(self)?;
                term.check_discovery_selection(self)?;
            } else {
                managed_deadline(live.funded_until, self.clock_seconds)?;
                if let Some(binding) = initial_receiver {
                    binding.check_current(&self.run.join("admission"))?;
                }
            }
            Ok(())
        };
        let check = |wallet: &NativeWallet, initial_receiver| -> Result<()> {
            if !current() || account.context() != context {
                return Err(WalletError::RecoveryGuarded);
            }
            setup.check_installed_managed_start(wallet, session, self.selection, context)?;
            let (_, account, _, _) = network.receiving_binding(wallet, session, account)?;
            if self
                .selected(wallet, session)?
                .direct_service_route_revision()?
                != route_revision
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some(review) = &review {
                wallet
                    .authority
                    .check_session(&review.session)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                if self.selection != review.selection
                    || account != review.account
                    || route_revision != review.route_revision
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            check_term(initial_receiver)
        };
        stage!("CURRENT_SELECTION", check(wallet, reviewed_receiver))?;
        if !wallet.runtime_is_finished() {
            return Err(WalletError::Busy);
        }
        let selected = self.selected(wallet, session)?;
        let admission = stage!("ORIGINAL_ADMISSION", self.owner_admission(selected))?;
        if reviewed_admission.is_some_and(|expected| expected != admission.files) {
            return stage!("ORIGINAL_ADMISSION", Err(WalletError::RecoveryGuarded));
        }
        let deadline = if let Some(term) = term {
            let selected_term = stage!(
                "SUCCESSOR_TERM",
                TermSuccessor::load(self, selected, &admission)
            )?;
            if &selected_term != term {
                return stage!("SUCCESSOR_TERM", Err(WalletError::RecoveryGuarded));
            }
            managed_deadline(term.view.valid_until, term.view.not_before)?
        } else {
            managed_deadline(live.funded_until, self.clock_seconds)?
        };
        let trust_deadline = (Instant::now() + Duration::from_secs(120)).min(deadline);
        if let Some(term) = term {
            stage!(
                "FUNDING_SETTLEMENT",
                term.check_settlement(self, &admission.genesis, &live.live_history, trust_deadline)
            )?;
        }
        let mut config = admission.runtime.ok_or(WalletError::RecoveryGuarded)?;
        let receiver_source = if let Some(term) = term {
            ReceiverDiscoverySource::Successor {
                selection_sha256: term.receiver_discovery_sha256,
            }
        } else if live.require_initial_receiver_discovery {
            ReceiverDiscoverySource::Initial {
                admission_sha256: admission.admission_sha256,
            }
        } else {
            ReceiverDiscoverySource::Legacy
        };
        let initial_receiver = stage!(
            "RECEIVER_EVIDENCE",
            self.attach_receiver_discovery(
                selected,
                admission
                    .runtime_sha256
                    .ok_or(WalletError::RecoveryGuarded)?,
                receiver_source,
                Some(&mut config),
            )
        )?;
        if review.is_some() && initial_receiver != reviewed_receiver {
            return stage!("RECEIVER_EVIDENCE", Err(WalletError::RecoveryGuarded));
        }
        let guard = selected.directory().join("native-chain-guard");
        let state = selected.directory().join("runtime-client");
        let pin = stage!("CURRENT_PIN", self.current_pin(&guard, term, true))?;
        let socket = config.socket.clone();
        stage!("CURRENT_BEFORE_TRUST", check(wallet, initial_receiver))?;
        stage!(
            "GUARDED_TRUST",
            wallet.provision_chain_trust(session, admission.genesis.clone(), &pin, trust_deadline)
        )
        .map_err(|_| WalletError::History)?;
        // Once trust is installed, this session has consumed its Start
        // provisioning. Retire it on any later failure so normal reopen can
        // authenticate the same custody and its durable guard again.
        let started = (|| {
            check(wallet, initial_receiver)?;
            match fs::symlink_metadata(&state) {
                Ok(_) => crate::secret_store::private_dir(&state)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    crate::secret_store::create_private_dir(&state)?;
                }
                Err(_) => return Err(WalletError::Io),
            }
            if self.is_operational() {
                private_durable_directory(&state)?;
            }
            if let Some(term) = term {
                stage!(
                    "OWNER_START",
                    wallet.start_with_s18_successor(session, config, deadline, &term.view, || {
                        check_term(initial_receiver)
                    })
                )?;
            } else if self.is_operational() {
                wallet.start_operational_installed(session, config, deadline, || {
                    check_term(initial_receiver)
                })?;
            } else {
                wallet.start(session, config, deadline)?;
            }
            check(wallet, initial_receiver)?;
            let client = wallet.runtime_client(session, &socket, &state)?;
            wallet.admit_installed_managed_client(session, &client)?;
            check(wallet, initial_receiver)?;
            let client_id = client
                .managed_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let (_, account, _, _) = network.receiving_binding(wallet, session, account)?;
            let direct_route = self
                .selected(wallet, session)?
                .installed_direct_service_binding()?;
            Ok((client, client_id, account, direct_route))
        })();
        let (client, client_id, account, direct_route) = match started {
            Ok(started) => started,
            Err(error) => {
                wallet.lock()?;
                return Err(error);
            }
        };
        let (valid_from, valid_until) = term
            .map_or((self.clock_seconds, live.funded_until), |term| {
                (term.view.not_before, term.view.valid_until)
            });
        wallet.managed_chain_binding = Some(ManagedChainBinding {
            installation: self.selection,
            account,
            direct_route,
            client: client_id,
            admission: admission.files,
            deadline,
            valid_from,
            valid_until,
            renewal: term.map(|term| term.view.proposal_sha256),
            initial_receiver,
        });
        wallet.managed_receiving_connection = review.and_then(|review| {
            Some(ManagedReceivingConnection::new(
                review.term?,
                review.selection,
                review.account,
                admission.genesis,
            ))
        });
        Ok(InstalledManaged {
            client,
            engine: self.engine.clone(),
            history: live.live_history.clone(),
            deadline,
        })
    }

    /// Authenticate the same running installed owner and its signed service
    /// interval. This reads local route state only and cannot refresh trust.
    pub fn check_managed_chain_route(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        client: &RuntimeClient,
        current: impl Fn() -> bool,
    ) -> ManagedChainResult<()> {
        self.managed_chain_route(setup, wallet, session, network, account, client, &current)
            .map(|_| ())
    }

    /// Explicit native acquisition can recover an expired observation using
    /// the selected issuer's independently signed current pin. The wallet
    /// retains the original runtime, client, guard and service term.
    pub fn recover_managed_chain_trust(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        client: &RuntimeClient,
        current: impl Fn() -> bool,
        commit_current: impl Fn(
            &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>,
        ) -> std::result::Result<(), ClientTrustError>,
    ) -> ManagedChainResult<CurrentObservation> {
        self.acquire_managed_chain(
            setup,
            wallet,
            session,
            network,
            account,
            client,
            None,
            current,
            commit_current,
        )
    }

    /// Renew from the installed signed-history route. Expiry before or during
    /// renewal can use the same explicit independent-pin recovery.
    pub fn renew_managed_chain_trust(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        client: &RuntimeClient,
        height: u64,
        current: impl Fn() -> bool,
        commit_current: impl Fn(
            &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>,
        ) -> std::result::Result<(), ClientTrustError>,
    ) -> ManagedChainResult<CurrentObservation> {
        self.acquire_managed_chain(
            setup,
            wallet,
            session,
            network,
            account,
            client,
            Some(height),
            current,
            commit_current,
        )
    }

    fn managed_chain_route<'a>(
        &self,
        setup: &NativeSetup,
        wallet: &'a NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        client: &RuntimeClient,
        current: &impl Fn() -> bool,
    ) -> ManagedChainResult<(&'a ManagedChainBinding, Option<&'a TermSuccessor>)> {
        let unavailable = |_| ManagedChainTrustError::Unavailable;
        let binding = wallet
            .managed_chain_binding
            .as_ref()
            .ok_or(ManagedChainTrustError::Unavailable)?;
        let context = AccountContext::from_setup(&self.environment());
        if !current()
            || wallet.runtime_is_finished()
            || binding.installation != self.selection
            || account.context() != context
        {
            return Err(ManagedChainTrustError::Unavailable);
        }
        setup
            .check_installed_managed_start(wallet, session, self.selection, context)
            .map_err(unavailable)?;
        let (_, account, _, _) = network
            .receiving_binding(wallet, session, account)
            .map_err(unavailable)?;
        let selected = self.selected(wallet, session).map_err(unavailable)?;
        wallet
            .check_managed_client(session, client)
            .map_err(unavailable)?;
        let client_id = client
            .managed_identity()
            .map_err(|_| ManagedChainTrustError::Unavailable)?;
        if account != binding.account
            || client_id != binding.client
            || selected
                .installed_direct_service_binding()
                .map_err(unavailable)?
                != binding.direct_route
        {
            return Err(ManagedChainTrustError::Unavailable);
        }
        let term = wallet
            .managed_receiving_connection
            .as_ref()
            .map(ManagedReceivingConnection::term);
        if binding.renewal != term.map(|term| term.view.proposal_sha256) {
            return Err(ManagedChainTrustError::Unavailable);
        }
        binding.check_interval()?;
        if self.is_operational() {
            self.check_operational_descriptor().map_err(unavailable)?;
            binding.admission.check_current(&self.run.join("admission")).map_err(unavailable)?;
        }
        if let Some(term) = term {
            term.check_current(self).map_err(unavailable)?;
            term.check_discovery_selection(self).map_err(unavailable)?;
        }
        // Recheck the exact elapsed deadline after local admission reads.
        binding.check_interval()?;
        if !current() || wallet.runtime_is_finished() {
            return Err(ManagedChainTrustError::Unavailable);
        }
        Ok((binding, term))
    }

    fn acquire_managed_chain(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        client: &RuntimeClient,
        renew_to: Option<u64>,
        current: impl Fn() -> bool,
        commit_current: impl Fn(
            &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>,
        ) -> std::result::Result<(), ClientTrustError>,
    ) -> ManagedChainResult<CurrentObservation> {
        let route =
            || self.managed_chain_route(setup, wallet, session, network, account, client, &current);
        let (binding, term) = route()?;
        let live = self
            .managed
            .as_ref()
            .ok_or(ManagedChainTrustError::Unavailable)?;
        let admission = self.run.join("admission");
        let selected_owner = self
            .selected(wallet, session)
            .map_err(|_| ManagedChainTrustError::Unavailable)?;
        let unavailable = |_| ManagedChainTrustError::Unavailable;
        // No session or workspace reentry. These retained file and route
        // checks also run within the short native/host commit admission.
        let check_retained = || {
            binding.check_interval()?;
            binding
                .admission
                .check_current(&admission)
                .map_err(unavailable)?;
            if let Some(receiver) = binding.initial_receiver {
                receiver.check_current(&admission).map_err(unavailable)?;
            }
            if let Some(term) = term {
                term.check_current(self).map_err(unavailable)?;
                term.check_discovery_selection(self).map_err(unavailable)?;
            }
            let selected = setup::read(
                &self.run.join("public-retained/installation.json"),
                MAX_PUBLIC,
            )
            .map_err(unavailable)?;
            if digest(&selected) != binding.installation
                || wallet.runtime_is_finished()
                || selected_owner
                    .installed_direct_service_binding()
                    .map_err(unavailable)?
                    != binding.direct_route
            {
                return Err(ManagedChainTrustError::Unavailable);
            }
            binding.check_interval()
        };
        let check_transition = || {
            route()?;
            check_retained()?;
            if !current() {
                return Err(ManagedChainTrustError::Unavailable);
            }
            Ok(())
        };
        let helper = PinnedFile {
            path: self.helper.clone(),
            sha256_hex: hex::encode(self.history_helper),
        };
        let check_helper = || {
            helper
                .worker()
                .map(|_| ())
                .map_err(|_| ManagedChainTrustError::Unavailable)
        };
        let retired = std::cell::Cell::new(None);
        let still_current = || match check_transition() {
            Ok(()) => true,
            Err(error) => {
                retired.set(Some(error));
                false
            }
        };
        let select_current =
            |select: &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>| {
                // Long replay/staging precedes this call. Verify helper bytes
                // before acquiring publication locks, then hold both revocation
                // owners only for local admission and the checked selector rename.
                if let Err(error) = check_helper() {
                    retired.set(Some(error));
                    return Err(ClientTrustError::Retired);
                }
                let mut native_select = || {
                    wallet
                        .authority
                        .publish_session(session, || {
                            if let Err(error) = check_retained() {
                                retired.set(Some(error));
                                return Err(ClientTrustError::Retired);
                            }
                            select()
                        })
                        .map_err(|_| ClientTrustError::Retired)?
                };
                commit_current(&mut native_select)
            };
        let bounded = || (Instant::now() + Duration::from_secs(120)).min(binding.deadline);
        let result = if let Some(height) = renew_to {
            check_transition()?;
            check_helper()?;
            wallet.transition_installed_chain_trust(session, |chain| {
                chain.renew_guarded(
                    &self.engine,
                    &live.live_history,
                    height,
                    bounded(),
                    still_current,
                    select_current,
                )
            })
        } else {
            wallet.current_chain_observation(session)
        };
        if let Some(error) = retired.take() {
            return Err(error);
        }
        match result {
            Ok(observation) => {
                route()?;
                return Ok(observation);
            }
            Err(NativeTrustError::Verification(ClientTrustError::Expired)) => {}
            Err(error) => return Err(error.into()),
        }
        check_transition()?;
        check_helper()?;
        let guard = self
            .selected(wallet, session)
            .map_err(|_| ManagedChainTrustError::Unavailable)?
            .directory()
            .join("native-chain-guard");
        let pin = self
            .current_pin(&guard, term, false)
            .map_err(ManagedChainTrustError::Pin)?;
        let result = wallet.transition_installed_chain_trust(session, |chain| {
            chain.rebootstrap_guarded(&pin, bounded(), still_current, select_current)
        });
        if let Some(error) = retired.take() {
            return Err(error);
        }
        let observation = result?;
        route()?;
        Ok(observation)
    }

    fn current_pin(
        &self,
        guard: &Path,
        term: Option<&TermSuccessor>,
        allow_create: bool,
    ) -> Result<NativeTrustInput> {
        let live = self.managed.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let admission = self.run.join("admission");
        let name = if term.is_some() {
            "successor-01-current-pin.json"
        } else {
            "current-pin.json"
        };
        let raw = setup::read(&admission.join(name), 8192)?;
        let current: CurrentPin =
            serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        let bytes = cec_api::decode(&current.pin_b64, 4096).map_err(|_| WalletError::Artifact)?;
        let signature = hex::decode(&current.signature_hex).map_err(|_| WalletError::Artifact)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| WalletError::Artifact)?;
        let sha = digest(&bytes);
        let mut message = if term.is_some() {
            successor::PIN_TAG
        } else {
            MANAGED_HEADER_PIN_TAG
        }
        .to_vec();
        message.extend(self.selection);
        if let Some(term) = term {
            message.extend(term.view.proposal_sha256);
        }
        message.extend(sha);
        self.signer
            .verify_strict(&message, &Signature::from_bytes(&signature))
            .map_err(|_| WalletError::History)?;
        let mode = match fs::symlink_metadata(guard) {
            Ok(_) => GuardMode::Open,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && term.is_none()
                    && allow_create =>
            {
                GuardMode::Create
            }
            Err(_) => return Err(WalletError::Io),
        };
        NativeTrustInput::new(
            sha,
            "Independent signed installed wallet current pin".into(),
            admission.join(format!("pin-{}.json", hex::encode(sha))),
            self.helper.clone(),
            self.engine.clone(),
            live.live_history.clone(),
            guard.into(),
            mode,
        )
        .map(|input| {
            let input = input.with_required_ancestor(HISTORY_HEIGHT, self.history_tip);
            if let Some(term) = term {
                input.with_additional_required_ancestor(term.successor_height, term.successor_hash)
            } else {
                input
            }
        })
        .map_err(|_| WalletError::History)
    }
}

impl ManagedChainBinding {
    fn check_interval(&self) -> ManagedChainResult<()> {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ManagedChainTrustError::Unavailable)?;
        if Instant::now() >= self.deadline || wall >= Duration::from_secs(self.valid_until) {
            return Err(ManagedChainTrustError::ServiceExpired);
        }
        if wall < Duration::from_secs(self.valid_from) {
            return Err(ManagedChainTrustError::Unavailable);
        }
        Ok(())
    }
}

fn managed_deadline(funded_until: u64, clock: u64) -> Result<Instant> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WalletError::Network)?;
    if now.as_secs() < clock {
        return Err(WalletError::History);
    }
    let remaining = Duration::from_secs(funded_until)
        .checked_sub(now)
        .filter(|remaining| !remaining.is_zero())
        .ok_or(WalletError::RecoveryGuarded)?;
    Instant::now()
        .checked_add(remaining)
        .ok_or(WalletError::Limit)
}

#[cfg(test)]
fn initial_managed_term_selection() -> Value {
    serde_json::json!({
        "schema": MANAGED_INITIAL_RECEIVER_SCHEMA,
        "bootstrap_permit_sha256": "bootstrap",
        "history_manifest_sha256": "manifest",
        "history_tip_hash": "history",
        "history_helper": {"path": "/observer", "sha256_hex": "observer"},
        "admission_public_key": "issuer",
        "clock_seconds": 10_000,
        "funded_until": 13_600
    })
}

#[cfg(test)]
#[test]
fn initial_managed_term_requires_exact_scoped_deadline() {
    use serde_json::json;

    let select = |value: Value, is_managed| {
        serde_json::from_value::<Selection>(value)
            .map_err(|_| WalletError::Artifact)?
            .managed_selection(is_managed, Path::new(managed::GUI_S18_R1_ROOT), None)
    };
    let ordinary = initial_managed_term_selection();
    let historical = select(ordinary.clone(), true).unwrap().unwrap();
    assert_eq!(historical.funded_until, 13_600);
    assert!(historical.require_initial_receiver_discovery);

    let mut scoped = ordinary.clone();
    scoped["initial_action_seconds"] = json!(1800);
    scoped["funded_until"] = json!(11_800);
    let s20 = select(scoped.clone(), true).unwrap().unwrap();
    assert_eq!(s20.funded_until, 11_800);
    assert!(s20.require_initial_receiver_discovery);

    let mut missing_marker = ordinary;
    missing_marker["funded_until"] = json!(11_800);
    assert!(matches!(
        select(missing_marker, true),
        Err(WalletError::Artifact)
    ));
    assert!(matches!(
        select(scoped.clone(), false),
        Err(WalletError::Artifact)
    ));
    for (field, changed) in [
        ("initial_action_seconds", Value::Null),
        ("initial_action_seconds", json!(1800.0)),
        ("initial_action_seconds", json!(1799)),
        ("initial_action_seconds", json!(3600)),
        ("funded_until", json!(11_799)),
        ("funded_until", json!(11_801)),
        ("funded_until", json!(13_600)),
        ("clock_seconds", json!(u64::MAX - 100)),
        ("schema", json!(MANAGED_SCHEMA)),
        ("schema", json!(SCHEMA)),
    ] {
        let mut wrong = scoped.clone();
        wrong[field] = changed;
        assert!(
            matches!(select(wrong, true), Err(WalletError::Artifact)),
            "{field}"
        );
    }
}

#[cfg(test)]
#[test]
fn installed_recovery_keeps_the_exact_initial_managed_term() {
    use s25::InitialActionProfile::{Compatible, RecoveryEvaluation2400};
    use serde_json::json;

    let select = |value: Value, run, profile| {
        serde_json::from_value::<Selection>(value)
            .map_err(|_| WalletError::Artifact)?
            .managed_selection(true, Path::new(run), profile)
    };
    let mut compatible = initial_managed_term_selection();
    assert!(select(compatible.clone(), s25::RUN_ROOT, Some(Compatible)).is_err());
    compatible["initial_action_seconds"] = json!(1800);
    compatible["funded_until"] = json!(11_800);
    let mut evaluation = compatible.clone();
    evaluation["initial_action_seconds"] = json!(2400);
    evaluation["funded_until"] = json!(12_400);
    for (descriptor, profile, wrong_profile, deadline) in [
        (compatible, Compatible, RecoveryEvaluation2400, 11_800),
        (evaluation, RecoveryEvaluation2400, Compatible, 12_400),
    ] {
        let selected = select(descriptor.clone(), s25::RUN_ROOT, Some(profile))
            .unwrap()
            .unwrap();
        assert_eq!(selected.funded_until, deadline);
        assert!(selected.require_initial_receiver_discovery);
        assert!(selected.require_reviewed_change);
        assert!(select(descriptor.clone(), s25::RUN_ROOT, None).is_err());
        assert!(select(descriptor.clone(), s25::RUN_ROOT, Some(wrong_profile)).is_err());
        assert!(select(descriptor.clone(), managed::GUI_S18_R1_ROOT, Some(profile)).is_err());
        let mut changed = descriptor;
        changed["funded_until"] = json!(deadline + 1);
        assert!(select(changed, s25::RUN_ROOT, Some(profile)).is_err());
    }
}

#[cfg(test)]
#[test]
fn initial_managed_term_signature_binds_scoped_installation_and_runtime() {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    let historical = initial_managed_term_selection();
    let mut scoped = historical.clone();
    scoped["initial_action_seconds"] = json!(1800);
    scoped["funded_until"] = json!(11_800);
    let owner = [7; 32];
    let original = [8; 32];
    let history = [9; 32];
    let historical_runtime = digest(br#"{"services":{"required_until":13600}}"#);
    let scoped_runtime = digest(br#"{"services":{"required_until":11800}}"#);
    let historical_selection = digest(&serde_json::to_vec(&historical).unwrap());
    let scoped_selection = digest(&serde_json::to_vec(&scoped).unwrap());
    let issuer = SigningKey::from_bytes(&[6; 32]);
    let selected_message = [
        MANAGED_ADMISSION_TAG,
        scoped_selection.as_slice(),
        owner.as_slice(),
        original.as_slice(),
        history.as_slice(),
        scoped_runtime.as_slice(),
    ]
    .concat();
    let signature = issuer.sign(&selected_message);
    let verify = |selection, runtime| {
        issuer.verifying_key().verify_strict(
            &admission_message(selection, owner, original, history, Some(runtime)),
            &signature,
        )
    };
    assert!(verify(scoped_selection, scoped_runtime).is_ok());
    assert!(verify(historical_selection, scoped_runtime).is_err());
    assert!(verify(scoped_selection, historical_runtime).is_err());
}

#[cfg(test)]
#[test]
fn operational_admission_requires_the_selected_instance_issuer_and_completed_reader() {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    let issuer = SigningKey::from_bytes(&[29; 32]);
    let issuer_key = issuer.verifying_key().to_bytes();
    let instance = [31; 32];
    let mut raw = initial_managed_term_selection();
    raw["schema"] = json!(OPERATIONAL_SCHEMA);
    raw["admission_public_key"] = json!(hex::encode(issuer_key));
    raw["instance_id_hex"] = json!(hex::encode(instance));
    raw["initial_action_seconds"] = json!(1800);
    raw["funded_until"] = json!(11_800);
    let selected: Selection = serde_json::from_value(raw.clone()).unwrap();
    let launch = |issuer, instance| Some(OperationalTrust { issuer, instance });
    assert!(selected.check_launch(launch(issuer_key, instance).as_ref()).is_ok());
    assert!(selected.check_launch(launch([5; 32], instance).as_ref()).is_err());
    assert!(selected.check_launch(launch(issuer_key, [30; 32]).as_ref()).is_err());
    assert!(selected.check_launch(None).is_err());
    assert!(selected.managed_selection(true, Path::new(operational::RUN_ROOT), None).is_ok());
    assert!(selected.managed_selection(true, Path::new(managed::GUI_S18_R1_ROOT), None).is_err());
    assert!(matches!(
        InstalledSetup::load_operational(Path::new("/run/cec-wallet-installed/public-retained/../installation.json"), [3; 32], issuer_key, instance),
        Err(WalletError::Permissions),
    ));

    let owner = [7; 32];
    let original = [8; 32];
    let history = [9; 32];
    let runtime = [10; 32];
    let base = |selection, owner, runtime| {
        digest(&admission_message(selection, owner, original, history, Some(runtime)))
    };
    let selection = digest(&serde_json::to_vec(&raw).unwrap());
    let reader = InitialReceiverBinding {
        selection_sha256: [11; 32],
        evidence_sha256: [12; 32],
    };
    let funding = [13; 32];
    let exact = operational_admission_message(base(selection, owner, runtime), reader, funding);
    let signature = issuer.sign(&exact);
    let verify = |selection, owner, runtime, reader| {
        issuer.verifying_key().verify_strict(
            &operational_admission_message(base(selection, owner, runtime), reader, funding),
            &signature,
        )
    };
    assert!(verify(selection, owner, runtime, reader).is_ok());
    assert!(verify([6; 32], owner, runtime, reader).is_err());
    assert!(verify(selection, [6; 32], runtime, reader).is_err());
    assert!(verify(selection, owner, [6; 32], reader).is_err());
    assert!(verify(selection, owner, runtime, InitialReceiverBinding {
        selection_sha256: [6; 32], ..reader
    }).is_err());
    assert!(verify(selection, owner, runtime, InitialReceiverBinding {
        evidence_sha256: [6; 32], ..reader
    }).is_err());
}

#[cfg(test)]
#[test]
fn initial_receiver_review_refuses_removed_or_substituted_records() {
    use rand_core::{OsRng, RngCore};

    let mut nonce = [0u8; 16];
    OsRng.try_fill_bytes(&mut nonce).unwrap();
    let admission = std::env::temp_dir().join(format!("cec-s18-receiver-{}", hex::encode(nonce)));
    crate::secret_store::create_private_dir(&admission).unwrap();
    let selection = admission.join(INITIAL_RECEIVER_DISCOVERY_FILE);
    let evidence = admission.join(INITIAL_RECEIVER_EVIDENCE_FILE);
    let binding = InitialReceiverBinding {
        selection_sha256: digest(b"selected receiver"),
        evidence_sha256: digest(b"selected evidence"),
    };
    setup::write_new(&selection, b"selected receiver").unwrap();
    setup::write_new(&evidence, b"selected evidence").unwrap();
    assert!(binding.check_current(&admission).is_ok());
    fs::write(&evidence, b"different evidence").unwrap();
    assert!(matches!(
        binding.check_current(&admission),
        Err(WalletError::RecoveryGuarded)
    ));
    fs::write(&evidence, b"selected evidence").unwrap();
    fs::write(&selection, b"different receiver").unwrap();
    assert!(matches!(
        binding.check_current(&admission),
        Err(WalletError::RecoveryGuarded)
    ));
    fs::remove_file(&selection).unwrap();
    assert!(binding.check_current(&admission).is_err());
    fs::remove_dir_all(admission).unwrap();
}
