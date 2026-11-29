//! Trusted installer inputs for the isolated Linux first-run setup owner.
//!
//! The ordinary wallet authenticates installed inputs and publishes its own
//! enrollment request. The separately installed provider owns admission and
//! service processes. Their private signing keys never enter the wallet.

use crate::{
    Result, WalletError,
    native_session::{NativeWallet, Session},
    pndr_owner_runtime::{
        ArchiveCodecSettings, PinnedFile, RecipientServiceSettings, ServiceSettings,
    },
    pndr_owner_setup::{self as setup, SetupEnvironment},
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::SelectedOwner,
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_core::{Id, pndr_wallet_w06_s10_binding as route};
use cec_wallet_catalog::BackendReference;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ORIGINAL_HEIGHT: u64 = 1;
const HISTORY_HEIGHT: u64 = 10;
const MAX_PUBLIC: usize = 262_144;
const ADMISSION_TAG: &[u8] = b"CEC-ISOLATED-SETUP-ADMISSION\x01";
const SCHEMA: &str = "cec-isolated-linux-setup-installation-v1";

/// The native password slot selected by the ordinary Linux installation.
pub const INSTALLED_PASSWORD_SLOT: [u8; 16] = *b"CECGUI-S13-PASS!";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    bootstrap_permit_sha256: String,
    history_manifest_sha256: String,
    history_tip_hash: String,
    history_helper: PinnedFile,
    admission_public_key: String,
    clock_seconds: u64,
}

pub struct InstalledSetup {
    installation: PathBuf,
    owner: PathBuf,
    run: PathBuf,
    engine: PathBuf,
    history: PathBuf,
    helper: PathBuf,
    history_manifest: Id,
    history_helper: Id,
    binding: route::Binding,
    genesis: Arc<ApplicationGenesis>,
    selection: Id,
    signer: VerifyingKey,
    clock_seconds: u64,
}

pub struct InstalledProtection<'a> {
    pub environment: SetupEnvironment<'a>,
    pub settings: ServiceSettings,
    pub history: PathBuf,
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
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

impl InstalledSetup {
    /// `expected_sha256` comes from the trusted native installer or launcher.
    /// Select exactly the bounded local worker route and its pinned public history.
    pub fn load(path: &Path, expected_sha256: Id) -> Result<Self> {
        let route = route::ROUTES[0];
        let run = PathBuf::from(route.root);
        let installation = run.join("desktop");
        let public = run.join("public-retained");
        if path != public.join("installation.json") {
            return Err(WalletError::Permissions);
        }
        setup::private_directory(&installation)?;
        crate::protected_worker::require_tmpfs(&run)?;
        let raw = setup::read(path, MAX_PUBLIC)?;
        if digest(&raw) != expected_sha256 {
            return Err(WalletError::Artifact);
        }
        let selected: Selection =
            serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if selected.schema != SCHEMA {
            return Err(WalletError::Artifact);
        }
        let signer = VerifyingKey::from_bytes(&id(&selected.admission_public_key)?)
            .map_err(|_| WalletError::Artifact)?;
        let authorization = setup::read(&public.join("pndr-local-authorization.json"), MAX_PUBLIC)?;
        if digest(&authorization) != id(&selected.bootstrap_permit_sha256)? {
            return Err(WalletError::Artifact);
        }
        let permit =
            cec_core::cj::parse(&authorization, MAX_PUBLIC).map_err(|_| WalletError::Artifact)?;
        let binding = route::verify(&permit["pndr_binding"]).map_err(|_| WalletError::Network)?;
        if permit["schema_version"] != route::AUTHORIZATION_SCHEMA
            || binding.owners[0].owner_root != Path::new(route.owner)
            || binding.owners[0].endpoint_root != run.join("p")
            || binding.owners[0].owner_key != signer.to_bytes()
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
            || replay.blocks().last().map(|block| block.block_hash)
                != Some(id(&selected.history_tip_hash)?)
            || !replay.ledger().committed_payments().is_empty()
            || selected.clock_seconds == 0
        {
            return Err(WalletError::History);
        }
        Ok(Self {
            installation,
            owner: Path::new(route.owner)
                .parent()
                .ok_or(WalletError::Permissions)?
                .to_path_buf(),
            run,
            engine,
            history,
            helper,
            history_manifest,
            history_helper,
            binding,
            genesis,
            selection: expected_sha256,
            signer,
            clock_seconds: selected.clock_seconds,
        })
    }

    pub fn installation_directory(&self) -> &Path {
        &self.installation
    }

    pub fn owner_directory(&self) -> &Path {
        &self.owner
    }

    pub fn selection_digest(&self) -> Id {
        self.selection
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
        if selected.directory() != self.binding.owners[0].owner_root
            || selected.public_owner()? == self.signer.to_bytes()
        {
            return Err(WalletError::Network);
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
        let staging = self.run.join("w/p");
        crate::protected_worker::require_tmpfs(&staging)?;
        wallet
            .authority
            .publish_session(session, || {
                selected.with_service_bootstrap(|original, backend, receive, change, owner| {
                    for (name, bytes) in [
                        ("original", original.as_slice()),
                        ("recovery-backend", backend.as_slice()),
                        ("receive-key.cipher", receive),
                        ("change-key.cipher", change),
                    ] {
                        write_exact(&staging.join(name), bytes)?;
                    }
                    let mut request = Vec::with_capacity(96);
                    request.extend(self.selection);
                    request.extend(owner);
                    request.extend(digest(original));
                    write_exact(&staging.join("setup-admission"), &request)
                })
            })
            .map_err(|_| WalletError::RecoveryGuarded)??;
        match fs::symlink_metadata(self.run.join("admission/history-trust")) {
            Ok(_) => self.existing_protection(wallet, session).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                wallet.selected(session)?;
                Ok(None)
            }
            Err(_) => Err(WalletError::Io),
        }
    }

    /// Cold reopen only reads and verifies the matching original provider
    /// admission. No staged request, bootstrap secret or warm process is read.
    pub fn existing_protection(
        &self,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<InstalledProtection<'_>> {
        let selected = self.selected(wallet, session)?;
        let endpoint = self.run.join("p");
        let admission = self.run.join("admission");
        let history = admission.join("history-trust");
        if !history.is_file() {
            return Err(WalletError::RecoveryGuarded);
        }
        let raw = setup::read(&history, MAX_PUBLIC)?;
        let signature: [u8; 64] = setup::read(&admission.join("signature"), 64)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let owner = selected.public_owner()?;
        let original = selected.original()?;
        let mut message = ADMISSION_TAG.to_vec();
        message.extend(self.selection);
        message.extend(owner);
        message.extend(digest(&original.0));
        message.extend(digest(&raw));
        self.signer
            .verify_strict(&message, &Signature::from_bytes(&signature))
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
        expected["pndr_binding"]["owners"][0]["owner_key_hex"] = Value::String(hex::encode(owner));
        if permit != expected || retained["binding"] != permit["pndr_binding"] {
            return Err(WalletError::Network);
        }
        let profile = NamProfileFiles::load(&self.run.join("public-retained/profile"))
            .map_err(|_| WalletError::Artifact)?;
        let genesis = ApplicationGenesis::load_dpos_s06_local(
            &self.helper,
            &self.engine,
            self.genesis.engine_sha256(),
            self.genesis.ledger().context().config,
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .map_err(|_| WalletError::History)?;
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
        let settings = ServiceSettings {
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
        };
        wallet.selected(session)?;
        Ok(InstalledProtection {
            environment: self.environment_for(Arc::new(genesis)),
            settings,
            history,
        })
    }
}
