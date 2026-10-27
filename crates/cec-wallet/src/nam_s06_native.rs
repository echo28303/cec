//! The current native owner journey. This adapter supplies private fixture
//! expectations and lifecycle scheduling, never a balance or finality verdict.
use crate::{
    pndr_api::{self as api, Command, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings},
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices},
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    runtime_client::{ClientError, RetainedCommand, RuntimeClient},
    runtime_ipc::ResponseStatus,
    wallet_store::WalletStore,
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
};
use cec_core::Id;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) type Check<T = ()> = Result<T, String>;
fn ck<T, E>(value: Result<T, E>, class: &str) -> Check<T> {
    value.map_err(|_| class.to_owned())
}
fn need(value: bool, class: &str) -> Check {
    if value {
        Ok(())
    } else {
        Err(class.to_owned())
    }
}
fn read(path: &Path, cap: usize) -> Check<Vec<u8>> {
    ck(setup::read(path, cap), "PRIVATE_READ").map(|v| v.to_vec())
}
fn save(path: &Path, value: &impl serde::Serialize) -> Check {
    let bytes = ck(serde_json::to_vec(value), "PRIVATE_ENCODING")?;
    if path.exists() {
        need(read(path, bytes.len())? == bytes, "RETAINED_RECORD_CHANGED")
    } else {
        ck(setup::write_new(path, &bytes), "PRIVATE_WRITE")
    }
}
fn hash(value: &str) -> Check<Id> {
    ck(ck(hex::decode(value), "HEX")?.try_into(), "HEX_LENGTH")
}
fn pin(path: &Path) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(Sha256::digest(ck(std::fs::read(path), "PIN_READ")?)),
    })
}
fn new_dir(path: &Path) -> Check {
    if path.exists() {
        ck(setup::private_directory(path), "PRIVATE_DIR")
    } else {
        ck(setup::new_directory(path), "CREATE_DIR")
    }
}
struct TestEnvironment {
    name: &'static str,
    previous: Option<std::ffi::OsString>,
}
impl TestEnvironment {
    fn set(name: &'static str, value: &Path) -> Self {
        let previous = std::env::var_os(name);
        // The supervisor selects this one ignored test with one test thread.
        unsafe {
            std::env::set_var(name, value);
        }
        Self { name, previous }
    }
}
impl Drop for TestEnvironment {
    fn drop(&mut self) {
        unsafe {
            if let Some(value) = &self.previous {
                std::env::set_var(self.name, value);
            } else {
                std::env::remove_var(self.name);
            }
        }
    }
}
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-01";
const FRESH_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-02";
const NAMES: [&str; 3] = ["p", "q", "r"];
fn selected_root() -> Check<PathBuf> {
    let root = std::env::var_os("CEC_NAM_S06_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(ROOT));
    need(
        root.as_os_str() == std::ffi::OsStr::new(ROOT)
            || root.as_os_str() == std::ffi::OsStr::new(FRESH_ROOT),
        "EXPLICIT_CANONICAL_NAM_S06_ROOT_REQUIRED",
    )?;
    ck(setup::private_directory(&root), "ROOT_PRIVATE")?;
    Ok(root)
}
pub(super) struct Owner {
    pub(super) wallet: WalletV2,
    pub(super) view: VerifiedIncremental,
    pub(super) root: PathBuf,
}
pub(super) struct Run {
    pub(super) root: PathBuf,
    pub(super) genesis: Arc<ApplicationGenesis>,
    pub(super) roles: Value,
    input: Value,
    manifest: Value,
    native: PathBuf,
    engine: PathBuf,
}
impl Run {
    fn load() -> Check<Self> {
        let root = selected_root()?;
        let input: Value = ck(
            serde_json::from_slice(&read(&root.join("runtime.json"), 65536)?),
            "RUNTIME_INPUT",
        )?;
        let native = PathBuf::from(
            input["native_directory"]
                .as_str()
                .ok_or("NATIVE_DIRECTORY_REQUIRED")?,
        );
        ck(
            setup::private_directory(&native),
            "NATIVE_DIRECTORY_CANONICAL_PRIVATE",
        )?;
        need(
            native.parent() == Some(root.as_path()),
            "NATIVE_DIRECTORY_SCOPE",
        )?;
        let manifest: Value = ck(
            serde_json::from_slice(&ck(
                std::fs::read(native.join("manifest.json")),
                "MANIFEST_READ",
            )?),
            "MANIFEST",
        )?;
        let roles = input["roles"].clone();
        let helper: PinnedFile = ck(
            serde_json::from_value(roles["helper"].clone()),
            "HELPER_ROLE",
        )?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "CURRENT_PROFILE",
        )?;
        let engine = native.join("engine-genesis.json");
        let genesis = ck(
            ApplicationGenesis::load_nam_local(
                &helper.path,
                &engine,
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("MANIFEST_ENGINE")?,
                )?,
                hash(
                    manifest["config_hash_hex"]
                        .as_str()
                        .ok_or("MANIFEST_CONFIG")?,
                )?,
                profile.artifacts(),
                profile.trust(),
                &read(&native.join("pndr-local-authorization.json"), 262144)?,
            ),
            "CURRENT_GENESIS",
        )?;
        need(
            genesis.ledger().descriptor().members().len() == 4
                && genesis.ledger().descriptor().roster().quorum() == 3,
            "SUPPORTED_NATIVE_TOPOLOGY",
        )?;
        Ok(Self {
            root,
            genesis: Arc::new(genesis),
            roles,
            input,
            manifest,
            native,
            engine,
        })
    }
    pub(super) fn role(&self, name: &str) -> Check<PinnedFile> {
        ck(
            serde_json::from_value(self.roles[name].clone()),
            "WORKER_ROLE",
        )
    }
    fn owner(&self, n: usize) -> PathBuf {
        self.root.join("w").join(NAMES[n])
    }
    fn endpoint(&self, n: usize) -> PathBuf {
        self.root.join(NAMES[n])
    }
    fn until(&self) -> Check<u64> {
        let origin = u64::from_be_bytes(
            read(&self.root.join("funding-origin"), 8)?
                .try_into()
                .map_err(|_| "FUNDING_ORIGIN")?,
        );
        origin
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS)
            .and_then(|n| n.checked_sub(1))
            .ok_or("FUNDING_HORIZON".into())
    }
    fn input_helper(&self) -> PathBuf {
        PathBuf::from(
            self.roles["helper"]["path"]
                .as_str()
                .expect("validated helper"),
        )
    }
    fn request(&self, n: usize) -> CreateWallet {
        CreateWallet {
            command_id: [n as u8 + 1; 16],
            directory: self.owner(n),
            transport: TransportMode::Off,
        }
    }
    fn create(&self) -> Check {
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        for n in 0..3 {
            let request = self.request(n);
            let result = ck(setup::create_wallet(&request, &env), "CREATE_WALLET")?;
            need(
                result.state == SetupState::AwaitingServiceProtection,
                "CREATE_REQUIRES_PROTECTION",
            )?;
        }
        save(
            &self.root.join("create-result.json"),
            &json!({"status":"PASS","owners":3,"authenticated_genesis":true}),
        )
    }
    fn card(&self, n: usize, change: bool) -> Check<(String, Vec<u8>)> {
        let raw = read(
            &self.owner(n).join(if change {
                "change-bundle"
            } else {
                "receive-bundle"
            }),
            16384,
        )?;
        need(raw.starts_with(b"PNDRS08B\x02"), "CURRENT_RECEIVING_FORMAT")?;
        Ok((hex::encode(&raw[11..43]), raw))
    }
    fn settings_value(&self, n: usize, change: bool, setup_mode: bool) -> Check<Value> {
        let owner = self.owner(n);
        let endpoint = self.endpoint(n);
        let recipient = (n + 1) % 3;
        let discovery_original = endpoint.join(if change {
            "sender-original"
        } else {
            "own-receive-original"
        });
        let mut settings = json!({"archive_codec":"s28_local_v1","current_local_plan":pin(&self.root.join("provider-setup-plan"))?,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"writer_context":pin(&endpoint.join("writer-context"))?,
            "original":pin(&owner.join("original"))?,"recovery_backend":pin(&owner.join("recovery-backend"))?,"clock":self.root.join("clock"),
            "recipient_key_cipher":pin(&self.owner(recipient).join("receive-key.cipher"))?,
            "sender_key_cipher":pin(&owner.join("change-key.cipher"))?,"discovery_original":pin(&discovery_original)?,
            "discovery_key_cipher":pin(&owner.join(if change{"change-key.cipher"}else{"receive-key.cipher"}))?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":self.until()?});
        if !setup_mode && !change {
            if let Some(current) = self
                .input
                .get("current_discovery")
                .filter(|value| !value.is_null())
            {
                let selected: PinnedFile = ck(
                    serde_json::from_value(current.clone()),
                    "CURRENT_DISCOVERY_PIN",
                )?;
                settings["current_discovery_worker"] =
                    ck(serde_json::to_value(selected), "CURRENT_DISCOVERY_SETTINGS")?;
            }
        }
        Ok(settings)
    }
    fn protect(&self) -> Check {
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        for n in 0..3 {
            let owner = self.owner(n);
            let source = crate::pndr_owner_restore::OriginalHistorySource {
                schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
                engine_genesis_sha256_hex: hex::encode(self.genesis.engine_sha256()),
                address: ck(
                    self.manifest["validators"][0]["api_address"]
                        .as_str()
                        .ok_or("API_ADDRESS")?
                        .parse(),
                    "API_ADDRESS",
                )?,
            };
            let history_trust = owner.join("history-trust");
            save(&history_trust, &source)?;
            let settings: ServiceSettings = ck(
                serde_json::from_value(self.settings_value(n, false, true)?),
                "SETUP_SETTINGS",
            )?;
            let protected = ck(
                setup::protect_wallet(&self.request(n), &env, settings, history_trust),
                "PROTECT_WALLET",
            )?;
            let kit_path = owner.join("original-kit");
            match protected.status().state {
                SetupState::SaveRecoveryKit => {
                    need(!kit_path.exists(), "ORIGINAL_KIT_EXPORT_ALREADY_EXISTS")?;
                    ck(
                        protected.save_recovery_kit(kit_path.clone()),
                        "SAVE_ORIGINAL_KIT",
                    )?;
                }
                SetupState::CheckSavedKit | SetupState::ReadyToReceive => (),
                _ => return Err("UNEXPECTED_PROTECTED_SETUP_STAGE".into()),
            }
            // Reselect and authenticate the actual retained kit at every stage;
            // readiness and the live challenge flag are required only afterward.
            ck(protected.check_saved_kit(kit_path), "CHECK_SAVED_KIT")?;
            need(
                protected.status().state == SetupState::ReadyToReceive
                    && protected.status().service_protection_verified,
                "ACTUAL_RECEIVING_READINESS",
            )?;
            let card = protected.recovery_card();
            save(
                &owner.join("recovery-card.json"),
                &json!({"original":hex::encode(card.original),"receive_root":hex::encode(card.receive_root),"change_root":hex::encode(card.change_root),"required_until":card.required_until,"transport":"off"}),
            )?;
        }
        save(
            &self.root.join("setup-result.json"),
            &json!({"status":"PASS","owners":3,"actual_two_copy_protection":true,"saved_kit_checked":true}),
        )
    }
    pub(super) fn config(&self, n: usize, target: u64, change: bool) -> Check<Value> {
        let owner = self.owner(n);
        let c = self.genesis.ledger().context();
        Ok(
            json!({"schema":"cec-pndr-owner-runtime-v2","owner_root":self.root,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),"socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,false)?.0,"own_change_root_hex":self.card(n,true)?.0,
            "engine_genesis":pin(&self.engine)?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,"history_blocks":self.root.join("history"),"public_pages":owner.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":self.settings_value(n,change,false)?,"release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][n]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":180,"seal_timeout_ms":30000,"history_target":target}),
        )
    }
    pub(super) fn services(&self, config: &Value) -> Check<PndrOwnerServices> {
        let s: ServiceSettings = ck(
            serde_json::from_value(config["services"].clone()),
            "SERVICE_SETTINGS",
        )?;
        ck(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    current_local_plan: s.current_local_plan,
                    receive_enrollment: s.receive_enrollment.path,
                    replacement_bootstrap: None,
                    archive_codec: s.archive_codec.into(),
                    owner_root: self.root.clone(),
                    original: s.original.path,
                    recovery_backend: s.recovery_backend.path,
                    endpoint_root: s.endpoint_root,
                    writer_context: s.writer_context.path,
                    clock: s.clock,
                    recipient_key_cipher: s.recipient_key_cipher.path,
                    sender_key_cipher: s.sender_key_cipher.path,
                    discovery_original: s.discovery_original.path,
                    discovery_key_cipher: s.discovery_key_cipher.path,
                    archive_worker: ck(s.archive_worker.worker(), "ARCHIVE_PIN")?,
                    archive_verifier: ck(s.archive_verifier.worker(), "VERIFIER_PIN")?,
                    envelope_worker: ck(s.envelope_worker.worker(), "ENVELOPE_PIN")?,
                    provider_worker: ck(s.provider_worker.worker(), "PROVIDER_PIN")?,
                    directory_floor: None,
                    current_discovery_worker: s
                        .current_discovery_worker
                        .as_ref()
                        .map(PinnedFile::worker)
                        .transpose()
                        .map_err(|_| "CURRENT_DISCOVERY_WORKER")?,
                    history_helper: ck(self.role("helper")?.worker(), "HELPER_PIN")?,
                    engine_genesis: self.engine.clone(),
                    history_blocks: self.root.join("history"),
                    public_pages: PathBuf::from(config["public_pages"].as_str().ok_or("PAGES")?),
                    required_until: s.required_until,
                },
                self.genesis.clone(),
            ),
            "SERVICES",
        )
    }
    pub(super) fn published(&self, n: usize, config: &Value) -> Check<Owner> {
        let services = self.services(config)?;
        let root = self.owner(n);
        let authority = ck(services.connect(), "PUBLICATION_AUTHORITY")?;
        ck(
            authority.check_retained_epoch(&root.join("keyring")),
            "RETAINED_EPOCH",
        )?;
        let identity: Id = read(&root.join("keyring/llwr-wallet-id"), 32)?
            .try_into()
            .map_err(|_| "WALLET_IDENTITY")?;
        let c = self.genesis.ledger().context();
        let indexed = root.join("wallet/indexed-objects-v2");
        let head = ck(
            OpenedJointHead::open_publication(
                &root.join("keyring"),
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    genesis: self.genesis.ledger().genesis_hash(),
                    profile: c.profile,
                },
                identity,
                authority,
            ),
            "PUBLISHED_HEAD",
        )?;
        let store = ck(WalletStore::open_joint(&indexed, head), "PUBLISHED_WALLET")?;
        let view = ck(
            VerifiedIncremental::restore(
                &self.genesis,
                ck(store.joint_head(), "JOINT_HEAD")?,
                &root.join("public-pages"),
            ),
            "PUBLISHED_VIEW",
        )?;
        Ok(Owner {
            wallet: WalletV2::from_store(store),
            view,
            root,
        })
    }
    fn actor<T>(
        &self,
        n: usize,
        target: u64,
        change: bool,
        label: &str,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        let config = self.config(n, target, change)?;
        save(&self.root.join(format!("{label}-config.json")), &config)?;
        let actor = ck(
            OwnerRuntimeHandle::start(ck(
                serde_json::from_value::<OwnerRuntimeConfig>(config),
                "ACTOR_CONFIG",
            )?),
            "ACTOR_START",
        )?;
        let clients = self.owner(n).join("client");
        new_dir(&clients)?;
        let result = (|| {
            let client = ck(
                RuntimeClient::open(&self.root.join(format!("owner-{n}.sock")), &clients),
                "CLIENT_OPEN",
            )?;
            action(&client, &actor)
        })();
        let report = ck(actor.stop(), "ACTOR_STOP")?;
        save(&self.root.join(format!("{label}-actor.json")), &report)?;
        result
    }
    fn contacts(&self) -> Check {
        for n in 0..3 {
            let contacts = {
                let config = self.config(n, 1, false)?;
                let mut state = self.published(n, &config)?;
                let now = ck(self.services(&config)?.trusted_now(), "CONTACT_CLOCK")?;
                let c = self.genesis.ledger().context();
                let mut contacts = Vec::new();
                for (owner, change) in [(n, false), (n, true), ((n + 1) % 3, false)] {
                    let (root_hex, raw) = self.card(owner, change)?;
                    let root = hash(&root_hex)?;
                    let context = ck(
                        cec_crypto::pndr_nd1::Context::new(
                            c.network,
                            c.config,
                            c.profile,
                            self.genesis.ledger().genesis_hash(),
                            cec_crypto::pndr_nd1::Purpose::Delivery,
                            if change { 2 } else { 1 },
                            1,
                        ),
                        "CONTACT_CONTEXT",
                    )?;
                    let policy = ck(
                        crate::pndr_send_contact::CheckedReceivingPolicy::verify(
                            &raw, root, &context, now,
                        ),
                        "CONTACT_CARD",
                    )?;
                    let trusted = ck(
                        state.wallet.store.pndr_workflow_contact(&root),
                        "CONTACT_RETAINED_TRUST",
                    )?
                    .is_some();
                    contacts.push((root_hex, raw, policy, trusted));
                }
                contacts
            }; // Release the authenticated preflight wallet writer before the actor.
            self.actor(n, 1, false, &format!("contacts-{n}"), |client, _| {
                for (ordinal, (root_hex, raw, policy, trusted)) in contacts.into_iter().enumerate() {
                    let began = Instant::now();
                    let end = began + Duration::from_secs(30);
                    let trace = |stage: &str, attempt: usize, result: &Result<Response, ClientError>| {
                        let class = match result {
                            Ok(_) => "observed".to_owned(),
                            Err(error) => error.to_string(),
                        };
                        eprintln!("NAM_S06_CONTACT owner={n} root_ordinal={ordinal} trusted={trusted} stage={stage} attempt={attempt} elapsed_ms={} class={class}", began.elapsed().as_millis());
                    };
                    // Retained trust is read only. A missing trust label gets
                    // exactly one explicit verification, even if its reply is lost.
                    let mut result = if trusted {
                        client.contact_payment(Command::Contact { root_hex: root_hex.clone() })
                    } else {
                        client.contact_payment(Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "enrolled current owner".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        })
                    };
                    trace(if trusted { "observe-first" } else { "verify-once" }, 1, &result);
                    let mut attempt = 1;
                    // This bounds result observation under the existing phase
                    // budget; each IPC and worker deadline remains unchanged.
                    while matches!(result, Err(ClientError::UnknownQueryOriginal)) && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())));
                        if Instant::now() >= end { break; }
                        attempt += 1;
                        result = client.contact_payment(Command::Contact { root_hex: root_hex.clone() });
                        trace(if trusted { "observe-first" } else { "observe-after-verify" }, attempt, &result);
                    }
                    let response = result.map_err(|error| format!("VERIFY_CONTACT_{error}"))?;
                    need(
                        response.valid_for(&Command::Contact {
                            root_hex: root_hex.clone(),
                        }),
                        "CONTACT_RESPONSE_ROOT",
                    )?;
                    let Response::Contact { contact } = response else {
                        return Err("CONTACT_RESPONSE".into());
                    };
                    need(
                        contact.label == "enrolled current owner"
                            && contact.bundle_id_hex == hex::encode(policy.bundle_id())
                            && contact.policy_commitment_hex
                                == hex::encode(policy.policy_commitment())
                            && contact.bundle_generation == policy.generation()
                            && contact.valid_until == policy.valid_until(),
                        "CONTACT_CURRENT_CARD",
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn pre_confirmation(&self) -> Check {
        for n in 0..3 {
            let config = self.config(n, 1, false)?;
            let mut owner = self.published(n, &config)?;
            let metadata = ck(owner.wallet.store.metadata(), "PRE_CONFIRMATION_METADATA")?;
            need(
                metadata.intent_count == 0
                    && metadata.operation_count == 0
                    && metadata.receipt_count == 0,
                "NO_RETAINED_FINANCIAL_INTENT_OR_SIGNATURE",
            )?;
            need(
                ck(
                    owner.wallet.store.pndr_send_commands(256),
                    "PRE_CONFIRMATION_SENDS",
                )?
                .is_empty()
                    && ck(
                        owner
                            .wallet
                            .store
                            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                        "PRE_CONFIRMATION_OPERATIONS",
                    )?
                    .is_empty(),
                "NO_RETAINED_FINANCIAL_COMMAND_OR_OUTBOX",
            )?;
            for note in ck(
                owner.wallet.store.nam_notes(None, 128),
                "PRE_CONFIRMATION_NOTES",
            )? {
                need(
                    ck(
                        owner.wallet.store.lock_data(&note.nullifier),
                        "PRE_CONFIRMATION_LOCK",
                    )?
                    .is_none(),
                    "NO_RETAINED_FINANCIAL_RESERVATION",
                )?;
            }
            let client = self.owner(n).join("client");
            for entry in ck(std::fs::read_dir(client), "PRE_CONFIRMATION_CLIENT")? {
                need(
                    ck(entry, "PRE_CONFIRMATION_CLIENT_ENTRY")?.file_name() == "context.json",
                    "NO_RETAINED_CLIENT_CONFIRMATION_OR_REQUEST",
                )?;
            }
        }
        Ok(())
    }
    fn original_alice_readback(&self) -> Check {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "ORIGINAL_APPROVAL",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?),
                "ORIGINAL_COMMAND_HEX",
            )?
            .try_into(),
            "ORIGINAL_COMMAND_LENGTH",
        )?;
        let token = hash(self.input["token_hex"].as_str().ok_or("TOKEN_ID")?)?;
        need(
            approval["asset"] == hex::encode(token)
                && approval["amount"] == "200"
                && approval["fee"] == "7",
            "EXACT_ORIGINAL_APPROVED_UNITS",
        )?;
        let mut owner = self.published(0, &self.config(0, 1, true)?)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "ORIGINAL_OPERATIONS",
        )?;
        need(
            operations.len() == 1 && operations[0].command == command,
            "ONLY_ORIGINAL_APPROVED_COMMAND",
        )?;
        let operation = &operations[0];
        let quote = &operation.quote;
        let c = self.genesis.ledger().context();
        let worker = self.role("contact")?;
        let mut contact = crate::pndr_contact_runtime::ContactRuntime {
            own_root: hash(&self.card(0, false)?.0)?,
            change_root: hash(&self.card(0, true)?.0)?,
            context: cec_crypto::pndr_contacts::RequestContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: self.genesis.ledger().genesis_hash(),
            },
            worker: ck(
                crate::pndr_send_contact::PinnedContactWorker::pin(
                    &worker.path,
                    hash(&worker.sha256_hex)?,
                ),
                "ORIGINAL_CONTACT_WORKER",
            )?,
        };
        let generation = owner.wallet.store.generation();
        let metadata_before = ck(
            serde_json::to_vec(ck(owner.wallet.store.metadata(), "ORIGINAL_METADATA")?),
            "ORIGINAL_METADATA_BYTES",
        )?;
        need(
            ck(
                contact.continue_operation(
                    &mut owner.wallet,
                    &owner.view,
                    approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?,
                ),
                "ORIGINAL_CONTINUATION_APPROVAL",
            )? == *operation,
            "CONTINUE_SELECTS_ONLY_ORIGINAL_APPROVAL",
        )?;
        need(
            matches!(
                contact.continue_operation(&mut owner.wallet, &owner.view, &"00".repeat(16)),
                Err(crate::WalletError::UnknownOperation)
            ),
            "MISSING_CONTINUATION_ID_REFUSED",
        )?;
        contact.context.network[0] ^= 1;
        need(
            matches!(
                contact.continue_operation(
                    &mut owner.wallet,
                    &owner.view,
                    approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?
                ),
                Err(crate::WalletError::Network)
            ),
            "CONTINUATION_WRONG_CONTEXT_REFUSED",
        )?;
        need(
            owner.wallet.store.generation() == generation
                && ck(
                    serde_json::to_vec(ck(
                        owner.wallet.store.metadata(),
                        "ORIGINAL_METADATA_AFTER",
                    )?),
                    "ORIGINAL_METADATA_AFTER_BYTES",
                )? == metadata_before,
            "CONTINUATION_READBACK_AND_REFUSALS_NO_WRITES",
        )?;
        need(
            quote.root_hex == self.card(1, false)?.0
                && quote.asset_hex == hex::encode(token)
                && quote.amount == 200
                && quote.fee == 7
                && quote.memo == "current native token journey"
                && quote.request_id.is_none()
                && quote.network_hex == hex::encode(c.network)
                && quote.config_hex == hex::encode(c.config)
                && quote.profile_hex == hex::encode(c.profile)
                && quote.genesis_hex == hex::encode(self.genesis.ledger().genesis_hash()),
            "ORIGINAL_APPROVAL_CONTEXT",
        )?;
        let native = operation.native_command;
        need(
            ck(
                owner.wallet.store.pndr_send_commands(256),
                "ORIGINAL_SEND_COMMANDS",
            )? == vec![native],
            "ONLY_ORIGINAL_RESERVED_SEND",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "ORIGINAL_SEND_REQUEST",
        )?
        .ok_or("ORIGINAL_SEND_REQUEST_ABSENT")?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "ORIGINAL_RESERVED_INTENT",
        )?;
        let mut changes = request.changes.clone();
        changes.sort();
        let mut expected_changes = vec![([0; 32], 993), (token, 500)];
        expected_changes.sort();
        need(
            request.command == native
                && request.local_command != [0; 16]
                && request.asset == token
                && request.amount == 200
                && request.fee == 7
                && request.memo == quote.memo.as_bytes()
                && changes == expected_changes
                && intent.id == native
                && intent.original.is_none()
                && intent.amount == 200,
            "EXACT_ORIGINAL_RESERVATION_AND_CHANGES",
        )?;
        need(
            matches!(
                ck(
                    owner.wallet.store.intent_state(&native),
                    "ORIGINAL_INTENT_STATE"
                )?,
                Some(crate::wallet_store::IntentState::Prepared)
            ) && !ck(
                owner.wallet.store.pndr_workflow_proof_dispatched(&native),
                "ORIGINAL_PROOF_HISTORY",
            )? && ck(owner.wallet.store.pndr_outbox(&native), "ORIGINAL_OUTBOX")?.is_none()
                && ck(owner.wallet.store.pndr_frames(&native), "ORIGINAL_FRAMES")?.is_none(),
            "ORIGINAL_PROOF_AND_CANDIDATE_NEVER_DISPATCHED",
        )?;
        let metadata = ck(owner.wallet.store.metadata(), "ORIGINAL_METADATA")?;
        need(
            metadata.intent_count == 1
                && metadata.operation_count == 0
                && metadata.receipt_count == 0,
            "ORIGINAL_ONLY_UNSIGNED_RESERVATION",
        )?;
        let mut scope = Vec::new();
        for note in ck(owner.wallet.store.nam_notes(None, 128), "ORIGINAL_NOTES")? {
            let lock = ck(
                owner.wallet.store.lock_data(&note.nullifier),
                "ORIGINAL_INPUT_LOCK",
            )?;
            if intent.inputs.contains(&note.nullifier) {
                let lock = lock.ok_or("ORIGINAL_RESERVATION_UNLOCKED")?;
                let opening = ck(note.opening(), "ORIGINAL_INPUT_OPENING")?;
                need(
                    lock.original == native
                        && lock.current_child.is_none()
                        && ((opening.asset == token && opening.amount == 700)
                            || (opening.asset == [0; 32] && opening.amount == 1000)),
                    "EXACT_ORIGINAL_LOCKED_INPUT",
                )?;
                scope.push(json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),
                                  "asset":hex::encode(opening.asset),"amount":opening.amount.to_string()}));
            } else {
                need(lock.is_none(), "NO_OTHER_FINANCIAL_LOCK")?;
            }
        }
        need(
            intent.inputs.len() == 2 && scope.len() == 2,
            "EXACT_ORIGINAL_RESERVED_SCOPE",
        )?;
        save(
            &self.root.join("original-alice-readback.json"),
            &json!({
                "command":approval["command"],"client_request_sha256":approval["request_sha256"],
                "native_command":hex::encode(native),"amount":"200","fee":"7","asset":hex::encode(token),
                "approved_quote_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(quote),"ORIGINAL_QUOTE_BYTES")?)),
                "request_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&request),"ORIGINAL_REQUEST_BYTES")?)),
                "reservation_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&intent),"ORIGINAL_INTENT_BYTES")?)),
                "locked_scope":scope,"proof_dispatched":false,"candidate_present":false,"frame_count":0
            ,"readonly_continuation_identity_and_context_refusals":true
            }),
        )
    }
    fn inspect_original_alice(&self, inspection_path: &Path) -> Check {
        need(
            inspection_path == self.root.join("original-alice-inspection-01.json")
                || inspection_path == self.root.join("original-alice-inspection-02.json"),
            "EXPLICIT_BOUNDED_ORIGINAL_INSPECTION_PATH_REQUIRED",
        )?;
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "INSPECT_ORIGINAL_APPROVAL",
        )?;
        let before: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("original-alice-readback.json"),
                65536,
            )?),
            "INSPECT_ORIGINAL_RESERVATION_BASELINE",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?),
                "ORIGINAL_COMMAND_HEX",
            )?
            .try_into(),
            "ORIGINAL_COMMAND_LENGTH",
        )?;
        need(
            before["command"] == approval["command"]
                && before["client_request_sha256"] == approval["request_sha256"],
            "INSPECT_EXACT_ORIGINAL_APPROVAL",
        )?;
        let mut owner = self.published(0, &self.config(0, 1, true)?)?;
        let generation = owner.wallet.store.generation();
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "INSPECT_ORIGINAL_OPERATION",
        )?
        .ok_or("INSPECT_ORIGINAL_OPERATION_ABSENT")?;
        let native = operation.native_command;
        need(
            before["native_command"] == hex::encode(native),
            "INSPECT_ORIGINAL_NATIVE_COMMAND",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "INSPECT_ORIGINAL_REQUEST",
        )?
        .ok_or("INSPECT_ORIGINAL_REQUEST_ABSENT")?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "INSPECT_ORIGINAL_INTENT",
        )?;
        let digest = |bytes: Vec<u8>| hex::encode(Sha256::digest(bytes));
        need(
            before["approved_quote_sha256"]
                == digest(ck(
                    serde_json::to_vec(&operation.quote),
                    "INSPECT_QUOTE_BYTES",
                )?)
                && before["request_sha256"]
                    == digest(ck(serde_json::to_vec(&request), "INSPECT_REQUEST_BYTES")?)
                && before["reservation_sha256"]
                    == digest(ck(serde_json::to_vec(&intent), "INSPECT_INTENT_BYTES")?),
            "INSPECT_IMMUTABLE_APPROVAL_AND_RESERVED_SCOPE",
        )?;
        let proof_dispatched = ck(
            owner.wallet.store.pndr_workflow_proof_dispatched(&native),
            "INSPECT_PROOF_HISTORY",
        )?;
        let intent_state = ck(
            owner.wallet.store.intent_state(&native),
            "INSPECT_INTENT_STATE",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "INSPECT_VALIDATED_OUTBOX",
        )?;
        let mut frames = Vec::new();
        let mut frame_count = 0;
        for index in 0..request.changes.len() + 1 {
            let frame = ck(
                owner.wallet.store.pndr_frame(
                    &native,
                    index,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                ),
                "INSPECT_RETAINED_FRAME",
            )?;
            if frame.is_some() {
                frame_count += 1;
            }
            frames.push(json!({"index":index,"present":frame.is_some(),
                "sha256":frame.as_ref().map(|raw|hex::encode(Sha256::digest(raw))),
                "length":frame.as_ref().map(Vec::len),"grammar_valid":frame.is_some()}));
        }
        let mut input_locks = Vec::new();
        let mut locked_inputs = 0;
        for nf in &intent.inputs {
            let lock = ck(owner.wallet.store.lock_data(nf), "INSPECT_ORIGINAL_LOCK")?;
            if let Some(lock) = &lock {
                need(
                    lock.current_child.is_none()
                        && (lock.original == native
                            || outbox.as_ref().is_some_and(|row| lock.original == row.tx)),
                    "INSPECT_LOCK_BOUND_TO_ORIGINAL_ONLY",
                )?;
                locked_inputs += 1;
            }
            input_locks.push(json!({"nullifier":hex::encode(nf),"locked":lock.is_some(),
                 "lock_original":lock.map(|value|hex::encode(value.original))}));
        }
        let candidate = if let Some(row) = &outbox {
            let parsed = ck(
                cec_nam::operation::Candidate::decode(&row.bytes),
                "INSPECT_CANDIDATE",
            )?;
            need(
                parsed.body.context == *self.genesis.ledger().descriptor().nam_context(),
                "INSPECT_NATIVE_CANDIDATE_CONTEXT",
            )?;
            let outputs = row.outputs.iter().enumerate().map(|(index, output)| json!({
                "index":index,"role":output.role,"payload_sha256":hex::encode(Sha256::digest(&output.payload)),
                "payload_length":output.payload.len(),"retained_request_and_key_guard_valid":true
            })).collect::<Vec<_>>();
            Some(
                json!({"transaction":hex::encode(row.tx),"sha256":hex::encode(Sha256::digest(&row.bytes)),
                 "length":row.bytes.len(),"all_output_bindings_valid":true,"outputs":outputs,
                 "local_state":ck(owner.wallet.store.state_data(&row.tx), "INSPECT_LOCAL_CANDIDATE_STATE")?}),
            )
        } else {
            None
        };
        let stage = if outbox.is_none() {
            if proof_dispatched {
                "uncertain_proof_dispatched_without_retained_candidate"
            } else {
                "unsigned_reservation"
            }
        } else if frame_count == 0 {
            "retained_candidate_waiting_seal"
        } else if frame_count < request.changes.len() + 1 {
            "retained_candidate_partial_frames"
        } else {
            "retained_candidate_all_frames"
        };
        let initial_protection = ck(
            owner.wallet.store.pndr_workflow_initial_protection(&native),
            "INSPECT_INITIAL_PROTECTION",
        )?;
        let metadata = ck(owner.wallet.store.metadata(), "INSPECT_FINANCIAL_COUNTS")?;
        let counts = json!({"intent":metadata.intent_count,"operation":metadata.operation_count,"receipt":metadata.receipt_count});
        need(
            owner.wallet.store.generation() == generation,
            "INSPECTION_NO_PRIVATE_WRITES",
        )?;
        let hard_stop = proof_dispatched && outbox.is_none();
        save(
            inspection_path,
            &json!({
                "schema":"cec-nam-s06-original-alice-inspection-v1","command":approval["command"],
                "client_request_sha256":approval["request_sha256"],"native_command":hex::encode(native),
                "approved_quote_sha256":before["approved_quote_sha256"],"request_sha256":before["request_sha256"],
                "reservation_sha256":before["reservation_sha256"],"generation":generation,"counts":counts,
                "intent_state":intent_state,"proof_dispatched":proof_dispatched,"candidate":candidate,
                "frames":frames,"frame_count":frame_count,"expected_frame_count":request.changes.len()+1,
                "initial_protection":initial_protection,"inputs":input_locks,"locked_input_count":locked_inputs,
                "reserved_input_count":intent.inputs.len(),"retained_stage":stage,
                "hard_stop_no_reproof":proof_dispatched && outbox.is_none(),"inspection_only":true,
                "execution_authorized":false
            }),
        )?;
        need(
            !hard_stop,
            "ORIGINAL_PROOF_DISPATCHED_WITHOUT_RETAINED_CANDIDATE_NO_REPROOF",
        )
    }
    fn original_candidate_pin(&self) -> Check<Value> {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "CANDIDATE_APPROVAL",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?),
                "ORIGINAL_COMMAND_HEX",
            )?
            .try_into(),
            "ORIGINAL_COMMAND_LENGTH",
        )?;
        let mut owner = self.published(0, &self.config(0, 1, true)?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "PIN_ORIGINAL_OPERATION",
        )?
        .ok_or("PIN_ORIGINAL_OPERATION_ABSENT")?;
        let native = operation.native_command;
        need(
            ck(
                owner.wallet.store.pndr_workflow_proof_dispatched(&native),
                "PIN_SIGNING_HISTORY",
            )?,
            "RETAINED_CANDIDATE_REQUIRES_PRIVATE_SIGNING_HISTORY",
        )?;
        let row = ck(
            owner.wallet.store.pndr_outbox(&native),
            "PIN_AUTHENTICATED_OUTBOX",
        )?
        .ok_or("NO_RETAINED_CANDIDATE_NO_REPROOF")?;
        let parsed = ck(
            cec_nam::operation::Candidate::decode(&row.bytes),
            "PIN_CANDIDATE",
        )?;
        need(
            parsed.body.context == *self.genesis.ledger().descriptor().nam_context(),
            "PIN_CANDIDATE_CONTEXT",
        )?;
        let request = ck(owner.wallet.store.pndr_send_request(&native), "PIN_REQUEST")?
            .ok_or("PIN_REQUEST_ABSENT")?;
        let intent = ck(owner.wallet.store.intent_data(&native), "PIN_RESERVATION")?;
        for nf in &intent.inputs {
            let lock = ck(owner.wallet.store.lock_data(nf), "PIN_INPUT_LOCK")?
                .ok_or("PIN_ORIGINAL_INPUT_UNLOCKED")?;
            need(
                lock.original == row.tx && lock.current_child.is_none(),
                "PIN_ORIGINAL_INPUT_LOCK_ASSOCIATION",
            )?;
        }
        let mut frames = Vec::new();
        for index in 0..row.outputs.len() {
            frames.push(
                ck(
                    owner.wallet.store.pndr_frame(
                        &native,
                        index,
                        cec_crypto::pndr_nd1::Purpose::Delivery,
                    ),
                    "PIN_FRAME",
                )?
                .map(|raw| hex::encode(Sha256::digest(&raw))),
            );
        }
        let initial_protection = ck(
            owner.wallet.store.pndr_workflow_initial_protection(&native),
            "PIN_CURRENT_INITIAL_PROTECTION",
        )?;
        Ok(
            json!({"command":approval["command"],"client_request_sha256":approval["request_sha256"],
            "native_command":hex::encode(native),"transaction":hex::encode(row.tx),
            "candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),
            "approved_quote_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&operation.quote),"PIN_QUOTE_BYTES")?)),
            "request_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&request),"PIN_REQUEST_BYTES")?)),
            "reservation_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&intent),"PIN_INTENT_BYTES")?)),
            "outputs":row.outputs.iter().enumerate().map(|(index,output)|json!({"index":index,"role":output.role,
                "payload_sha256":hex::encode(Sha256::digest(&output.payload)),"payload_length":output.payload.len(),
                "retained_request_and_key_guard_valid":true})).collect::<Vec<_>>(),"frames":frames,
                "initial_protection":initial_protection}),
        )
    }
    fn observe_original_submission(
        &self,
        client: &RuntimeClient,
        actor: &OwnerRuntimeHandle,
        retained: &RetainedCommand,
        approval: &Value,
        window: Duration,
    ) -> Check {
        let command = approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?;
        let asset = approval["asset"].as_str().ok_or("ORIGINAL_ASSET")?;
        let end = Instant::now() + window;
        loop {
            need(
                !actor.is_finished() && Instant::now() < end,
                "ORIGINAL_SEND_OBSERVATION_DEADLINE",
            )?;
            if let Ok(response) = client.query_original(retained) {
                if let Some(Response::Operation { operation }) = response.contact_payment {
                    need(
                        operation.command_id.as_deref() == Some(command)
                            && operation.asset_hex == asset
                            && operation.amount == 200
                            && operation.fee == Some(7),
                        "ORIGINAL_CONTINUED_ASSOCIATION",
                    )?;
                    if let Some(tx) = operation.transaction_id_hex {
                        let address = ck(
                            self.manifest["validators"][0]["api_address"]
                                .as_str()
                                .ok_or("API_ADDRESS")?
                                .parse(),
                            "API_ADDRESS",
                        )?;
                        if let Ok(reply) = cec_api::http::post_blocking(
                            address,
                            &cec_api::Request::GetPaymentStatus {
                                tx_id_hex: tx.clone(),
                            },
                            65536,
                            Duration::from_secs(3),
                        ) {
                            if reply
                                .into_result()
                                .is_ok_and(|data| data["status"] == "CHECKPOINTED")
                            {
                                save(
                                    &self.root.join("submitted-0.json"),
                                    &json!({"command":command,"transaction":tx,
                                     "scope":"node_hint_only_authenticated_import_follows"}),
                                )?;
                                return Ok(());
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    fn resume_original_alice_candidate(&self, target: u64, ordinal: u8) -> Check {
        need(
            matches!(ordinal, 1 | 2 | 3),
            "EXPLICIT_BOUNDED_CANDIDATE_CONTINUATION_REQUIRED",
        )?;
        let suffix = match ordinal {
            1 => "",
            2 => "-02",
            3 => "-03",
            _ => unreachable!(),
        };
        let selection: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!(
                    "original-alice-candidate-continuation-selection{suffix}.json"
                )),
                65536,
            )?),
            "EXPLICIT_CANDIDATE_CONTINUATION_SELECTION",
        )?;
        let inspection_path = PathBuf::from(
            selection["inspection_path"]
                .as_str()
                .ok_or("MANDATORY_CANDIDATE_INSPECTION_PATH")?,
        );
        need(
            inspection_path
                == self.root.join(format!(
                    "original-alice-inspection-{:02}.json",
                    if ordinal == 3 { 2 } else { ordinal }
                )),
            "EXACT_SELECTED_CANDIDATE_INSPECTION_PATH",
        )?;
        let inspected: Value = ck(
            serde_json::from_slice(&read(&inspection_path, 65536)?),
            "CANDIDATE_INSPECTION",
        )?;
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "ORIGINAL_APPROVAL",
        )?;
        let pin = self.original_candidate_pin()?;
        let frame_pins = inspected["frames"]
            .as_array()
            .ok_or("INSPECTED_FRAMES")?
            .iter()
            .map(|frame| frame["sha256"].clone())
            .collect::<Vec<_>>();
        need(
            selection["schema"] == "cec-nam-s06-original-alice-candidate-continuation-selection-v1"
                && selection["execution_authorized"] == true
                && selection["inspection_sha256"]
                    == hex::encode(Sha256::digest(read(&inspection_path, 65536)?))
                && selection["runtime_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("runtime.json"),
                        65536,
                    )?))
                && selection["original_operation_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("operation-0.json"),
                        65536,
                    )?))
                && selection["command"] == pin["command"]
                && selection["candidate_sha256"] == pin["candidate_sha256"]
                && selection["transaction"] == pin["transaction"]
                && inspected["proof_dispatched"] == true
                && inspected["hard_stop_no_reproof"] == false
                && (ordinal == 3 || inspected["initial_protection"] == false)
                && inspected["command"] == pin["command"]
                && inspected["client_request_sha256"] == pin["client_request_sha256"]
                && inspected["candidate"]["sha256"] == pin["candidate_sha256"]
                && inspected["candidate"]["transaction"] == pin["transaction"]
                && inspected["candidate"]["outputs"] == pin["outputs"]
                && inspected["approved_quote_sha256"] == pin["approved_quote_sha256"]
                && inspected["request_sha256"] == pin["request_sha256"]
                && inspected["reservation_sha256"] == pin["reservation_sha256"]
                && pin["frames"] == json!(&frame_pins),
            "EXACT_AUTHENTICATED_EXISTING_CANDIDATE_SELECTION_REQUIRED",
        )?;
        if ordinal >= 2 {
            need(
                selection["continuation_mode"] == "retained_frames_protection_only"
                    && inspected["frame_count"] == 3
                    && inspected["expected_frame_count"] == 3
                    && frame_pins.len() == 3
                    && frame_pins.iter().all(|frame| frame.as_str().is_some()),
                "PROTECTION_ONLY_REQUIRES_ALL_ORIGINAL_FRAMES_NO_SEAL",
            )?;
        }
        let attempt = self.root.join(format!(
            "original-alice-candidate-continue-attempt{suffix}.json"
        ));
        let label = format!("send-0-candidate-continuation-{ordinal:02}");
        let refusal = self.root.join("protection-later-change-refusal.json");
        need(
            !attempt.exists()
                && !self.root.join(format!("{label}-actor.json")).exists()
                && !self.root.join(format!("{label}-config.json")).exists()
                && (ordinal == 3 || !refusal.exists())
                && !self.root.join("submitted-0.json").exists(),
            "EXPLICIT_EXISTING_CANDIDATE_CONTINUATION_UNATTEMPTED",
        )?;
        let reused_refusal = if ordinal == 3 {
            let bytes = read(&refusal, 65536)?;
            let evidence: Value = ck(
                serde_json::from_slice(&bytes),
                "RETAINED_LATER_CHANGE_REFUSAL",
            )?;
            need(
                evidence["command"] == pin["native_command"]
                    && evidence["candidate"] == pin["candidate_sha256"]
                    && evidence["withheld_digest"] == pin["frames"][2]
                    && evidence["sender_note_count"] == 2
                    && evidence["escape_attempted"] == false
                    && evidence["original_upload_retained"] == true
                    && evidence["refusal"] == "Incomplete",
                "REUSE_ONLY_ORIGINAL_PROVEN_LATER_CHANGE_REFUSAL",
            )?;
            Some(bytes)
        } else {
            None
        };
        save(
            &self
                .root
                .join(format!("original-alice-candidate-before{suffix}.json")),
            &pin,
        )?;
        let withhold = if ordinal == 3 {
            None
        } else {
            Some(TestEnvironment::set(
                "CEC_NAM_S06_WITHHOLD_LATER_CHANGE",
                &refusal,
            ))
        };
        self.actor(0,target,true,&label,|client,actor|{
            let retained=ck(client.load(approval["local_request_id"].as_str().ok_or("ORIGINAL_REQUEST_ID")?),"LOAD_ORIGINAL_APPROVAL")?;
            let command=approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?;
            need(retained.command_id()==Some(command)&&retained.request_sha256_hex()==approval["request_sha256"].as_str().ok_or("ORIGINAL_APPROVAL_HASH")?,"EXACT_ORIGINAL_APPROVAL")?;
            let end=Instant::now()+Duration::from_secs(30);
            loop {
                need(!actor.is_finished()&&Instant::now()<end,"EXISTING_CANDIDATE_QUERY_DEADLINE")?;
                match client.query_original(&retained) {
                    Ok(reply) if reply.status==ResponseStatus::Observed=>{
                        let Some(Response::Operation{operation})=reply.contact_payment else{return Err("ORIGINAL_QUERY_OPERATION_REQUIRED".into());};
                        need(operation.command_id.as_deref()==Some(command)&&operation.root_hex==self.card(1,false)?.0
                             &&operation.asset_hex==approval["asset"].as_str().ok_or("ORIGINAL_ASSET")?
                             &&operation.amount==200&&operation.fee==Some(7)&&operation.request_id.is_none()
                             &&operation.transaction_id_hex.as_deref()==pin["transaction"].as_str()
                             &&operation.financial==api::FinancialState::OutcomeUncertain,"QUERY_EXACT_EXISTING_CANDIDATE")?;
                        break;
                    }
                    Ok(reply) if reply.status==ResponseStatus::Unknown=>(),
                    Err(ClientError::UnknownQueryOriginal)=>(),
                    Ok(_)=>return Err("EXISTING_CANDIDATE_QUERY_REFUSED".into()),
                    Err(error)=>return Err(format!("EXISTING_CANDIDATE_QUERY_{error}")),
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            save(&attempt,&json!({"command":command,"client_request_sha256":retained.request_sha256_hex(),
                "transaction":pin["transaction"],"candidate_sha256":pin["candidate_sha256"],
                "inspection_sha256":selection["inspection_sha256"],"continuation_mode":selection["continuation_mode"],
                "ordinal":ordinal,"authority":"continue_existing_candidate_once_no_reproof"}))?;
            match client.continue_original_contact_payment(&retained) {
                Ok(reply)=>need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown),"EXISTING_CANDIDATE_CONTINUE_STATUS")?,
                Err(ClientError::UnknownQueryOriginal)=>(),
                Err(error)=>return Err(format!("EXISTING_CANDIDATE_CONTINUE_{error}")),
            }
            self.observe_original_submission(client,actor,&retained,&approval,Duration::from_secs(900))
        })?;
        drop(withhold);
        if let Some(bytes) = reused_refusal {
            need(
                read(&refusal, 65536)? == bytes,
                "RETAINED_LATER_CHANGE_REFUSAL_BYTES_IMMUTABLE",
            )?;
        }
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{label}-actor.json")),
                65536,
            )?),
            "CANDIDATE_CONTINUATION_REPORT",
        )?;
        need(
            report["proof_jobs_started"] == 0,
            "EXISTING_CANDIDATE_MUST_NOT_REPROVE",
        )?;
        let after = self.original_candidate_pin()?;
        for key in [
            "command",
            "client_request_sha256",
            "native_command",
            "transaction",
            "candidate_sha256",
            "outputs",
            "approved_quote_sha256",
            "request_sha256",
            "reservation_sha256",
        ] {
            need(
                after[key] == pin[key],
                "EXISTING_CANDIDATE_BYTES_AND_OUTPUTS_IMMUTABLE",
            )?;
        }
        for (index, frame) in pin["frames"]
            .as_array()
            .ok_or("ORIGINAL_FRAME_PINS")?
            .iter()
            .enumerate()
        {
            if !frame.is_null() {
                need(
                    after["frames"][index] == *frame,
                    "PREEXISTING_FRAME_BYTES_IMMUTABLE",
                )?;
            }
        }
        save(
            &self
                .root
                .join(format!("original-alice-candidate-after{suffix}.json")),
            &after,
        )?;
        self.after_send(0, target)
    }
    fn resume_original_alice(&self, target: u64) -> Check {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "ORIGINAL_APPROVAL",
        )?;
        let readback: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("original-alice-readback.json"),
                65536,
            )?),
            "AUTHENTICATED_ORIGINAL_READBACK",
        )?;
        need(
            readback["command"] == approval["command"]
                && readback["client_request_sha256"] == approval["request_sha256"]
                && readback["proof_dispatched"] == false
                && readback["candidate_present"] == false,
            "ORIGINAL_READBACK_ASSOCIATION",
        )?;
        let attempt_path = self.root.join("original-alice-continue-attempt.json");
        let label = "send-0-original-continuation-01";
        let refusal_path = self.root.join("protection-later-change-refusal.json");
        need(
            !attempt_path.exists()
                && !self.root.join(format!("{label}-actor.json")).exists()
                && !self.root.join(format!("{label}-config.json")).exists()
                && !self.root.join("submitted-0.json").exists()
                && !refusal_path.exists(),
            "ORIGINAL_CONTINUATION_REQUIRES_EXPLICIT_UNATTEMPTED_STAGE",
        )?;
        let withhold = TestEnvironment::set("CEC_NAM_S06_WITHHOLD_LATER_CHANGE", &refusal_path);
        self.actor(0, target, true, label, |client, actor| {
            let retained = ck(client.load(approval["local_request_id"].as_str().ok_or("ORIGINAL_REQUEST_ID")?),
                              "LOAD_ORIGINAL_APPROVAL")?;
            let command = approval["command"].as_str().ok_or("ORIGINAL_COMMAND")?;
            let asset = approval["asset"].as_str().ok_or("ORIGINAL_ASSET")?;
            need(retained.command_id() == Some(command)
                 && retained.request_sha256_hex() == approval["request_sha256"].as_str().ok_or("ORIGINAL_APPROVAL_HASH")?,
                 "EXACT_ORIGINAL_RETAINED_APPROVAL")?;
            let query_end = Instant::now() + Duration::from_secs(30);
            loop {
                need(!actor.is_finished() && Instant::now() < query_end, "ORIGINAL_QUERY_BEFORE_CONTINUE")?;
                match client.query_original(&retained) {
                    Ok(response) if response.status == ResponseStatus::Observed => {
                        let Some(Response::Operation { operation }) = response.contact_payment else {
                            return Err("ORIGINAL_QUERY_OPERATION_REQUIRED".into());
                        };
                        need(operation.command_id.as_deref() == Some(command)
                             && operation.root_hex == self.card(1, false)?.0 && operation.asset_hex == asset
                             && operation.amount == 200 && operation.fee == Some(7)
                             && operation.request_id.is_none() && operation.transaction_id_hex.is_none()
                             && operation.financial == api::FinancialState::Preparing,
                             "ORIGINAL_QUERY_EXACT_PREPROOF_RESERVATION")?;
                        break;
                    }
                    Ok(response) if response.status == ResponseStatus::Unknown => (),
                    Ok(_) => return Err("ORIGINAL_QUERY_REFUSED".into()),
                    Err(ClientError::UnknownQueryOriginal) => (),
                    Err(error) => return Err(format!("ORIGINAL_QUERY_{error}")),
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            save(&attempt_path, &json!({"command":command,"client_request_sha256":retained.request_sha256_hex(),
                 "readback_sha256":hex::encode(Sha256::digest(read(&self.root.join("original-alice-readback.json"),65536)?)),
                 "authority":"continue_original_accepted_reservation_once"}))?;
            match client.continue_original_contact_payment(&retained) {
                Ok(response) => need(matches!(response.status, ResponseStatus::Accepted | ResponseStatus::Observed
                                             | ResponseStatus::Deferred | ResponseStatus::Unknown),
                                     "ORIGINAL_CONTINUE_STATUS")?,
                Err(ClientError::UnknownQueryOriginal) => (),
                Err(error) => return Err(format!("ORIGINAL_CONTINUE_{error}")),
            }
            self.observe_original_submission(client,actor,&retained,&approval,Duration::from_secs(900))
        })?;
        drop(withhold);
        self.after_send(0, target)
    }
    fn bob_retained_pin(&self, target: u64) -> Check<Value> {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-1.json"), 65536)?),
            "BOB_ORIGINAL_APPROVAL",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(approval["command"].as_str().ok_or("BOB_COMMAND")?),
                "BOB_COMMAND_HEX",
            )?
            .try_into(),
            "BOB_COMMAND_LENGTH",
        )?;
        let token = hash(self.input["token_hex"].as_str().ok_or("TOKEN_ID")?)?;
        need(
            approval["asset"] == hex::encode(token)
                && approval["amount"] == "100"
                && approval["fee"] == "0",
            "BOB_APPROVED_ORIGINAL_TERMS",
        )?;
        let received: Value = ck(
            serde_json::from_slice(&read(&self.root.join("bob-receive-snapshot.json"), 65536)?),
            "BOB_ACTUAL_RECEIVED_SNAPSHOT",
        )?;
        let first: Value = ck(
            serde_json::from_slice(&read(&self.root.join("submitted-0.json"), 65536)?),
            "BOB_RECEIVED_ORIGIN",
        )?;
        let received_note = received["notes"]
            .as_array()
            .ok_or("BOB_RECEIVED_NOTES")?
            .iter()
            .find(|note| {
                note["asset"] == hex::encode(token)
                    && note["amount"] == "200"
                    && note["internal"] == false
            })
            .ok_or("BOB_ORIGINAL_RECEIVED_NOTE")?;
        let nf = hash(
            received_note["nullifier"]
                .as_str()
                .ok_or("BOB_RECEIVED_NULLIFIER")?,
        )?;
        need(
            received["height"] == target
                && received_note["position"] == 8
                && received_note["origin"] == first["transaction"]
                && received_note["index"] == 0,
            "BOB_ACTUAL_FIRST_PAYMENT_NOTE",
        )?;
        let mut owner = self.published(1, &self.config(1, target, true)?)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "BOB_ORIGINAL_OPERATIONS",
        )?;
        need(
            operations.len() == 1 && operations[0].command == command,
            "BOB_ONLY_ORIGINAL_APPROVED_COMMAND",
        )?;
        let operation = &operations[0];
        let native = operation.native_command;
        let quote = &operation.quote;
        let c = self.genesis.ledger().context();
        need(
            quote.root_hex == self.card(2, false)?.0
                && quote.asset_hex == hex::encode(token)
                && quote.amount == 100
                && quote.fee == 0
                && quote.memo == "current native token journey"
                && quote.request_id.is_none()
                && quote.network_hex == hex::encode(c.network)
                && quote.config_hex == hex::encode(c.config)
                && quote.profile_hex == hex::encode(c.profile)
                && quote.genesis_hex == hex::encode(self.genesis.ledger().genesis_hash()),
            "BOB_ORIGINAL_APPROVAL_CONTEXT",
        )?;
        need(
            ck(
                owner.wallet.store.pndr_send_commands(256),
                "BOB_ORIGINAL_NATIVE_COMMANDS",
            )? == vec![native]
                && ck(
                    owner.wallet.store.pndr_workflow_proof_dispatched(&native),
                    "BOB_RETAINED_PROOF_HISTORY",
                )?,
            "BOB_EXISTING_CANDIDATE_ONLY_NO_REPROOF",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "BOB_ORIGINAL_REQUEST",
        )?
        .ok_or("BOB_REQUEST_ABSENT")?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "BOB_ORIGINAL_RESERVATION",
        )?;
        need(
            request.command == native
                && request.asset == token
                && request.amount == 100
                && request.fee == 0
                && request.changes == vec![(token, 100)]
                && request.memo == quote.memo.as_bytes()
                && intent.id == native
                && intent.original.is_none()
                && intent.inputs == vec![nf]
                && intent.amount == 100,
            "BOB_EXACT_RECEIVED_INPUT_AND_ZERO_FEE_CHANGE",
        )?;
        let row = ck(
            owner.wallet.store.pndr_outbox(&native),
            "BOB_VALIDATED_RETAINED_OUTBOX",
        )?
        .ok_or("BOB_NO_RETAINED_CANDIDATE_NO_REPROOF")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&row.bytes),
            "BOB_RETAINED_CANDIDATE",
        )?;
        need(
            candidate.body.context == *self.genesis.ledger().descriptor().nam_context()
                && row.outputs.len() == 2
                && row.outputs[0].role == 1
                && row.outputs[1].role == 2,
            "BOB_CURRENT_CANDIDATE_AND_BOTH_OUTPUT_GUARDS",
        )?;
        let lock = ck(owner.wallet.store.lock_data(&nf), "BOB_ORIGINAL_INPUT_LOCK")?
            .ok_or("BOB_RECEIVED_INPUT_UNLOCKED")?;
        need(
            lock.original == row.tx && lock.current_child.is_none(),
            "BOB_INPUT_LOCKED_TO_ORIGINAL_CANDIDATE",
        )?;
        let note = ck(
            owner.wallet.store.nam_notes(None, 128),
            "BOB_RETAINED_RECEIVED_NOTE",
        )?
        .into_iter()
        .find(|note| note.nullifier == nf)
        .ok_or("BOB_RECEIVED_NOTE_ABSENT")?;
        let opening = ck(note.opening(), "BOB_ACTUAL_RECEIVED_OPENING")?;
        need(
            note.position == 8
                && hex::encode(note.origin) == first["transaction"]
                && note.output_index == 0
                && opening.asset == token
                && opening.amount == 200,
            "BOB_AUTHENTICATED_RECEIVED_INPUT",
        )?;
        let mut frames = Vec::new();
        for index in 0..2 {
            let frame = ck(
                owner.wallet.store.pndr_frame(
                    &native,
                    index,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                ),
                "BOB_RETAINED_FRAME",
            )?
            .ok_or("BOB_BOTH_ORIGINAL_FRAMES_REQUIRED_NO_RESEAL")?;
            frames.push(hex::encode(Sha256::digest(&frame)));
        }
        Ok(
            json!({"command":approval["command"],"client_request_sha256":approval["request_sha256"],
            "native_command":hex::encode(native),"transaction":hex::encode(row.tx),"candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),
            "approved_quote_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(quote),"BOB_QUOTE_BYTES")?)),
            "request_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&request),"BOB_REQUEST_BYTES")?)),
            "reservation_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&intent),"BOB_INTENT_BYTES")?)),
            "received_input_nf":hex::encode(nf),"received_input_position":8,"frames":frames,
            "outputs":row.outputs.iter().enumerate().map(|(index,output)|json!({"index":index,"role":output.role,
                "payload_sha256":hex::encode(Sha256::digest(&output.payload)),"payload_length":output.payload.len(),
                "retained_request_and_key_guard_valid":true})).collect::<Vec<_>>() }),
        )
    }
    fn resume_original_bob(&self, target: u64, ordinal: u8) -> Check {
        need(
            matches!(ordinal, 1 | 2 | 3),
            "EXPLICIT_BOUNDED_BOB_CONTINUATION_REQUIRED",
        )?;
        let suffix = match ordinal {
            1 => "",
            2 => "-02",
            3 => "-03",
            _ => unreachable!(),
        };
        let label = format!("bob-send-resume{suffix}");
        let attempt = self
            .root
            .join(format!("bob-continue-attempt-{ordinal:02}.json"));
        need(
            !attempt.exists()
                && !self.root.join(format!("{label}-config.json")).exists()
                && !self.root.join(format!("{label}-actor.json")).exists(),
            "BOB_CONTINUATION_REQUIRES_EXPLICIT_UNATTEMPTED_STAGE",
        )?;
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-1.json"), 65536)?),
            "BOB_ORIGINAL_APPROVAL",
        )?;
        let authorization: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join(format!("second-payment-continuation{suffix}.json")),
                65536,
            )?),
            "EXPLICIT_BOB_CONTINUATION_AUTHORITY",
        )?;
        let before = self.bob_retained_pin(target)?;
        need(
            authorization["schema"] == "cec-nam-s06-second-payment-continuation-v1"
                && authorization["execution_authorized"] == true
                && authorization["runtime_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("runtime.json"),
                        65536,
                    )?))
                && authorization["original_operation_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("operation-1.json"),
                        65536,
                    )?))
                && authorization["original_command"] == before["command"]
                && authorization["client_request_sha256"] == before["client_request_sha256"]
                && authorization["received_snapshot_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("bob-receive-snapshot.json"),
                        65536,
                    )?))
                && authorization["received_nullifier"] == before["received_input_nf"]
                && authorization["first_history_target"] == target,
            "EXACT_AUTHORIZED_ORIGINAL_BOB_CONTINUATION",
        )?;
        save(
            &self
                .root
                .join(format!("bob-send-resume-before{suffix}.json")),
            &before,
        )?;
        self.actor(1,target,true,&label,|client,actor|{
            let retained=ck(client.load(approval["local_request_id"].as_str().ok_or("BOB_ORIGINAL_REQUEST_ID")?),"BOB_LOAD_ORIGINAL_APPROVAL")?;
            let command=approval["command"].as_str().ok_or("BOB_ORIGINAL_COMMAND")?;
            let tx=before["transaction"].as_str().ok_or("BOB_ORIGINAL_TRANSACTION")?;
            need(retained.command_id()==Some(command)&&retained.request_sha256_hex()==approval["request_sha256"].as_str().ok_or("BOB_ORIGINAL_REQUEST_HASH")?,
                 "BOB_EXACT_RETAINED_CLIENT_APPROVAL")?;
            let address=ck(self.manifest["validators"][1]["api_address"].as_str().ok_or("API_ADDRESS")?.parse(),"API_ADDRESS")?;
            let status=ck(cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.into()},65536,Duration::from_secs(3)),"BOB_EXISTING_TRANSACTION_LOOKUP")?;
            let status=ck(status.into_result(),"BOB_EXISTING_TRANSACTION_STATUS")?;
            need(status["tx_id_hex"]==tx,"BOB_NODE_HINT_TRANSACTION")?;
            let escaped=status["status"]=="CHECKPOINTED"||status["status"]=="FINAL_NOT_YET_SPENDABLE";
            if !escaped {
                let end=Instant::now()+Duration::from_secs(30);
                loop {
                    need(!actor.is_finished(),"BOB_CONTINUATION_ACTOR_TERMINATED")?;
                    need(Instant::now()<end,"BOB_ORIGINAL_QUERY_DEADLINE")?;
                    match client.query_original(&retained) {
                        Ok(reply) if reply.status==ResponseStatus::Observed=>{
                            let Some(Response::Operation{operation})=reply.contact_payment else{return Err("BOB_ORIGINAL_QUERY_OPERATION_REQUIRED".into());};
                            need(operation.command_id.as_deref()==Some(command)&&operation.root_hex==self.card(2,false)?.0
                                 &&operation.asset_hex==approval["asset"].as_str().ok_or("BOB_ASSET")?&&operation.amount==100&&operation.fee==Some(0)
                                 &&operation.request_id.is_none()&&operation.transaction_id_hex.as_deref()==Some(tx)
                                 &&operation.financial==api::FinancialState::OutcomeUncertain,"BOB_QUERY_EXACT_EXISTING_CANDIDATE")?;
                            break;
                        }
                        Ok(reply) if reply.status==ResponseStatus::Unknown=>(),
                        Err(ClientError::UnknownQueryOriginal)=>(),
                        Ok(_)=>return Err("BOB_ORIGINAL_QUERY_REFUSED".into()),
                        Err(error)=>return Err(format!("BOB_ORIGINAL_QUERY_{error}")),
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                save(&attempt,&json!({"command":command,"client_request_sha256":retained.request_sha256_hex(),
                    "transaction":tx,"candidate_sha256":before["candidate_sha256"],"frames":before["frames"],
                    "authority":"continue_original_bob_candidate_once_no_proof_or_seal"}))?;
                match client.continue_original_contact_payment(&retained) {
                    Ok(reply)=>need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown),"BOB_CONTINUE_STATUS")?,
                    Err(ClientError::UnknownQueryOriginal)=>(),
                    Err(error)=>return Err(format!("BOB_CONTINUE_{error}")),
                }
            }
            let end=Instant::now()+Duration::from_secs(1800);
            loop {
                need(!actor.is_finished(),"BOB_CONTINUATION_ACTOR_TERMINATED")?;
                need(Instant::now()<end,"BOB_RETAINED_RESULT_OBSERVATION_DEADLINE")?;
                if let Ok(reply)=client.query_original(&retained) {
                    if let Some(Response::Operation{operation})=reply.contact_payment {
                        need(operation.command_id.as_deref()==Some(command)&&operation.asset_hex==approval["asset"].as_str().ok_or("BOB_ASSET")?
                             &&operation.amount==100&&operation.fee==Some(0)&&operation.transaction_id_hex.as_deref()==Some(tx),"BOB_RETAINED_OPERATION_ASSOCIATION")?;
                    }
                }
                if let Ok(reply)=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.into()},65536,Duration::from_secs(3)) {
                    if reply.into_result().is_ok_and(|data|data["tx_id_hex"]==tx&&data["status"]=="CHECKPOINTED") {
                        save(&self.root.join("submitted-1.json"),&json!({"command":command,"transaction":tx,"scope":"node_hint_only_authenticated_import_follows"}))?;
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{label}-actor.json")),
                65536,
            )?),
            "BOB_CONTINUATION_REPORT",
        )?;
        need(
            report["proof_jobs_started"] == 0,
            "BOB_EXISTING_CANDIDATE_MUST_NOT_REPROVE",
        )?;
        let after = self.bob_retained_pin(target)?;
        need(
            after == before,
            "BOB_ALL_ORIGINAL_CANDIDATE_PAYLOAD_AND_FRAME_BYTES_IMMUTABLE",
        )?;
        save(
            &self
                .root
                .join(format!("bob-send-resume-after{suffix}.json")),
            &after,
        )?;
        self.after_send(1, target)
    }
    fn send(&self, n: usize, target: u64) -> Check {
        let amount = if n == 0 { 200 } else { 100 };
        let fee = if n == 0 { 7 } else { 0 };
        let asset = self.input["token_hex"]
            .as_str()
            .ok_or("TOKEN_ID")?
            .to_owned();
        let operation_path = self.root.join(format!("operation-{n}.json"));
        need(
            !operation_path.exists(),
            "NEW_CONFIRM_ONLY_WITHOUT_RETAINED_OPERATION",
        )?;
        let actor_label = if n == 0 && self.root.join("send-0-actor.json").exists() {
            let label = "send-0-quote-continuation-01";
            need(
                !self.root.join(format!("{label}-actor.json")).exists()
                    && !self.root.join(format!("{label}-config.json")).exists(),
                "QUOTE_CONTINUATION_ALREADY_ATTEMPTED",
            )?;
            label.to_owned()
        } else {
            format!("send-{n}")
        };
        let refusal_path = self.root.join("protection-later-change-refusal.json");
        let withhold = if n == 0 {
            need(!refusal_path.exists(), "FRESH_LATER_CHANGE_REFUSAL")?;
            Some(TestEnvironment::set(
                "CEC_NAM_S06_WITHHOLD_LATER_CHANGE",
                &refusal_path,
            ))
        } else {
            None
        };
        self.actor(n,target,true,&actor_label,|client,actor|{
            let quote_command=Command::Quote{root_hex:self.card(n+1,false)?.0,asset_hex:asset.clone(),amount,fee,memo:"current native token journey".into(),request_id:None};
            let began=Instant::now();
            let end=began+Duration::from_secs(30);
            let mut attempt=0;
            let quote_response=loop {
                attempt+=1;
                let result=client.contact_payment(quote_command.clone());
                let class=match &result {Ok(_)=>"observed".to_owned(),Err(error)=>error.to_string()};
                eprintln!("NAM_S06_QUOTE owner={n} stage=observe-exact-quote attempt={attempt} elapsed_ms={} class={class}",began.elapsed().as_millis());
                match result {
                    Ok(response)=>break response,
                    Err(ClientError::UnknownQueryOriginal) if Instant::now()<end=>{
                        std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())));
                        need(Instant::now()<end,"OWNER_QUOTE_RUNTIME_CLIENT_UNKNOWN_QUERY_ORIGINAL_COMMAND")?;
                    }
                    Err(error)=>return Err(format!("OWNER_QUOTE_{error}")),
                }
            };
            need(quote_response.valid_for(&quote_command),"EXACT_QUOTE_COMMAND")?;
            let quote=match quote_response {Response::Quote{quote}=>quote,_=>return Err("QUOTE_RESPONSE".into())};
            let context=self.genesis.ledger().context();
            need(quote.network_hex==hex::encode(context.network)
                 &&quote.config_hex==hex::encode(context.config)
                 &&quote.profile_hex==hex::encode(context.profile)
                 &&quote.genesis_hex==hex::encode(self.genesis.ledger().genesis_hash())
                 &&quote.valid_until>u64::from_be_bytes(read(&self.root.join("clock"),8)?.try_into().map_err(|_|"QUOTE_CLOCK")?),"EXACT_CURRENT_QUOTE_CONTEXT")?;
            let command=ck(client.new_contact_command_id(),"COMMAND_ID")?;
            let retained=ck(client.retain_contact_confirmation(command.clone(),quote.clone()),"RETAIN_CONFIRMATION")?;
            let mut changed=quote;changed.fee=changed.fee.checked_add(1).ok_or("FEE_OVERFLOW")?;
            need(client.retain_contact_confirmation(command.clone(),changed).is_err(),"MUTATED_APPROVAL_REFUSED")?;
            save(&operation_path,&json!({"command":command,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"asset":asset,"amount":amount.to_string(),"fee":fee.to_string()}))?;
            let reply=ck(client.deliver_once(&retained),"CONFIRM_ONCE")?;
            need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown),"CONFIRM_STATE")?;
            need(matches!(client.deliver_once(&retained),Err(ClientError::AlreadyAttempted)),"EXACT_COMMAND_NOT_REDELIVERED")?;
            let end=Instant::now()+Duration::from_secs(1800);
            loop {
                need(!actor.is_finished() && Instant::now()<end,"SEND_OBSERVATION_DEADLINE")?;
                if let Ok(response)=client.query_original(&retained) {
                    if let Some(Response::Operation{operation})=response.contact_payment {
                        need(operation.asset_hex==asset && operation.amount==amount && operation.fee==Some(fee),"RETAINED_COMMAND_ASSOCIATION")?;
                        if let Some(tx)=operation.transaction_id_hex {
                            let address=ck(self.manifest["validators"][n]["api_address"].as_str().ok_or("API_ADDRESS")?.parse(),"API_ADDRESS")?;
                            if let Ok(reply)=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,Duration::from_secs(3)) {
                                if reply.into_result().is_ok_and(|data|data["status"]=="CHECKPOINTED") {
                                    save(&self.root.join(format!("submitted-{n}.json")),&json!({"command":command,"transaction":tx,"scope":"node_hint_only_authenticated_import_follows"}))?;return Ok(());
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        drop(withhold);
        self.after_send(n, target)
    }
    fn after_send(&self, n: usize, target: u64) -> Check {
        let amount = if n == 0 { 200 } else { 100 };
        let fee = if n == 0 { 7 } else { 0 };
        let asset = self.input["token_hex"].as_str().ok_or("TOKEN_ID")?;
        let operation_path = self.root.join(format!("operation-{n}.json"));
        let refusal_path = self.root.join("protection-later-change-refusal.json");
        if n == 0 {
            let refusal: Value = ck(
                serde_json::from_slice(&read(&refusal_path, 65536)?),
                "ACTUAL_LATER_CHANGE_REFUSAL",
            )?;
            need(
                refusal["sender_note_count"] == 2
                    && refusal["escape_attempted"] == false
                    && refusal["original_upload_retained"] == true
                    && matches!(
                        refusal["refusal"].as_str(),
                        Some("Incomplete" | "Readback" | "Catalog")
                    ),
                "MISSING_LATER_CHANGE_HOLDS_RELEASE",
            )?;
        }
        self.capture_outbox(n, target, &format!("send-{n}-retained"))?;
        if n == 0 {
            let refusal: Value = ck(
                serde_json::from_slice(&read(&refusal_path, 65536)?),
                "LATER_CHANGE_REFUSAL",
            )?;
            let retained: Value = ck(
                serde_json::from_slice(&read(&self.root.join("send-0-retained.json"), 65536)?),
                "LATER_CHANGE_OUTBOX_BINDING",
            )?;
            need(
                refusal["command"] == retained["native_command"]
                    && refusal["candidate"] == retained["candidate_sha256"]
                    && refusal["withheld_digest"] == retained["frames_sha256"][2],
                "REFUSAL_BINDS_EXACT_LATER_CHANGE_AND_CANDIDATE",
            )?;
        }
        // Alice's harder three-output send already exercises exact retained
        // reopening. Bob keeps the full outbox/input/frame accounting capture.
        if n == 1 {
            return Ok(());
        }
        let operation: Value = ck(
            serde_json::from_slice(&read(&operation_path, 65536)?),
            "RETAINED_OPERATION",
        )?;
        let submitted: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("submitted-{n}.json")),
                65536,
            )?),
            "SUBMITTED_LOCATOR",
        )?;
        self.actor(
            n,
            target,
            true,
            &format!("send-{n}-reconnect"),
            |client, actor| {
                let retained = ck(
                    client.load(
                        operation["local_request_id"]
                            .as_str()
                            .ok_or("RETAINED_REQUEST_ID")?,
                    ),
                    "RELOAD_EXACT_CLIENT_COMMAND",
                )?;
                need(
                    retained.request_sha256_hex()
                        == operation["request_sha256"].as_str().ok_or("REQUEST_HASH")?,
                    "EXACT_CLIENT_REQUEST_REOPEN",
                )?;
                let end = Instant::now() + Duration::from_secs(120);
                loop {
                    need(
                        !actor.is_finished() && Instant::now() < end,
                        "RECONNECT_QUERY_DEADLINE",
                    )?;
                    if let Ok(response) = client.query_original(&retained) {
                        if let Some(Response::Operation {
                            operation: observed,
                        }) = response.contact_payment
                        {
                            need(
                                observed.transaction_id_hex.as_deref()
                                    == submitted["transaction"].as_str()
                                    && observed.asset_hex == asset
                                    && observed.amount == amount
                                    && observed.fee == Some(fee),
                                "RECONNECTED_EXACT_OPERATION",
                            )?;
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Ok(())
            },
        )?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("send-{n}-reconnect-actor.json")),
                65536,
            )?),
            "RECONNECT_REPORT",
        )?;
        need(
            report["proof_jobs_started"] == 0,
            "NO_REPROOF_AFTER_ACCEPTED_REOPEN",
        )?;
        self.capture_outbox(n, target, &format!("send-{n}-reopen-retained"))?;
        need(
            read(&self.root.join(format!("send-{n}-retained.json")), 65536)?
                == read(
                    &self.root.join(format!("send-{n}-reopen-retained.json")),
                    65536,
                )?,
            "EXACT_OUTBOX_REOPEN",
        )
    }

    fn capture_outbox(&self, n: usize, target: u64, label: &str) -> Check {
        let mut owner = self.published(n, &self.config(n, target, true)?)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "WORKFLOW_OPERATIONS",
        )?;
        need(operations.len() == 1, "EXACT_ONE_OPERATION")?;
        let operation = &operations[0];
        let row = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "OUTBOX_READ",
        )?
        .ok_or("OUTBOX_MISSING")?;
        let request = ck(
            owner
                .wallet
                .store
                .pndr_send_request(&operation.native_command),
            "REQUEST_READ",
        )?
        .ok_or("REQUEST_MISSING")?;
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "INTENT_READ",
        )?;
        let frames = ck(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "FRAMES_READ",
        )?
        .ok_or("FRAMES_MISSING")?;
        need(
            row.outputs.len() == if n == 0 { 3 } else { 2 } && frames.len() == row.outputs.len(),
            "ALL_REAL_OUTPUTS_RETAINED",
        )?;
        let payloads=row.outputs.iter().map(|output|{
            let p=ck(cec_nam::private::Payload::decode(&output.payload),"PAYLOAD_READ")?;
            Ok(json!({"index":p.output_index,"commitment":hex::encode(ck(p.opening.commitment(),"OUTPUT_COMMITMENT")?.bytes()),"asset":hex::encode(p.opening.asset),"amount":p.opening.amount.to_string(),"role":output.role}))
        }).collect::<Check<Vec<_>>>()?;
        save(
            &self.root.join(format!("{label}.json")),
            &json!({"command":hex::encode(operation.command),"native_command":hex::encode(operation.native_command),"transaction":hex::encode(row.tx),"candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),"frames_sha256":frames.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>(),"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"asset":hex::encode(request.asset),"fee":request.fee.to_string(),"changes":request.changes.iter().map(|(a,n)|json!({"asset":hex::encode(a),"amount":n.to_string()})).collect::<Vec<_>>(),"outputs":payloads}),
        )
    }
    fn observe(&self, n: usize, target: u64, change: bool, label: &str) -> Check {
        self.observe_named(n, target, change, label, label)
    }
    fn observe_named(
        &self,
        n: usize,
        target: u64,
        change: bool,
        actor_label: &str,
        snapshot_label: &str,
    ) -> Check {
        self.actor(n, target, change, actor_label, |client, actor| {
            let end = Instant::now() + Duration::from_secs(900);
            let mut discovered = false;
            loop {
                need(
                    !actor.is_finished(),
                    "AUTHENTICATED_IMPORT_ACTOR_TERMINATED",
                )?;
                need(Instant::now() < end, "AUTHENTICATED_IMPORT_DEADLINE")?;
                // Ordinary discovery advances the authenticated history target;
                // waiting for that target before queuing discovery would deadlock.
                if !discovered {
                    if let Ok(reply) = client.discover_contact_payments(api::MAX_ACTIVITY) {
                        if reply.status == ResponseStatus::Observed
                            && matches!(reply.contact_payment, Some(Response::Discovery { .. }))
                        {
                            discovered = true;
                        }
                    }
                }
                if discovered {
                    if let Ok(status) = client.status_details() {
                        need(
                            !status.seed_only_guard && !status.contradiction_guard,
                            "OWNER_GUARDS",
                        )?;
                        if status.verified_height == target {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            // Keep one ordinary duplicate discovery on the first recipient in
            // this live actor; the fresh-ciphertext aliases are checked separately.
            if n == 1 && !change {
                let end = Instant::now() + Duration::from_secs(900);
                loop {
                    need(!actor.is_finished(), "DEDUP_DISCOVERY_ACTOR_TERMINATED")?;
                    need(Instant::now() < end, "DEDUP_DISCOVERY_DEADLINE")?;
                    if let Ok(reply) = client.discover_contact_payments(api::MAX_ACTIVITY) {
                        if reply.status == ResponseStatus::Observed {
                            if let Some(Response::Discovery { new_payments, .. }) =
                                reply.contact_payment
                            {
                                need(new_payments == 0, "DUPLICATE_DISCOVERY_NO_CREDIT")?;
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            Ok(())
        })?;
        self.snapshot(n, target, snapshot_label)
    }
    fn snapshot(&self, n: usize, target: u64, label: &str) -> Check {
        let mut owner = self.published(n, &self.config(n, target, n < 2)?)?;
        need(
            owner.view.height() == target,
            "CURRENT_AUTHENTICATED_HEIGHT",
        )?;
        let notes = ck(owner.wallet.store.nam_notes(None, 128), "CURRENT_NOTES")?;
        let mut balances = std::collections::BTreeMap::<String, u128>::new();
        let mut rows = Vec::new();
        for note in notes {
            let opening = ck(note.opening(), "CURRENT_OPENING")?;
            let spent = ck(owner.view.spend(&note.nullifier), "CURRENT_SPEND")?.is_some();
            let locked = ck(
                owner.wallet.store.lock_data(&note.nullifier),
                "CURRENT_LOCK",
            )?
            .is_some();
            let eligible = owner
                .wallet
                .pndr_eligible(&mut owner.view, note.nullifier)
                .is_ok();
            need(eligible == (!spent && !locked), "CURRENT_NOTE_ELIGIBILITY")?;
            if eligible {
                *balances.entry(hex::encode(opening.asset)).or_default() +=
                    u128::from(opening.amount);
            }
            rows.push(json!({"origin":hex::encode(note.origin),"index":note.output_index,"position":note.position,"commitment":hex::encode(note.commitment),"nullifier":hex::encode(note.nullifier),"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"internal":note.internal,"spent":spent,"locked":locked,"eligible":eligible}));
        }
        save(
            &self.root.join(format!("{label}-snapshot.json")),
            &json!({"height":target,"owner":NAMES[n],"balances":balances.iter().map(|(a,n)|(a,n.to_string())).collect::<std::collections::BTreeMap<_,_>>(),"fee_holding":ck(owner.view.collected_fees(),"CONSERVed_FEES")?.to_string(),"notes":rows}),
        )
    }
    fn initial(&self) -> Check {
        let token = self.input["token_hex"].as_str().ok_or("TOKEN_ID")?;
        for n in 0..3 {
            self.snapshot(n, 1, &format!("initial-{n}"))?;
            let row: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("initial-{n}-snapshot.json")),
                    65536,
                )?),
                "INITIAL_SNAPSHOT",
            )?;
            let amount = |asset: &str| {
                row["balances"][asset]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .map_err(|_| "BALANCE_DECIMAL".to_owned())
            };
            need(
                amount(token)? == if n == 0 { 700 } else { 0 }
                    && amount(&"00".repeat(32))? == if n == 0 { 1000 } else { 0 }
                    && row["fee_holding"] == "0",
                "EXACT_AUTHENTICATED_INITIAL_FUNDING",
            )?;
            if n > 0 {
                need(
                    row["notes"]
                        .as_array()
                        .is_some_and(|notes| notes.is_empty()),
                    "RECIPIENT_BEGINS_WITHOUT_INJECTED_NOTES",
                )?;
            }
        }
        Ok(())
    }
    fn accounting(&self, target: u64) -> Check {
        for n in 0..3 {
            self.snapshot(n, target, &format!("final-{n}"))?;
        }
        let token = self.input["token_hex"].as_str().ok_or("TOKEN_ID")?;
        let cec = "00".repeat(32);
        for (n, t, c) in [(0, 500u128, 993u128), (1, 100, 0), (2, 100, 0)] {
            let row: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("final-{n}-snapshot.json")),
                    65536,
                )?),
                "FINAL_SNAPSHOT",
            )?;
            let amount = |asset: &str| {
                row["balances"][asset]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .map_err(|_| "BALANCE_DECIMAL".to_owned())
            };
            need(
                amount(token)? == t && amount(&cec)? == c && row["fee_holding"] == "7",
                "EXACT_PRIVATE_RECONCILIATION",
            )?;
        }
        let first: Value = ck(
            serde_json::from_slice(&read(&self.root.join("bob-receive-snapshot.json"), 65536)?),
            "FIRST_IMPORTED_NOTE",
        )?;
        let received = first["notes"]
            .as_array()
            .ok_or("RECEIVED_NOTES")?
            .iter()
            .find(|n| n["asset"] == token && n["amount"] == "200" && n["internal"] == false)
            .ok_or("ACTUAL_RECEIVED_TOKEN")?;
        let onward: Value = ck(
            serde_json::from_slice(&read(&self.root.join("send-1-retained.json"), 65536)?),
            "ACTUAL_ONWARD_INPUTS",
        )?;
        need(
            onward["inputs"].as_array().ok_or("ONWARD_INPUTS")?
                == &vec![received["nullifier"].clone()]
                && onward["fee"] == "0",
            "ACTUAL_RECEIVED_NOTE_SPENT_NO_CEC",
        )?;
        save(
            &self.root.join("result.json"),
            &json!({"status":"PASS","payments":2,"positive_fee":7,"zero_fee_onward":true,"actual_received_note_consumed":true,"all_outputs_protected_and_imported":true,"private_reconciliation":true,"scope":"isolated_synthetic_native_4_validator_2_complete_provider_copies"}),
        )
    }
}
fn identities() -> Check {
    let root = selected_root()?;
    new_dir(&root.join("w"))?;
    let mut owners = serde_json::Map::new();
    for (name, label) in NAMES.iter().zip(["alice", "bob", "carol"]) {
        let path = root.join("w").join(name);
        new_dir(&path)?;
        owners.insert(
            label.into(),
            Value::String(hex::encode(ck(
                setup::prepare_wallet_identity(&path),
                "PREPARE_IDENTITY",
            )?)),
        );
    }
    let seed_path = root.join("reserve-seed");
    if !seed_path.exists() {
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        ck(setup::write_new(&seed_path, &seed), "RESERVE_IDENTITY")?;
    }
    let seed: Id = read(&seed_path, 32)?
        .try_into()
        .map_err(|_| "RESERVE_SEED")?;
    owners.insert(
        "reserve".into(),
        Value::String(hex::encode(ck(
            crate::nam_owner_from_seed(&seed),
            "RESERVE_OWNER",
        )?)),
    );
    save(&root.join("owners.json"), &owners)?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,"funded_seconds":cec_core::pndr_publication::S28Local::FUNDED_SECONDS}),
    )
}
#[test]
#[ignore = "authorized isolated current NAM owner/native fixture and pinned providers required"]
fn native_two_payment_phase() {
    let result = (|| -> Check {
        let phase = std::env::var("CEC_NAM_S06_PHASE").map_err(|_| "PHASE")?;
        if phase == "identity" {
            return identities();
        }
        let run = Run::load()?;
        let target = std::env::var("CEC_NAM_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "HEIGHT")?;
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "initial" => run.initial(),
            "pre-confirmation" => run.pre_confirmation(),
            "original-alice-readback" => run.original_alice_readback(),
            "inspect-original-alice" => {
                run.inspect_original_alice(&run.root.join("original-alice-inspection-01.json"))
            }
            "inspect-original-alice-02" => {
                run.inspect_original_alice(&run.root.join("original-alice-inspection-02.json"))
            }
            "resume-original-alice-candidate" => run.resume_original_alice_candidate(target, 1),
            "resume-original-alice-candidate-02" => run.resume_original_alice_candidate(target, 2),
            "resume-original-alice-candidate-03" => run.resume_original_alice_candidate(target, 3),
            "resume-original-alice" => run.resume_original_alice(target),
            "checks-after-first" => super::nam_s06_checks::after_first(&run, target),
            "checks-after-receive" => super::nam_s06_checks::after_receive(&run, target),
            "alice-update" => run.observe(0, target, true, "alice-update"),
            "alice-first-readback" => run.snapshot(0, target, "alice-finish"),
            "alice-send" => run.send(0, target),
            "bob-send" => run.send(1, target),
            "bob-send-resume" => run.resume_original_bob(target, 1),
            "bob-send-resume-02" => run.resume_original_bob(target, 2),
            "bob-send-resume-03" => run.resume_original_bob(target, 3),
            "alice-finish" => run.observe(0, target, true, "alice-finish"),
            "alice-finish-resume" => run.observe(0, target, true, "alice-finish-resume"),
            "bob-receive" => run.observe(1, target, false, "bob-receive"),
            "bob-receive-resume" => {
                run.observe_named(1, target, false, "bob-receive-resume", "bob-receive")
            }
            "bob-finish" => run.observe(1, target, true, "bob-finish"),
            "bob-finish-resume" => {
                run.observe_named(1, target, true, "bob-finish-resume", "bob-finish")
            }
            "bob-settled-readback" => run.snapshot(1, target, "bob-settled-readback"),
            "carol-receive" => run.observe(2, target, false, "carol-receive"),
            "carol-receive-resume" => {
                run.observe_named(2, target, false, "carol-receive-resume", "carol-receive")
            }
            "accounting" => run.accounting(target),
            _ => Err("PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("NAM_S06_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "NAM_S06_PHASE_FAILED");
    println!("NAM_S06_PHASE_PASS");
}
