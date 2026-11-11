//! Fresh live chain and protected native fixture inputs for W04/W05 S08.
use crate::{
    native_session::{NativeWallet, Session},
    pndr_api::{ActivityItem, Command, FinancialState, PaymentLeg, Quote, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile, ServiceSettings},
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{KitTrust, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner, SharedOwner},
    runtime_client::{RetainedCommand, RuntimeClient},
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as base, Role, ServiceProcess},
};
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{cj, pndr_wallet_s08_binding as binding, Id};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-w04-w05-s08-artifacts-v1";
pub(crate) const SLOT: [u8; 16] = [0x58; 16];

pub(crate) fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
}

pub(crate) fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}

pub(crate) fn password(device: &str) -> Zeroizing<Vec<u8>> {
    assert!(matches!(device, "a" | "b"));
    let path = Path::new("/inputs").join(device);
    let bytes = Zeroizing::new(crate::secret_store::read_private(&path, 32).unwrap());
    assert_eq!(bytes.len(), 32);
    bytes
}

pub(crate) fn vault(device: &str, password: &[u8]) -> ProtectedSetup {
    assert!(matches!(device, "a" | "b"));
    let path = root().join(device);
    let id = cec_abci::local_custody::read_marker(&path)
        .unwrap()
        .unwrap();
    ProtectedSetup::open(&path, id, credential(password)).unwrap()
}

fn pin(path: PathBuf) -> PinnedFile {
    let raw = fs::read(&path).unwrap();
    PinnedFile {
        path,
        sha256_hex: hex::encode(Sha256::digest(raw)),
    }
}

fn selected_pin(selected: &SelectedOwner, name: &str, maximum: usize) -> PinnedFile {
    let path = selected.directory().join(name);
    let bytes = selected.read(&path, maximum).unwrap();
    PinnedFile {
        path,
        sha256_hex: hex::encode(Sha256::digest(&*bytes)),
    }
}

pub(crate) struct LiveFixture {
    pub(crate) genesis: Arc<ApplicationGenesis>,
    pub(crate) roles: BTreeMap<String, Role>,
    pub(crate) history_trust: PathBuf,
    engine: PathBuf,
    history: PathBuf,
    release_address: String,
}

impl LiveFixture {
    pub(crate) fn load() -> Self {
        let native = root().join("native");
        let engine = native.join("engine-genesis.json");
        let authorization = fs::read(native.join("pndr-local-authorization.json")).unwrap();
        let permit = cj::parse(&authorization, 262_144).unwrap();
        assert_eq!(permit["schema_version"], binding::AUTHORIZATION_SCHEMA);
        let bound = binding::verify(&permit["pndr_binding"]).unwrap();
        assert_eq!(
            fs::read(native.join("s08-dispatch-key"))
                .unwrap()
                .as_slice(),
            binding::dispatch_key(&permit["pndr_binding"]).unwrap(),
        );
        let roles = base::selected_roles(ROLES_SCHEMA);
        for (name, worker) in &bound.workers {
            assert_eq!(worker.path, roles[name].path);
            assert_eq!(hex::encode(worker.sha256), roles[name].sha256_hex);
        }
        for (role, field) in [
            ("helper", "observer_sha256_hex"),
            ("engine", "engine_sha256_hex"),
            ("engine_guard", "guard_sha256_hex"),
        ] {
            assert_eq!(permit["native_artifacts"][field], roles[role].sha256_hex);
        }
        // Signed request-file workers and the native coordinator/daemon host
        // have independent immutable pins; the worker checks above own binding.
        let id = |name| -> Id {
            hex::decode(permit[name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
        let genesis = ApplicationGenesis::load_dpos_s06_local(
            &roles["helper"].path,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap();
        assert_eq!(
            genesis.ledger().staking().unwrap().config().epoch_blocks(),
            5
        );
        let config = &permit["nodes"][0]["engine_config_path"];
        let config_path = Path::new(config.as_str().unwrap());
        assert_eq!(
            pin(config_path.to_path_buf()).sha256_hex,
            permit["nodes"][0]["engine_config_sha256_hex"],
        );
        let release_address = permit["nodes"][0]["api_address"]
            .as_str()
            .unwrap()
            .to_owned();
        let history_address = permit["nodes"][1]["api_address"].as_str().unwrap();
        let trust = profile.trust();
        let history_trust = root().join("history-trust");
        let source = json!({
            "schema":crate::pndr_owner_restore::WALLET_S08_HISTORY_SOURCE_SCHEMA,
            "history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,
            "profile":binding::PROFILE,"source":{"schema":crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA,
            "engine_genesis_sha256_hex":hex::encode(genesis.engine_sha256()),"address":history_address},
            "genesis_artifact_hex":hex::encode(trust.genesis.artifact),"proof_hex":hex::encode(trust.genesis.proof),
            "policy_hex":hex::encode(trust.genesis.policy),"descriptor_hex":hex::encode(trust.descriptor),
            "local_authorization_b64":cec_api::encode(&authorization)},
            "history_helper_path":roles["helper"].path,"history_helper_sha256_hex":roles["helper"].sha256_hex,
            "binding":permit["pndr_binding"],
        });
        crate::pndr_owner_restore::retain_exact(
            &history_trust,
            &serde_json::to_vec(&source).unwrap(),
        )
        .unwrap();
        Self {
            genesis: Arc::new(genesis),
            roles,
            history_trust,
            engine,
            history: root().join("history"),
            release_address,
        }
    }

    pub(crate) fn environment(&self) -> SetupEnvironment<'_> {
        SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &self.roles["helper"].path,
            engine_genesis: &self.engine,
            history_blocks: &self.history,
            original_height: 1,
            archive_worker: self.roles["archive"].archive(),
        }
    }

    pub(crate) fn initialize(
        &self,
        vault: &mut ProtectedSetup,
        password: &[u8],
    ) -> (AccountBinding, CreateWallet, SelectedOwner) {
        let env = self.environment();
        let context = self.genesis.ledger().context();
        let request = CreateWallet {
            command_id: [0x51; 16],
            directory: PathBuf::from(binding::OWNER_ROOT),
            transport: TransportMode::Off,
        };
        let account = AccountBinding {
            context: AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: base::random(),
                version: 1,
                genesis: self.genesis.ledger().genesis_hash(),
                configuration: context.config,
                profile: context.profile,
            },
        };
        vault
            .initialize(credential(password), &account, &request, &env)
            .unwrap();
        let owner = vault
            .enroll(credential(password), &account, &request, &env)
            .unwrap();
        (account, request, owner)
    }

    pub(crate) fn start_services(&self, selected: &SelectedOwner) -> ServiceProcess {
        let staging = root().join("w/p");
        crate::protected_worker::require_tmpfs(&staging).unwrap();
        selected
            .with_service_bootstrap(|original, backend, receive, change, _owner| {
                for (name, bytes) in [
                    ("original", original.as_slice()),
                    ("recovery-backend", backend.as_slice()),
                    ("receive-key.cipher", receive),
                    ("change-key.cipher", change),
                ] {
                    crate::pndr_owner_restore::retain_exact(&staging.join(name), bytes)?;
                }
                Ok(())
            })
            .unwrap();
        let mut plan = b"PNDRW08STAGE\x01".to_vec();
        plan.push(1);
        for path in [root(), &root().join("clock"), &self.roles["archive"].path] {
            base::path_blob(&mut plan, path);
        }
        plan.extend(hex::decode(&self.roles["archive"].sha256_hex).unwrap());
        plan.extend([1, 0]);
        let path = root().join("services.plan");
        crate::pndr_owner_restore::retain_exact(&path, &plan).unwrap();
        // A stopped coordinator can leave its transport inode. Its durable
        // publication journal remains untouched; only an exactly checked stale
        // listener may be removed before the owned successor is spawned.
        let socket = root().join("p/c.sock");
        match fs::symlink_metadata(&socket) {
            Ok(before) => {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                assert!(before.file_type().is_socket());
                assert_eq!(before.uid(), unsafe { libc::geteuid() });
                assert_eq!(before.mode() & 0o7777, 0o600);
                let error = std::os::unix::net::UnixStream::connect(&socket)
                    .expect_err("existing live coordinator must not be replaced");
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
                let after = fs::symlink_metadata(&socket).unwrap();
                assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
                let captures = root().join("runtime-captures");
                if !captures.exists() {
                    base::directory(&captures);
                }
                let disposition = captures.join(format!(
                    "stale-coordinator-{}.json",
                    hex::encode(&base::random()[..16])
                ));
                crate::pndr_owner_restore::retain_exact(
                    &disposition,
                    &serde_json::to_vec(&json!({"device":before.dev(),"inode":before.ino(),
                        "uid":before.uid(),"mode":before.mode() & 0o7777,
                        "observed":"ECONNREFUSED","disposition":"exact stale transport only"}))
                        .unwrap(),
                )
                .unwrap();
                let retained = fs::symlink_metadata(&socket).unwrap();
                assert_eq!((before.dev(), before.ino()), (retained.dev(), retained.ino()));
                fs::remove_file(&socket).unwrap();
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => panic!("coordinator transport inspection: {error}"),
        }
        let mut process = ServiceProcess::start_at(
            root(),
            &self.roles["coordinator"],
            &[std::ffi::OsStr::new("--local-current"), path.as_os_str()],
            &format!("coordinator-{}", hex::encode(&base::random()[..16])),
            selected,
            true,
        );
        process.wait_path(
            &root().join("p/c.sock"),
            Instant::now() + Duration::from_secs(180),
        );
        process
    }

    pub(crate) fn bind_initial_writer(&self, selected: &SelectedOwner) {
        let path = root().join("p/writer-context");
        crate::protected_worker::require_tmpfs(path.parent().unwrap()).unwrap();
        let writer = crate::secret_store::read_private(&path, 40).unwrap();
        assert_eq!(writer.len(), 40);
        selected
            .retain(&selected.directory().join("writer-context"), &writer, 40)
            .unwrap();
    }

    pub(crate) fn settings(&self, selected: &SelectedOwner) -> ServiceSettings {
        let endpoint = root().join("p");
        let receive = selected_pin(selected, "receive-key.cipher", 65536);
        let enrollment = pin(endpoint.join("own-receive-enrollment"));
        let recipients = BTreeMap::from([(
            receive.sha256_hex.clone(),
            json!({"enrollment":enrollment,"key_cipher":receive}),
        )]);
        let funding = u64::from_be_bytes(
            fs::read(root().join("funding-origin"))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        serde_json::from_value(json!({"archive_codec":"dpos_i5_local_v1",
            "current_local_plan":pin(root().join("provider-setup-plan-p")),
            "endpoint_root":endpoint,"enrollment":pin(endpoint.join("enrollment")),
            "receive_enrollment":enrollment,"writer_context":selected_pin(selected,"writer-context",40),
            "original":selected_pin(selected,"original",160),"recovery_backend":selected_pin(selected,"recovery-backend",234),
            "clock":root().join("clock"),"recipients":recipients,
            "sender_key_cipher":selected_pin(selected,"change-key.cipher",65536),"discovery_original":pin(endpoint.join("own-receive-original")),
            "discovery_key_cipher":receive,"archive_worker":self.roles["archive"].pin(),
            "archive_verifier":self.roles["verifier"].pin(),"envelope_worker":self.roles["envelope"].pin(),
            "provider_worker":self.roles["provider"].pin(),"current_discovery_worker":self.roles["current_discovery"].pin(),
            "required_until":funding+cec_core::pndr_publication::S28Local::FUNDED_SECONDS-1})).unwrap()
    }

    pub(crate) fn config(
        &self,
        selected: &SelectedOwner,
        card: &KitTrust,
        socket: &Path,
    ) -> OwnerRuntimeConfig {
        let owner = selected.directory();
        self.owner_config(owner, card, socket, self.settings(selected), None)
    }

    pub(crate) fn restored_config(
        &self,
        selected: &SharedOwner,
        card: &KitTrust,
        socket: &Path,
    ) -> OwnerRuntimeConfig {
        let report = selected.report();
        let endpoint = root().join("p");
        let inputs = &report.original_inputs;
        let receive = selected
            .pin(&inputs.join("receive-key-cipher"), 65536)
            .unwrap();
        let recipients = BTreeMap::from([(
            receive.sha256_hex.clone(),
            json!({"enrollment":pin(endpoint.join("own-receive-enrollment")),"key_cipher":receive}),
        )]);
        let settings = serde_json::from_value(json!({"archive_codec":"dpos_i5_local_v1",
            "endpoint_root":endpoint,"enrollment":pin(endpoint.join("enrollment")),
            "receive_enrollment":selected.pin(&inputs.join("enrollment"),16384).unwrap(),
            "writer_context":selected.pin(&report.writer_context,40).unwrap(),
            "original":selected.pin(&inputs.join("original"),160).unwrap(),
            "recovery_backend":selected.pin(&inputs.join("software-backend"),234).unwrap(),
            "clock":root().join("clock"),"recipients":recipients,
            "sender_key_cipher":selected.pin(&inputs.join("change-key-cipher"),65536).unwrap(),
            "discovery_original":selected.pin(&inputs.join("receive-discovery"),4096).unwrap(),
            "discovery_key_cipher":receive,"archive_worker":self.roles["archive"].pin(),
            "archive_verifier":self.roles["verifier"].pin(),"envelope_worker":self.roles["envelope"].pin(),
            "provider_worker":self.roles["provider"].pin(),"current_discovery_worker":self.roles["current_discovery"].pin(),
            "required_until":card.required_until})).unwrap();
        self.owner_config(&report.destination, card, socket, settings, Some(report))
    }

    fn owner_config(
        &self,
        owner: &Path,
        card: &KitTrust,
        socket: &Path,
        settings: ServiceSettings,
        restored: Option<&crate::pndr_owner_restore::OwnerRestoreReport>,
    ) -> OwnerRuntimeConfig {
        let context = self.genesis.ledger().context();
        let (wallet, keyring, history, public_pages) = match restored {
            Some(report) => (
                report.indexed_wallet.parent().unwrap().to_path_buf(),
                report.keyring.clone(),
                report.history_cache.clone(),
                report.public_pages.clone(),
            ),
            None => (
                owner.join("wallet"),
                owner.join("keyring"),
                self.history.clone(),
                owner.join("public-pages"),
            ),
        };
        serde_json::from_value(json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":owner,"wallet_directory":wallet,
            "keyring_directory":keyring,"socket":socket,"open_mode":"published",
            "restored_indexed_directory":restored.map(|report| &report.indexed_wallet),
            "expected":{"network_hex":hex::encode(context.network),"config_hex":hex::encode(context.config),"profile_hex":hex::encode(context.profile),
            "genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),
            "engine_genesis":pin(self.engine.clone()),"profile_directory":root().join("native/profile"),"history_helper":self.roles["helper"].pin(),
            "history_blocks":history,"public_pages":public_pages,"contact_history_worker":self.roles["contact"].pin(),
            "seal_worker":self.roles["seal"].pin(),"escrow_worker":null,"services":base::settings_value(&settings),
            "release":{"mode":"local","authorization":pin(root().join("native/pndr-local-authorization.json")),
            "api_address":self.release_address,"maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
            "startup_timeout_seconds":300,"proof_timeout_seconds":900,"seal_timeout_ms":30000,"history_target":null})).unwrap()
    }
}

/// Admit the actual signed original contact chain through ordinary interaction
/// authorization. An IPC loss is resolved by looking up that same contact.
pub(crate) fn verify_recipient(
    native: &NativeWallet,
    session: &Session,
    client: &RuntimeClient,
    root: Id,
    raw: &[u8],
    deadline: Instant,
) {
    let root_hex = hex::encode(root);
    if let Ok(Response::Contact { contact }) = client.contact_payment(Command::Contact {
        root_hex: root_hex.clone(),
    }) {
        assert_eq!(contact.root_hex, root_hex);
        return;
    }
    let retained = client
        .retain(TypedRuntimeCommand::ContactPayment {
            operation: Command::VerifyContact {
                root_hex: root_hex.clone(),
                label: "Original shared account".into(),
                history_b64: vec![cec_api::encode(raw)],
            },
        })
        .unwrap();
    let preview = native.preview_command(session, retained.command()).unwrap();
    let approval = native.approve(session, &preview).unwrap();
    let response = client
        .deliver_once_authorized(&retained, &approval)
        .unwrap();
    if response.status == ResponseStatus::Observed {
        assert!(
            matches!(response.contact_payment, Some(Response::Contact { contact }) if contact.root_hex == root_hex)
        );
        return;
    }
    assert!(response.status == ResponseStatus::Unknown);
    let mut last_observation = None;
    loop {
        assert!(
            Instant::now() < deadline,
            "original contact remained uncertain"
        );
        let observation = match client.contact_payment(Command::Contact {
            root_hex: root_hex.clone(),
        }) {
            Ok(Response::Contact { contact }) => {
                assert_eq!(contact.root_hex, root_hex);
                return;
            }
            Ok(_) => "unexpected_response".to_owned(),
            Err(error) => error.to_string(),
        };
        if last_observation.as_ref() != Some(&observation) {
            eprintln!("S08_CONTACT_LOOKUP result={observation}");
            last_observation = Some(observation);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub(crate) fn quote(client: &RuntimeClient, recipient: Id, amount: u64) -> Quote {
    let Response::Quote { quote } = client
        .contact_payment(Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(recipient),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount,
            }],
            fee: 1,
            memo: "S08 shared-account payment".into(),
            request_id: None,
        })
        .unwrap()
    else {
        panic!("ordinary quote required");
    };
    assert!(quote.valid());
    quote
}

pub(crate) struct Payment {
    pub(crate) retained: RetainedCommand,
    pub(crate) settled: ActivityItem,
}

pub(crate) fn payment(
    native: &NativeWallet,
    session: &Session,
    client: &RuntimeClient,
    terms: Quote,
    deadline: Instant,
) -> Payment {
    let command_id = client.new_contact_command_id().unwrap();
    let retained = client
        .retain_contact_confirmation(command_id.clone(), terms.clone())
        .unwrap();
    let preview = native.preview_command(session, retained.command()).unwrap();
    let approval = native.approve(session, &preview).unwrap();
    let attempted = client
        .deliver_once_authorized(&retained, &approval)
        .unwrap();
    assert!(matches!(
        attempted.status,
        ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown
    ));
    wait_payment(native, session, client, retained, deadline)
}

pub(crate) fn wait_payment(
    native: &NativeWallet,
    session: &Session,
    client: &RuntimeClient,
    retained: RetainedCommand,
    deadline: Instant,
) -> Payment {
    let TypedRuntimeCommand::ContactPayment {
        operation: Command::Confirm {
            command_id,
            quote: terms,
        },
    } = retained.command()
    else {
        panic!("S08 original Confirm required");
    };
    let command_id = command_id.clone();
    let terms = terms.clone();
    let mut next_sync = Instant::now();
    let mut last_observation = None;
    loop {
        assert!(
            Instant::now() < deadline,
            "original payment did not settle in its deadline"
        );
        let observed = client.query_original(&retained);
        let observation = match &observed {
            Ok(response) => match &response.contact_payment {
                Some(Response::Operation { operation }) => {
                    serde_json::to_string(&operation.financial).unwrap()
                }
                _ => format!(
                    "response_{}",
                    serde_json::to_string(&response.status).unwrap()
                ),
            },
            Err(error) => error.to_string(),
        };
        if last_observation.as_ref() != Some(&observation) {
            eprintln!("S08_PAYMENT original_observation={observation}");
            last_observation = Some(observation);
        }
        if let Ok(response) = observed {
            if let Some(Response::Operation { operation }) = response.contact_payment {
                assert_eq!(operation.command_id.as_deref(), Some(command_id.as_str()));
                assert!(operation.legs == terms.payments());
                assert_eq!(operation.fee, Some(terms.fee));
                assert!(operation.financial != FinancialState::RetiredUncollected);
                if operation.financial == FinancialState::VerifiedFinal {
                    let tx = operation.transaction_id_hex.as_ref().unwrap();
                    if client
                        .received_spendability(tx)
                        .is_ok_and(|observed| observed.spendable())
                    {
                        return Payment {
                            retained,
                            settled: operation,
                        };
                    }
                }
            }
        }
        if Instant::now() >= next_sync {
            let sync = client.sync().unwrap();
            let preview = native.preview_command(session, sync.command()).unwrap();
            let approval = native.approve(session, &preview).unwrap();
            let response = client.deliver_once_authorized(&sync, &approval).unwrap();
            assert!(matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown
            ));
            next_sync = Instant::now() + Duration::from_secs(12);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "fresh exact S08 launcher, source-bound executables and private custody required"]
fn provision_identities() {
    assert_eq!(std::env::var("CEC_W04_W05_S08").as_deref(), Ok("identity"));
    let mut owners = serde_json::Map::new();
    for (device, label) in [("a", "alice"), ("b", "bob")] {
        let password = password(device);
        let account = ProtectedSetup::create(
            &root().join(device),
            base::random(),
            Protection::Password {
                slot: SLOT,
                password: &password,
            },
            base::random(),
            base::random(),
            label,
        )
        .unwrap();
        owners.insert(
            label.into(),
            json!(hex::encode(account.public_owner().unwrap())),
        );
    }
    for label in ["carol", "dave", "reserve"] {
        let seed = Zeroizing::new(base::random());
        owners.insert(
            label.into(),
            json!(hex::encode(crate::nam_owner_from_seed(&seed).unwrap())),
        );
    }
    let dispatch = Zeroizing::new(base::random());
    base::write(Path::new("/inputs/dispatch"), &*dispatch);
    base::save(
        &root().join("identities.json"),
        &json!({
            "owners":owners,
            "admission":hex::encode(crate::dpos_genesis::s08_admission_key(Path::new("/inputs/genesis")).unwrap()),
            "dispatch":hex::encode(SigningKey::from_bytes(&dispatch).verifying_key().to_bytes()),
        }),
    );
}

#[path = "wallet_w04_w05_s08_journey.rs"]
mod journey;
