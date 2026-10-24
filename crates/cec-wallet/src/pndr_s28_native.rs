//! Bounded current-owner adapter. The supervisor supplies only source pins,
//! fresh setup, actual signed history and private fixture expectations. Neither
//! this adapter nor its supervisor manufactures financial verifier evidence.
use crate::{
    pndr_api::{self as api, Command, DisplayState, FinancialState, Response},
    pndr_envelope::{DeliveryGrant, PinnedWorker},
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings},
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices},
    pndr_s17_fixture::{
        Check, Fixture, Receiver, need, new_dir, private_dir, read_private, write_private_new,
    },
    pndr_s18_local_network::{Adapter, public_inspection},
    pndr_send_protection as protection,
    runtime_client::RuntimeClient,
    runtime_ipc::ResponseStatus,
    wallet_store::{
        CurrentState, WalletStore,
        pndr_recovery::{self, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
};
use cec_crypto::{
    FullViewingKey, Scope, SpendingKey,
    pndr_contacts::ContactIssuer,
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01";
fn check<T>(result: Result<T, impl Sized>, class: &'static str) -> Check<T> {
    result.map_err(|_| class)
}
fn save(path: &Path, value: &impl serde::Serialize) -> Check {
    let raw = Zeroizing::new(check(serde_json::to_vec(value), "S28_PRIVATE_ENCODING")?);
    write_private_new(path, &raw)
}
fn pin(path: &Path, maximum: usize) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(Sha256::digest(read_private(path, maximum)?.as_slice())),
    })
}
fn hash(value: &str) -> Check<[u8; 32]> {
    check(check(hex::decode(value), "S28_HEX")?.try_into(), "S28_HEX")
}
struct Run {
    root: PathBuf,
    input: Value,
    a: Adapter,
}
impl Run {
    fn load() -> Check<Self> {
        let root = std::env::var_os("CEC_PNDR_S28_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(ROOT));
        need(
            [
                ROOT,
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-02",
            ]
            .iter()
            .any(|allowed| root == Path::new(allowed)),
            "S28_SCOPE",
        )?;
        private_dir(&root)?;
        need(
            root.canonicalize().map_err(|_| "S28_SCOPE")? == root,
            "S28_SCOPE",
        )?;
        let input: Value = check(
            serde_json::from_slice(&read_private(&root.join("runtime.json"), 65536)?),
            "S28_INPUT",
        )?;
        need(input["schema"] == "cec-pndr-s28-runtime-v1", "S28_INPUT")?;
        let lab = root.join("lab");
        let manifest: Value = check(
            serde_json::from_slice(&read_private(&lab.join("manifest.json"), 4 * 1024 * 1024)?),
            "S28_LAB",
        )?;
        let helper = lab.join("bin/cec-engine-observer");
        let engine = lab.join("engine-genesis.json");
        let authorization = read_private(&lab.join("pndr-local-authorization.json"), 262144)?;
        let genesis = check(
            ApplicationGenesis::load_pndr_local_candidate(
                &helper,
                &engine,
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("S28_LAB")?,
                )?,
                hash(manifest["config_hash_hex"].as_str().ok_or("S28_LAB")?)?,
                cec_crypto::ProfileArtifacts::embedded(),
                &authorization,
            ),
            "S28_GENESIS",
        )?;
        need(
            genesis.ledger().descriptor().members().len() == 9
                && genesis.ledger().descriptor().roster().quorum() == 7,
            "S28_NINE_MEMBER_AUTHORITY",
        )?;
        let role = |name: &str| -> Check<PinnedFile> {
            check(
                serde_json::from_value(input["roles"][name].clone()),
                "S28_ROLE",
            )
        };
        let envelope = role("envelope")?;
        let archive = role("archive")?;
        let a = Adapter {
            f: Fixture {
                source: lab.clone(),
                cases: root.join("w"),
                helper,
                genesis,
                worker: check(
                    PinnedWorker::pin(&envelope.path, hash(&envelope.sha256_hex)?),
                    "S28_ENVELOPE_PIN",
                )?,
            },
            lab,
            providers: root.clone(),
            blocks: root.join("history"),
            engine,
            archive: check(
                PinnedArchiveWorker::pin(&archive.path, hash(&archive.sha256_hex)?),
                "S28_ARCHIVE_PIN",
            )?,
            initial_height: 0,
            factors: None,
        };
        Ok(Self { root, input, a })
    }
    fn role(&self, name: &str) -> Check<PinnedFile> {
        check(
            serde_json::from_value(self.input["roles"][name].clone()),
            "S28_ROLE",
        )
    }
    fn now(&self) -> Check<u64> {
        Ok(u64::from_be_bytes(
            read_private(&self.root.join("clock"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S28_CLOCK")?,
        ))
    }
    fn amount(&self, index: usize) -> Check<u64> {
        self.input["amounts"][index].as_u64().ok_or("S28_FIXTURE")
    }
    fn context(&self, role: u8, purpose: Purpose) -> Check<Context> {
        let c = self.a.f.genesis.ledger().context();
        check(
            Context::new(
                c.network,
                c.config,
                c.profile,
                self.a.f.genesis.ledger().genesis_hash(),
                purpose,
                role,
                1,
            ),
            "S28_DELIVERY_CONTEXT",
        )
    }
    fn enroll(&self) -> Check {
        self.a.enroll_selected(3, false)?;
        // The shared local enrollment creates only exercised roles. Both
        // otherwise-unused roles are enrolled here for complete owner setup.
        for (owner, role) in [(1, 1), (3, 2)] {
            let mut r = self.a.open(owner)?;
            let keyroot = r.root.join(format!("role-{role}"));
            new_dir(&keyroot)?;
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let key = check(
                self.a.archive.protect_delivery_key(
                    &self.a.original(owner)?,
                    &self.a.backend(owner),
                    &self.context(role, Purpose::Note)?,
                    &self.context(role, Purpose::LaterReference)?,
                    &seed,
                    &keyroot,
                ),
                "S28_KEY_PROTECTION",
            )?;
            for (name, bytes) in [
                ("key.cipher", key.ciphertext()),
                ("delivery.public", key.delivery_public()),
                ("recovery.public", key.recovery_public()),
            ] {
                write_private_new(&keyroot.join(name), bytes)?;
            }
            for purpose in [Purpose::Note, Purpose::LaterReference] {
                check(
                    r.wallet.pndr_enroll_delivery(
                        &mut r.view,
                        &DeliveryGrant::new(*seed, self.context(role, purpose)?),
                    ),
                    "S28_KEY_ENROLLMENT",
                )?;
            }
        }
        save(
            &self.root.join("enrollment-result.json"),
            &json!({"owners":3,"current_joint":true,"genesis_funding_only_first_owner":true}),
        )
    }
    fn endpoint(&self, n: usize) -> PathBuf {
        self.root.join(["p", "q", "r"][n - 1])
    }
    fn card_path(&self, n: usize, role: u8) -> PathBuf {
        self.a.owner(n).join(format!("card-{role}"))
    }
    fn card(&self, n: usize, role: u8) -> Check<(String, Vec<u8>)> {
        let bytes = read_private(&self.card_path(n, role), 16384)?.to_vec();
        need(bytes.starts_with(b"PNDRS08B\x01"), "S28_CARD")?;
        Ok((hex::encode(&bytes[11..43]), bytes))
    }
    fn cards(&self) -> Check {
        for n in 1..=3 {
            let mut r = self.a.open(n)?;
            let seed = check(r.wallet.store.seed_copy(), "S28_CONTACT_SEED")?;
            let sk = check(
                SpendingKey::from_zip32_seed(seed.as_slice(), 1, zip32::AccountId::ZERO),
                "S28_CONTACT_OWNER",
            )?;
            for role in [1u8, 2] {
                let receive_endpoint = if role == 2 {
                    self.endpoint(n)
                } else {
                    self.endpoint(n.saturating_sub(1).max(1))
                };
                let (_, recipient, sender) = check(
                    protection::enrollment_context(&read_private(
                        &receive_endpoint.join("enrollment"),
                        16384,
                    )?),
                    "S28_CONTACT_ENROLLMENT",
                )?;
                let refs = if role == 2 { sender } else { recipient };
                let keyroot = r.root.join(format!("role-{role}"));
                let issuer = check(ContactIssuer::generate(), "S28_CONTACT_ISSUER")?;
                write_private_new(
                    &r.root.join(format!("issuer-{role}")),
                    issuer.export_owner_recovery().owner_recovery_bytes(),
                )?;
                let mut b = b"PNDRS08B\x01".to_vec();
                b.extend(1u16.to_be_bytes());
                b.extend(issuer.public_key().contact_exchange_bytes());
                b.extend(&self.a.original(n)?.0[..128]);
                b.extend(1u64.to_be_bytes());
                b.extend([0u8; 32]);
                b.extend(self.now()?.to_be_bytes());
                b.extend(1000u64.to_be_bytes());
                b.push(3);
                b.extend(
                    FullViewingKey::from(&sk)
                        .address_at(
                            0u32,
                            if role == 1 {
                                Scope::External
                            } else {
                                Scope::Internal
                            },
                        )
                        .to_raw_address_bytes(),
                );
                b.extend(1u64.to_be_bytes());
                b.extend(read_private(&keyroot.join("delivery.public"), 1216)?.as_slice());
                b.extend(1u64.to_be_bytes());
                b.extend(read_private(&keyroot.join("recovery.public"), 1216)?.as_slice());
                b.push(0);
                for suite in [0x647au16, 1, 3] {
                    b.extend(suite.to_be_bytes());
                }
                for value in [
                    refs.directory,
                    refs.arrangement,
                    refs.policy,
                    Sha256::digest(read_private(&keyroot.join("key.cipher"), 65536)?.as_slice())
                        .into(),
                ] {
                    b.extend(value);
                }
                b.push(1);
                need(
                    b.len() == cec_crypto::pndr_contacts::BUNDLE_BODY_LEN,
                    "S28_CONTACT_BODY",
                )?;
                b.extend(check(issuer.sign_bundle(&b), "S28_CONTACT_SIGNATURE")?);
                write_private_new(&self.card_path(n, role), &b)?;
            }
        }
        Ok(())
    }
    fn config(
        &self,
        n: usize,
        target: u64,
        published: bool,
        change_discovery: bool,
    ) -> Check<Value> {
        let root = self.a.owner(n);
        let ep = self.endpoint(n);
        let c = self.a.f.genesis.ledger().context();
        let recipient = (n + 1).min(3);
        let history_origin = if change_discovery {
            ep.join("sender-original")
        } else {
            self.endpoint(n.saturating_sub(1).max(1))
                .join("recipient-original")
        };
        let discovery_key = root.join(format!(
            "role-{}/key.cipher",
            if change_discovery { 2 } else { 1 }
        ));
        let manifest: Value = check(
            serde_json::from_slice(&read_private(
                &self.a.lab.join("manifest.json"),
                4 * 1024 * 1024,
            )?),
            "S28_MANIFEST",
        )?;
        Ok(
            json!({"schema":"cec-pndr-owner-runtime-v1","owner_root":self.root,
            "wallet_directory":root.join("wallet"),"keyring_directory":root.join("keyring"),"socket":self.root.join(format!("o{n}.sock")),
            "open_mode":if published {"published"}else{"unpublished"},"expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.a.f.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,1)?.0,"own_change_root_hex":self.card(n,2)?.0,
            "engine_genesis":pin(&self.a.engine,32*1024*1024)?,"history_helper":self.role("helper")?,"history_blocks":self.a.blocks,
            "public_pages":root.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":{"archive_codec":if n==3 {"j6"}else{"j5"},"current_local_plan":pin(&self.root.join("provider-setup-plan"),16384)?,
                "endpoint_root":ep,"enrollment":pin(&ep.join("enrollment"),16384)?,"writer_context":pin(&ep.join("writer-context"),40)?,"original":pin(&root.join("original"),160)?,
                "recovery_backend":pin(&self.a.backend(n),16384)?,"clock":self.root.join("clock"),
                "recipient_key_cipher":pin(&self.a.owner(recipient).join("role-1/key.cipher"),65536)?,"sender_key_cipher":pin(&root.join("role-2/key.cipher"),65536)?,
                "discovery_original":pin(&history_origin,16384)?,"discovery_key_cipher":pin(&discovery_key,65536)?,
                "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":990},
            "release":{"mode":"local","authorization":pin(&self.a.lab.join("pndr-local-authorization.json"),262144)?,
                "api_address":manifest["validators"][n-1]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":180,"seal_timeout_ms":30000,"history_target":target}),
        )
    }
    fn services(&self, config: &Value) -> Check<PndrOwnerServices> {
        let s: ServiceSettings = check(
            serde_json::from_value(config["services"].clone()),
            "S28_SERVICE_CONFIG",
        )?;
        check(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    current_local_plan: s.current_local_plan,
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
                    archive_worker: check(s.archive_worker.worker(), "S28_SERVICE_PIN")?,
                    archive_verifier: check(s.archive_verifier.worker(), "S28_SERVICE_PIN")?,
                    envelope_worker: check(s.envelope_worker.worker(), "S28_SERVICE_PIN")?,
                    provider_worker: check(s.provider_worker.worker(), "S28_SERVICE_PIN")?,
                    history_helper: check(self.role("helper")?.worker(), "S28_SERVICE_PIN")?,
                    engine_genesis: self.a.engine.clone(),
                    history_blocks: self.a.blocks.clone(),
                    public_pages: PathBuf::from(
                        config["public_pages"].as_str().ok_or("S28_SERVICE_PAGES")?,
                    ),
                    required_until: s.required_until,
                },
                Arc::new(check(
                    ApplicationGenesis::load_pndr_local_candidate(
                        &self.a.f.helper,
                        &self.a.engine,
                        self.a.f.genesis.engine_sha256(),
                        self.a.f.genesis.ledger().context().config,
                        cec_crypto::ProfileArtifacts::embedded(),
                        &read_private(&self.a.lab.join("pndr-local-authorization.json"), 262144)?,
                    ),
                    "S28_SERVICE_GENESIS",
                )?),
            ),
            "S28_SERVICES",
        )
    }
    fn actor<T>(
        &self,
        n: usize,
        config: Value,
        label: &str,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        save(&self.root.join(format!("{label}-config.json")), &config)?;
        let actor = check(
            OwnerRuntimeHandle::start(check(
                serde_json::from_value::<OwnerRuntimeConfig>(config),
                "S28_ACTOR_CONFIG",
            )?),
            "S28_ACTOR_START",
        )?;
        let clients = self.root.join(format!("c{n}"));
        if !clients.exists() {
            new_dir(&clients)?;
        }
        let result = (|| {
            let client = check(
                RuntimeClient::open(&self.root.join(format!("o{n}.sock")), &clients),
                "S28_CLIENT",
            )?;
            action(&client, &actor)
        })();
        let report = check(actor.stop(), "S28_ACTOR_STOP");
        if let Ok(report) = &report {
            save(&self.root.join(format!("{label}-actor.json")), report)?;
        }
        report?;
        result
    }
    fn verify_contacts(&self) -> Check {
        for n in 1..=3 {
            let config = self.config(n, 0, false, n == 1)?;
            self.actor(n, config, &format!("contacts-{n}"), |client, _| {
                for (owner, role) in [(n, 1), (n, 2), ((n + 1).min(3), 1)] {
                    let (root_hex, bytes) = self.card(owner, role)?;
                    need(
                        matches!(
                            check(
                                client.contact_payment(Command::VerifyContact {
                                    root_hex,
                                    label: "local enrolled contact".into(),
                                    history_b64: vec![cec_api::encode(&bytes)]
                                }),
                                "S28_VERIFY_CONTACT"
                            )?,
                            Response::Contact { .. }
                        ),
                        "S28_CONTACT_RESPONSE",
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn bootstrap_receivers(&self) -> Check {
        for n in [2, 3] {
            let config = self.config(n, 0, false, false)?;
            let services = self.services(&config)?;
            let mut r = self.a.open(n)?;
            check(
                services.bootstrap(&mut r.wallet, &mut r.view),
                "S28_INITIAL_PROTECTED_SNAPSHOT",
            )?;
        }
        Ok(())
    }
    fn published(&self, n: usize, config: &Value) -> Check<Receiver> {
        let services = self.services(config)?;
        let root = self.a.owner(n);
        let authority = check(services.connect(), "S28_CONNECT")?;
        check(
            authority.check_retained_epoch(&root.join("keyring")),
            "S28_RETAINED_EPOCH",
        )?;
        let identity = read_private(&root.join("keyring/llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S28_WALLET_ID")?;
        let c = self.a.f.genesis.ledger().context();
        let indexed = root.join("wallet/indexed-objects-v2");
        let head = check(
            OpenedJointHead::open_publication(
                &root.join("keyring"),
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    genesis: self.a.f.genesis.ledger().genesis_hash(),
                    profile: c.profile,
                },
                identity,
                authority,
            ),
            "S28_PUBLISHED_HEAD",
        )?;
        let store = check(
            WalletStore::open_joint(&indexed, head),
            "S28_PUBLISHED_WALLET",
        )?;
        let view = check(
            VerifiedIncremental::restore(
                &self.a.f.genesis,
                store.joint_head().map_err(|_| "S28_JOINT_HEAD")?,
                &root.join("public-pages"),
            ),
            "S28_PUBLISHED_VIEW",
        )?;
        Ok(Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root,
        })
    }
    fn send(&self, n: usize, target: u64, label: &str) -> Check {
        let config = self.config(n, target, n != 1, true)?;
        if n == 1 {
            let mut receiver = self.a.open(n)?;
            self.a.advance(&mut receiver, target)?;
        }
        let recipient = self.card(n + 1, 1)?.0;
        let amount = self.amount(n)?;
        self.actor(n, config.clone(), label, |client, actor| {
            let quote = match check(
                client.contact_payment(Command::Quote {
                    root_hex: recipient,
                    amount,
                    memo: "local current payment".into(),
                    request_id: None,
                }),
                "S28_QUOTE",
            )? {
                Response::Quote { quote } => quote,
                _ => return Err("S28_QUOTE_RESPONSE"),
            };
            need(
                quote.amount == amount && quote.fee == self.a.f.genesis.ledger().descriptor().fee(),
                "S28_QUOTE_ACCOUNTING",
            )?;
            let command = check(client.new_contact_command_id(), "S28_COMMAND")?;
            let retained = check(
                client.retain_contact_confirmation(command.clone(), quote),
                "S28_RETAIN_CONFIRM",
            )?;
            save(
                &self.root.join(format!("operation-{n}.json")),
                &json!({"command":command}),
            )?;
            let reply = check(client.deliver_once(&retained), "S28_CONFIRM")?;
            need(
                matches!(
                    reply.status,
                    ResponseStatus::Accepted | ResponseStatus::Observed
                ),
                "S28_CONFIRM_REPLY",
            )?;
            let end = Instant::now() + Duration::from_secs(300);
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "S28_SEND_DEADLINE",
                )?;
                if let Ok(Response::Operation { operation }) =
                    client.contact_payment(Command::Query {
                        command_id: command.clone(),
                    })
                {
                    if let Some(tx) = operation.transaction_id_hex {
                        let address: std::net::SocketAddr = config["release"]["api_address"]
                            .as_str()
                            .ok_or("S28_LOCAL_ADDRESS")?
                            .parse()
                            .map_err(|_| "S28_LOCAL_ADDRESS")?;
                        if let Ok(response) = cec_api::http::post_blocking(
                            address,
                            &cec_api::Request::GetPaymentStatus {
                                tx_id_hex: tx.clone(),
                            },
                            65536,
                            Duration::from_secs(3),
                        ) {
                            if let Ok(data) = response.into_result() {
                                if data["status"] == "CHECKPOINTED" {
                                    save(
                                        &self.root.join(format!("submitted-{n}.json")),
                                        &json!({"command":command,"transaction":tx,"status":data}),
                                    )?;
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        let mut r = self.published(n, &config)?;
        let operations = check(
            r.wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_WORKFLOW",
        )?;
        need(operations.len() == 1, "S28_ONE_OPERATION")?;
        let command = operations[0].native_command;
        public_inspection::capture_sender(&self.a, &mut r, n - 1, command)?;
        let intent = check(r.wallet.store.intent_data(&command), "S28_INTENT")?;
        if n == 2 {
            let prior: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("received-2.json"), 65536)?),
                "S28_PRIOR_RECEIPT",
            )?;
            let nf = hash(prior["nullifier"].as_str().ok_or("S28_PRIOR_NOTE")?)?;
            need(intent.inputs == vec![nf], "S28_GENUINE_RECEIVED_NOTE_INPUT")?;
        }
        Ok(())
    }
    fn observe(&self, n: usize, target: u64, change: bool, label: &str) -> Check {
        let config = self.config(n, target, true, change)?;
        let parent: Value = check(
            serde_json::from_slice(&read_private(
                &self
                    .root
                    .join(format!("submitted-{}.json", if change { n } else { n - 1 })),
                65536,
            )?),
            "S28_EFFECT_ID",
        )?;
        let expected_tx = parent["transaction"]
            .as_str()
            .ok_or("S28_EFFECT_ID")?
            .to_owned();
        self.actor(n, config.clone(), label, |client, actor| {
            let _ = check(
                client.discover_contact_payments(api::MAX_ACTIVITY),
                "S28_DISCOVERY_ADMISSION",
            )?;
            let end = Instant::now() + Duration::from_secs(180);
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "S28_IMPORT_DEADLINE",
                )?;
                if let Ok(response) = client.status_details() {
                    if response.private_scan_height == target {
                        if change {
                            let op: Value = check(
                                serde_json::from_slice(&read_private(
                                    &self.root.join(format!("operation-{n}.json")),
                                    65536,
                                )?),
                                "S28_OPERATION",
                            )?;
                            if let Ok(Response::Operation { operation }) =
                                client.contact_payment(Command::Query {
                                    command_id: op["command"]
                                        .as_str()
                                        .ok_or("S28_OPERATION")?
                                        .into(),
                                })
                            {
                                if operation.display == DisplayState::Sent
                                    && operation.financial == FinancialState::VerifiedFinal
                                {
                                    return Ok(());
                                }
                            }
                        } else {
                            if client.received_spendability(&expected_tx).is_ok_and(|r| {
                                r.included
                                    && r.owned_output_count == 1
                                    && r.witness_verified_output_count == 1
                                    && r.verified_height == target
                            }) {
                                return Ok(());
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        let mut r = self.published(n, &config)?;
        let (notes, locks) = check(r.wallet.store.inspection_notes_and_locks(), "S28_NOTES")?;
        if !change {
            let transaction = check(
                serde_json::from_slice::<Value>(&read_private(
                    &self.root.join(format!("submitted-{}.json", n - 1)),
                    65536,
                )?),
                "S28_PARENT_EFFECT",
            )?;
            let tx = hash(
                transaction["transaction"]
                    .as_str()
                    .ok_or("S28_PARENT_EFFECT")?,
            )?;
            let owned = notes
                .iter()
                .filter(|note| note.origin == tx && !note.internal)
                .collect::<Vec<_>>();
            need(
                owned.len() == 1 && owned[0].value == self.amount(n - 1)? && locks.is_empty(),
                "S28_RECIPIENT_OWNED_NOTE",
            )?;
            check(
                r.wallet.pndr_eligible(&mut r.view, owned[0].nullifier),
                "S28_RECIPIENT_WITNESS",
            )?;
            save(
                &self.root.join(format!("received-{n}.json")),
                &json!({"nullifier":hex::encode(owned[0].nullifier),"commitment":hex::encode(owned[0].commitment),"transaction":hex::encode(tx),"witness_eligible":true,"height":r.view.height()}),
            )?;
        } else {
            need(locks.is_empty(), "S28_TERMINAL_LOCKS")?;
            let tx = hash(&expected_tx)?;
            let change_notes = notes
                .iter()
                .filter(|note| note.origin == tx && note.internal)
                .collect::<Vec<_>>();
            let expected = self
                .amount(n - 1)?
                .checked_sub(self.amount(n)?)
                .and_then(|value| value.checked_sub(self.a.f.genesis.ledger().descriptor().fee()))
                .ok_or("S28_CHANGE_EXPECTATION")?;
            need(
                change_notes.len() == 1 && change_notes[0].value == expected && expected > 0,
                "S28_POSITIVE_EXACT_CHANGE",
            )?;
            check(
                r.wallet
                    .pndr_eligible(&mut r.view, change_notes[0].nullifier),
                "S28_CHANGE_WITNESS",
            )?;
        }
        Ok(())
    }
    fn accounting(&self, target: u64) -> Check {
        let first: Value = check(
            serde_json::from_slice(&read_private(&self.root.join("submitted-1.json"), 65536)?),
            "S28_FIRST_EFFECT",
        )?;
        let second: Value = check(
            serde_json::from_slice(&read_private(&self.root.join("submitted-2.json"), 65536)?),
            "S28_SECOND_EFFECT",
        )?;
        let txs = [
            hash(first["transaction"].as_str().ok_or("S28_EFFECT_ID")?)?,
            hash(second["transaction"].as_str().ok_or("S28_EFFECT_ID")?)?,
        ];
        need(txs[0] != txs[1], "S28_DISTINCT_EFFECTS")?;
        let fee = self.a.f.genesis.ledger().descriptor().fee();
        let mut total = 0u64;
        let mut owned_inputs = Vec::new();
        let mut rows = Vec::new();
        for n in 1..=3 {
            let config = self.config(n, target, true, n < 3)?;
            let mut r = self.published(n, &config)?;
            let services = self.services(&config)?;
            check(
                services.advance_history(
                    &mut r.wallet,
                    &mut r.view,
                    target,
                    Instant::now() + Duration::from_secs(120),
                ),
                "S28_FINAL_AUTHENTIC_HISTORY",
            )?;
            need(r.view.payment_count() == 2, "S28_EXACT_TWO_EFFECTS")?;
            let (notes, locks) = check(
                r.wallet.store.inspection_notes_and_locks(),
                "S28_FINAL_NOTES",
            )?;
            need(locks.is_empty(), "S28_FINAL_NO_LOCKS")?;
            let (status, _, _) = check(r.wallet.runtime_status(), "S28_FINAL_RUNTIME_STATE")?;
            need(
                status.active_ordinary == 0 && status.active_recovery == 0,
                "S28_FINAL_NO_PENDING_OPERATION",
            )?;
            let mut available = 0u64;
            let mut eligible = 0usize;
            for note in &notes {
                if check(r.view.spend(&note.nullifier), "S28_FINAL_SPENT_MARKER")?.is_none() {
                    check(
                        r.wallet.pndr_eligible(&mut r.view, note.nullifier),
                        "S28_FINAL_WITNESS",
                    )?;
                    available = available
                        .checked_add(note.value)
                        .ok_or("S28_FINAL_OVERFLOW")?;
                    eligible += 1;
                }
            }
            let expected = if n < 3 {
                self.amount(n - 1)?
                    .checked_sub(self.amount(n)?)
                    .and_then(|v| v.checked_sub(fee))
                    .ok_or("S28_FINAL_EXPECTATION")?
            } else {
                self.amount(2)?
            };
            need(
                available == expected && eligible == 1 && available > 0,
                "S28_FINAL_OWNERSHIP_AND_CHANGE",
            )?;
            total = total.checked_add(available).ok_or("S28_FINAL_OVERFLOW")?;
            let ops = check(
                r.wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S28_FINAL_OPERATIONS",
            )?;
            need(ops.len() == usize::from(n < 3), "S28_FINAL_OPERATION_COUNT")?;
            if n < 3 {
                let op = &ops[0];
                let intent = check(
                    r.wallet.store.intent_data(&op.native_command),
                    "S28_FINAL_INTENT",
                )?;
                need(intent.inputs.len() == 1, "S28_ONE_REAL_INPUT")?;
                owned_inputs.extend(intent.inputs.clone());
                need(
                    check(r.view.spend(&intent.inputs[0]), "S28_FINAL_REAL_SPEND")?
                        == Some(txs[n - 1]),
                    "S28_FINAL_REAL_INPUT_EFFECT",
                )?;
                need(
                    check(
                        r.wallet.store.pndr_outbox(&op.native_command),
                        "S28_FINAL_OUTBOX",
                    )?
                    .is_some_and(|o| o.tx == txs[n - 1]),
                    "S28_FINAL_EXACT_OUTBOX",
                )?;
                need(
                    check(r.wallet.store.state_data(&txs[n - 1]), "S28_FINAL_STATE")?
                        .is_some_and(|s| s.state == CurrentState::Checkpointed),
                    "S28_FINAL_TERMINAL",
                )?;
            }
            rows.push(json!({"owner":n,"available":available,"eligible_notes":eligible,"locks":locks.len(),"operations":ops.len(),"height":r.view.height()}));
        }
        need(
            owned_inputs.len() == 2
                && owned_inputs[0] != owned_inputs[1]
                && total.checked_add(fee * 2) == Some(self.amount(0)?),
            "S28_CONSERVATION",
        )?;
        save(
            &self.root.join("private-accounting.json"),
            &json!({"height":target,"rows":rows,"issued":self.amount(0)?,"fees":fee*2,"available":total,"ordinary_effects":2,"real_inputs":2,"received_note_linkage":true,"terminal_change_eligible":true}),
        )
    }
    fn retained_audit(&self) -> Check {
        let mut r = self.a.open(1)?;
        let operations = check(
            r.wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_RETAINED_WORKFLOW",
        )?;
        need(operations.len() == 1, "S28_RETAINED_EXACT_OPERATION")?;
        let command = operations[0].native_command;
        let outbox = check(r.wallet.store.pndr_outbox(&command), "S28_RETAINED_OUTBOX")?
            .ok_or("S28_RETAINED_OUTBOX")?;
        let candidate: [u8; 32] = Sha256::digest(&outbox.bytes).into();
        let frames = check(r.wallet.store.pndr_frames(&command), "S28_RETAINED_FRAMES")?;
        let inputs = check(r.wallet.store.intent_data(&command), "S28_RETAINED_INTENT")?.inputs;
        let (_, locks) = check(
            r.wallet.store.inspection_notes_and_locks(),
            "S28_RETAINED_LOCKS",
        )?;
        let published =
            check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?.requires_publication_archive();
        need(
            !published
                && frames.as_ref().is_some_and(|f| f.len() == 2)
                && inputs.len() == 1
                && locks.len() == 1,
            "S28_RETAINED_PRE_BOOTSTRAP_STATE",
        )?;
        let before_head = check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?
            .selection_hash()
            .map_err(|_| "S28_RETAINED_HEAD")?;
        let before_locks = Zeroizing::new(check(
            serde_json::to_vec(&locks),
            "S28_RETAINED_LOCK_ENCODING",
        )?);
        let before_intent = Zeroizing::new(check(
            serde_json::to_vec(&check(
                r.wallet.store.intent_data(&command),
                "S28_RETAINED_INTENT",
            )?),
            "S28_RETAINED_INTENT_ENCODING",
        )?);
        let before_operations = Zeroizing::new(check(
            serde_json::to_vec(&operations),
            "S28_RETAINED_WORKFLOW_ENCODING",
        )?);
        // New diagnostic controls from the retained signed rows. This does not
        // release, retry, reseal or replace the original operation.
        public_inspection::capture_sender(&self.a, &mut r, 0, command)?;
        let work = self.root.join("retained-state-audit-02");
        new_dir(&work)?;
        let archive = work.join("native.archive");
        let descriptor = check(
            pndr_recovery::export_joint(&mut r.wallet.store, &self.a.original(1)?, &archive),
            "S28_RETAINED_FULL_EXPORT",
        )?;
        write_private_new(
            &work.join("descriptor"),
            &check(descriptor.encode(), "S28_RETAINED_DESCRIPTOR")?,
        )?;
        let proof_dispatched = check(
            r.wallet.pndr_owner_proof_dispatched(command),
            "S28_RETAINED_PROOF_IDENTITY",
        )?;
        need(
            check(
                r.wallet.store.pndr_outbox(&command),
                "S28_RETAINED_UNCHANGED_OUTBOX",
            )?
            .is_some_and(|o| <[u8; 32]>::from(Sha256::digest(&o.bytes)) == candidate),
            "S28_RETAINED_UNCHANGED_OUTBOX",
        )?;
        let (_, after_locks) = check(
            r.wallet.store.inspection_notes_and_locks(),
            "S28_RETAINED_LOCKS",
        )?;
        need(
            check(r.wallet.store.pndr_frames(&command), "S28_RETAINED_FRAMES")? == frames
                && check(
                    serde_json::to_vec(&after_locks),
                    "S28_RETAINED_LOCK_ENCODING",
                )? == *before_locks
                && check(
                    serde_json::to_vec(&check(
                        r.wallet.store.intent_data(&command),
                        "S28_RETAINED_INTENT",
                    )?),
                    "S28_RETAINED_INTENT_ENCODING",
                )? == *before_intent
                && check(
                    serde_json::to_vec(&check(
                        r.wallet
                            .store
                            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                        "S28_RETAINED_WORKFLOW",
                    )?),
                    "S28_RETAINED_WORKFLOW_ENCODING",
                )? == *before_operations
                && check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?
                    .selection_hash()
                    .map_err(|_| "S28_RETAINED_HEAD")?
                    == before_head,
            "S28_RETAINED_UNCHANGED_STATE",
        )?;
        save(
            &self.root.join("retained-audit.json"),
            &json!({"signed_candidate_retained":true,"sealed_output_pairs":2,"sealed_frames":4,"input_locks":1,"proof_dispatched":proof_dispatched,"publication_enrolled":published,"archive_bytes":std::fs::metadata(&archive).map_err(|_|"S28_RETAINED_ARCHIVE")?.len(),"candidate_sha256_private":hex::encode(candidate),"selected_j5_plaintext_limit":1367352,"selected_snapshot_sealed_limit":851968,"candidate_frames_locks_intent_workflow_and_head_unchanged":true,"diagnostic_only_no_financial_retry":true}),
        )
    }
    fn privacy(&self, senders: usize, new_work: bool) -> Check {
        let selection = if new_work {
            "new-work-public-artifacts.json"
        } else {
            "public-artifacts.json"
        };
        let manifest: Value = check(
            serde_json::from_slice(&read_private(&self.root.join(selection), 65536)?),
            "S28_PUBLIC_SET",
        )?;
        let entries = manifest["artifacts"].as_array().ok_or("S28_PUBLIC_SET")?;
        need(
            !entries.is_empty() && entries.len() <= 256,
            "S28_PUBLIC_SET_BOUND",
        )?;
        let mut controls = Vec::new();
        for path in (1..=3)
            .map(|n| self.a.owner(n).join("privacy-enrollment.json"))
            .chain((0..senders).map(|h| self.a.f.cases.join(format!("privacy-send-{h}.json"))))
        {
            let corpus: Value = check(
                serde_json::from_slice(&read_private(&path, 512 * 1024)?),
                "S28_PRIVATE_CORPUS",
            )?;
            for value in corpus["values"].as_array().ok_or("S28_PRIVATE_CORPUS")? {
                let bytes: Vec<u8> =
                    check(serde_json::from_value(value.clone()), "S28_PRIVATE_CORPUS")?;
                need(
                    (8..=8192).contains(&bytes.len()),
                    "S28_PRIVATE_CORPUS_BOUND",
                )?;
                controls.push(bytes);
            }
        }
        // Include current root material for the two enrollment-only extra keys,
        // all contact issuer recovery and actual protected snapshot capsules.
        for n in 1..=3 {
            for role in [1, 2] {
                controls.push(
                    read_private(&self.a.owner(n).join(format!("issuer-{role}")), 32)?.to_vec(),
                );
                for name in ["delivery.public", "recovery.public", "key.cipher"] {
                    controls.push(
                        read_private(&self.a.owner(n).join(format!("role-{role}/{name}")), 65536)?
                            .to_vec(),
                    );
                }
            }
        }
        for n in 0..9 {
            let node = self.a.lab.join(format!("validators/v{n:03}"));
            for name in [
                "identity/cec-signing-key.bin",
                "transport-key.bin",
                "metrics-token",
            ] {
                controls.push(read_private(&node.join(name), 4096)?.to_vec());
            }
            for name in ["priv_validator_key.json", "node_key.json"] {
                let raw: Value = check(
                    serde_json::from_slice(&read_private(
                        &node.join("comet-home/config").join(name),
                        4096,
                    )?),
                    "S28_PRIVATE_NATIVE_KEY",
                )?;
                controls.push(check(
                    cec_api::decode(
                        raw["priv_key"]["value"]
                            .as_str()
                            .ok_or("S28_PRIVATE_NATIVE_KEY")?,
                        128,
                    ),
                    "S28_PRIVATE_NATIVE_KEY",
                )?);
            }
        }
        for endpoint in ["p", "q", "r"] {
            for serial in 1..=10 {
                for name in ["capsule", "control"] {
                    let path = self
                        .root
                        .join(endpoint)
                        .join(format!("send/native-{serial}/{name}"));
                    if path
                        .try_exists()
                        .map_err(|_| "S28_PRIVATE_RECOVERY_METADATA")?
                    {
                        let raw = read_private(&path, 65536)?;
                        need(raw.len() >= 32, "S28_PRIVATE_RECOVERY_PREFIX")?;
                        controls.push(raw[..32].to_vec());
                    }
                }
            }
        }
        need(controls.len() <= 640, "S28_CORPUS_COUNT")?;
        let mut total = 0u64;
        for entry in entries {
            let relative = entry["path"].as_str().ok_or("S28_PUBLIC_SET")?;
            let path = Path::new(relative);
            need(
                !path.is_absolute()
                    && path
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "S28_PUBLIC_PATH",
            )?;
            let raw = read_private(&self.root.join(path), 32 * 1024 * 1024)?;
            total += raw.len() as u64;
            need(total <= 128 * 1024 * 1024, "S28_PUBLIC_TOTAL_BOUND")?;
            need(
                hex::encode(Sha256::digest(raw.as_slice()))
                    == entry["sha256"].as_str().ok_or("S28_PUBLIC_PIN")?,
                "S28_PUBLIC_PIN",
            )?;
            public_inspection::scan_bytes(&raw, &controls)?;
            if entry["kind"] == "json" {
                let value: Value = check(serde_json::from_slice(&raw), "S28_PUBLIC_JSON")?;
                public_inspection::scan_json(&value, &controls)?;
            }
        }
        save(
            &self.root.join(if new_work {
                "new-work-privacy-result.json"
            } else {
                "privacy-result.json"
            }),
            &json!({"status":"PASS","selected_artifacts":entries.len(),"bytes_scanned":total,"private_controls":controls.len(),"recipient_change_recovery_checked":true,"base_genesis_prescribed_ciphertext_allowed":true}),
        )
    }
}

#[test]
#[ignore = "authorized fresh S28 native nine-member context and pinned current providers required"]
fn native_lifecycle_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S28_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let run = Run::load()?;
        let phase = std::env::var("CEC_PNDR_S28_PHASE").map_err(|_| "S28_PHASE")?;
        let target = std::env::var("CEC_PNDR_S28_HEIGHT")
            .unwrap_or_else(|_| "0".into())
            .parse::<u64>()
            .map_err(|_| "S28_HEIGHT")?;
        match phase.as_str() {
            "enroll" => run.enroll(),
            "cards" => run.cards(),
            "contacts" => run.verify_contacts(),
            "bootstrap" => run.bootstrap_receivers(),
            "alice-send" => run.send(1, target, "alice-send"),
            "bob-send" => run.send(2, target, "bob-send"),
            "alice-finish" => run.observe(1, target, true, "alice-finish"),
            "bob-receive" => run.observe(2, target, false, "bob-receive"),
            "bob-finish" => run.observe(2, target, true, "bob-finish"),
            "carol-receive" => run.observe(3, target, false, "carol-receive"),
            "accounting" => run.accounting(target),
            "retained-audit" => run.retained_audit(),
            "privacy" => run.privacy(2, false),
            "privacy-setup" => run.privacy(0, false),
            "privacy-retained" => run.privacy(1, false),
            "privacy-new-work" => run.privacy(1, true),
            _ => Err("S28_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S28_PHASE PASS"),
        Err(class) => eprintln!("S28_PHASE FAIL {class}"),
    };
    assert!(result.is_ok(), "S28_PHASE_FAILED");
}
