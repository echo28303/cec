//! Fresh P6 owner composition. Existing setup, actor, protection, import and
//! published-store openers own all monetary and durable transitions.
use crate::{
    pndr_api::{Command, PaymentLeg, Response},
    pndr_owner_runtime::{
        self as runtime, OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings,
    },
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    runtime_client::{ClientError, RuntimeClient},
};
use cec_abci::genesis::ApplicationGenesis;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

const ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
const OWNERS: [&str; 3] = ["s", "r", "q"];
const OWNER_DIRS: [&str; 3] = ["sender", "recipient", "onward"];
const ENDPOINTS: [&str; 3] = ["p", "q", "r"];
type Check<T> = Result<T, &'static str>;
fn ck<T, E>(r: Result<T, E>, code: &'static str) -> Check<T> {
    r.map_err(|_| code)
}
fn need(ok: bool, code: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn id(s: &str) -> Check<[u8; 32]> {
    ck(cec_api::id(s), "P6_ID")
}
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Check<T> {
    ck(
        serde_json::from_slice(&ck(setup::read(path, 4 * 1024 * 1024), "P6_READ")?),
        "P6_JSON",
    )
}
fn save(path: &Path, v: &impl Serialize) -> Check<()> {
    ck(
        setup::write_new(path, &ck(serde_json::to_vec(v), "P6_ENCODE")?),
        "P6_WRITE",
    )
}
fn retain(path: &Path, v: &impl Serialize) -> Check<()> {
    let expected = ck(serde_json::to_vec(v), "P6_ENCODE")?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => need(
            ck(setup::read(path, 4 * 1024 * 1024), "P6_RETAIN_READ")?.as_slice() == expected,
            "P6_RETAINED_VALUE_CHANGED",
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ck(setup::write_new(path, &expected), "P6_RETAIN_WRITE")
        }
        Err(_) => Err("P6_RETAIN_METADATA"),
    }
}
fn dir(path: &Path) -> Check<()> {
    if path.exists() {
        ck(setup::private_directory(path), "P6_DIRECTORY")
    } else {
        ck(setup::new_directory(path), "P6_NEW_DIRECTORY")
    }
}
fn pin(path: &Path) -> Check<PinnedFile> {
    let bytes = ck(setup::read(path, 32 * 1024 * 1024), "P6_PIN_READ")?;
    Ok(PinnedFile {
        path: path.into(),
        sha256_hex: hex::encode(Sha256::digest(bytes.as_slice())),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    height: u64,
    owner: usize,
    #[serde(default)]
    change: bool,
    #[serde(default)]
    payment: Option<String>,
    #[serde(default)]
    transaction: Option<String>,
}
struct Journey {
    root: PathBuf,
    native: PathBuf,
    manifest: Value,
    roles: Value,
    genesis: Arc<ApplicationGenesis>,
}
impl Journey {
    fn load() -> Check<Self> {
        let root = PathBuf::from(ROOT);
        ck(setup::private_directory(&root), "P6_ROOT")?;
        let native = root.join("native");
        let manifest: Value = read(&native.join("manifest.json"))?;
        let runtime: Value = read(&root.join("runtime.json"))?;
        need(
            runtime["schema"] == "cec-dpos-s05-p6-runtime-v1"
                && runtime["native_directory"].as_str() == native.to_str(),
            "P6_RUNTIME",
        )?;
        let roles = runtime["roles"].clone();
        let helper: PinnedFile = ck(serde_json::from_value(roles["helper"].clone()), "P6_HELPER")?;
        ck(helper.worker(), "P6_HELPER_PIN")?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "P6_PROFILE",
        )?;
        let genesis = ck(
            ApplicationGenesis::load_dpos_p6_local_with_cancel(
                &helper.path,
                &native.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("P6_MANIFEST")?)?,
                id(manifest["config_hash_hex"].as_str().ok_or("P6_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &ck(
                    setup::read(&native.join("pndr-local-authorization.json"), 262144),
                    "P6_PERMIT",
                )?,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1800),
            ),
            "P6_GENESIS",
        )?;
        need(
            genesis.ledger().descriptor().members().len() == 4
                && genesis.ledger().descriptor().dpos_enabled(),
            "P6_FIXED_FOUR",
        )?;
        Ok(Self {
            root,
            native,
            manifest,
            roles,
            genesis: Arc::new(genesis),
        })
    }
    fn role(&self, name: &str) -> Check<PinnedFile> {
        let p: PinnedFile = ck(serde_json::from_value(self.roles[name].clone()), "P6_ROLE")?;
        ck(p.worker(), "P6_ROLE_PIN")?;
        Ok(p)
    }
    fn owner(&self, n: usize) -> PathBuf {
        self.root.join("w").join(OWNER_DIRS[n])
    }
    fn request(&self, n: usize) -> CreateWallet {
        CreateWallet {
            command_id: [n as u8 + 1; 16],
            directory: self.owner(n),
            transport: TransportMode::Off,
        }
    }
    fn create(&self) -> Check<Value> {
        let helper = self.role("helper")?;
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper.path,
            engine_genesis: &self.native.join("engine-genesis.json"),
            history_blocks: &self.root.join("history"),
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: id(&archive.sha256_hex)?,
            },
        };
        for n in 0..3 {
            let result = ck(setup::create_wallet(&self.request(n), &env), "P6_CREATE")?;
            need(
                result.state == SetupState::AwaitingServiceProtection,
                "P6_AWAITING_PROTECTION",
            )?;
        }
        Ok(json!({"status":"OWNERS_AWAITING_REAL_PROTECTION","owners":3}))
    }
    fn card(&self, n: usize, change: bool) -> Check<(String, Vec<u8>)> {
        let raw = ck(
            setup::read(
                &self.owner(n).join(if change {
                    "change-bundle"
                } else {
                    "receive-bundle"
                }),
                16384,
            ),
            "P6_CARD",
        )?;
        need(
            raw.starts_with(b"PNDRS08B\x02") && raw.len() >= 43,
            "P6_CARD_FORMAT",
        )?;
        Ok((hex::encode(&raw[11..43]), raw.to_vec()))
    }
    fn settings(&self, n: usize, change: bool, setup_mode: bool) -> Check<Value> {
        let owner = self.owner(n);
        let endpoint = self.root.join(ENDPOINTS[n]);
        let mut recipients = serde_json::Map::new();
        for other in 0..3 {
            if other == n {
                continue;
            }
            let key = self.owner(other).join("receive-key.cipher");
            let locator = hex::encode(Sha256::digest(
                ck(setup::read(&key, 65536), "P6_RECIPIENT_KEY")?.as_slice(),
            ));
            recipients.insert(locator.clone(), json!({"enrollment":pin(&endpoint.join("routes").join(locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
        }
        let funding: Value = read(&self.root.join("service-origin.json"))?;
        let required = funding["unix_seconds"]
            .as_u64()
            .ok_or("P6_SERVICE_ORIGIN")?
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1)
            .ok_or("P6_HORIZON")?;
        let mut v = json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":pin(&self.root.join("provider-setup-plan"))?,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&endpoint.join("own-receive-enrollment"))?,
            "writer_context":pin(&endpoint.join("writer-context"))?,"original":pin(&owner.join("original"))?,"recovery_backend":pin(&owner.join("recovery-backend"))?,
            "clock":self.root.join("clock"),"recipients":recipients,"sender_key_cipher":pin(&owner.join("change-key.cipher"))?,
            "discovery_original":pin(&endpoint.join(if change {"sender-original"} else {"own-receive-original"}))?,
            "discovery_key_cipher":pin(&owner.join(if change {"change-key.cipher"} else {"receive-key.cipher"}))?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":required});
        if !setup_mode && !change {
            v["current_discovery_worker"] = ck(
                serde_json::to_value(self.role("current_discovery")?),
                "P6_DISCOVERY_ROLE",
            )?;
        }
        Ok(v)
    }
    fn protect(&self) -> Check<Value> {
        let helper = self.role("helper")?;
        let archive = self.role("archive")?;
        let engine = self.native.join("engine-genesis.json");
        let history = self.root.join("history");
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper.path,
            engine_genesis: &engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: id(&archive.sha256_hex)?,
            },
        };
        for n in 0..3 {
            let trust = self.genesis.initialization_trust();
            let source = crate::pndr_owner_restore::CurrentHistorySourceV2 {
                schema: crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: "dpos-p6-local-v1".into(),
                source: crate::pndr_owner_restore::OriginalHistorySource {
                    schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
                    engine_genesis_sha256_hex: hex::encode(self.genesis.engine_sha256()),
                    address: ck(
                        self.manifest["validators"][0]["api_address"]
                            .as_str()
                            .ok_or("P6_API")?
                            .parse(),
                        "P6_API",
                    )?,
                },
                genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                proof_hex: hex::encode(trust.genesis.proof),
                policy_hex: hex::encode(trust.genesis.policy),
                descriptor_hex: hex::encode(trust.descriptor),
                local_authorization_b64: cec_api::encode(&ck(
                    setup::read(&self.native.join("pndr-local-authorization.json"), 262144),
                    "P6_PERMIT",
                )?),
            };
            let history_trust = self.owner(n).join("history-trust");
            retain(&history_trust, &source)?;
            let settings: ServiceSettings = ck(
                serde_json::from_value(self.settings(n, false, true)?),
                "P6_SETUP_SERVICES",
            )?;
            let protected = ck(
                setup::protect_wallet(&self.request(n), &env, settings, history_trust),
                "P6_PROTECT",
            )?;
            let kit = self.owner(n).join("original-kit");
            match protected.status().state {
                SetupState::SaveRecoveryKit => {
                    ck(
                        protected.save_recovery_kit(kit.clone()),
                        "P6_SAVE_ORIGINAL_KIT",
                    )?;
                }
                SetupState::CheckSavedKit | SetupState::ReadyToReceive => (),
                _ => return Err("P6_PROTECTION_STATE"),
            }
            ck(protected.check_saved_kit(kit), "P6_CHECK_ORIGINAL_KIT")?;
            need(
                protected.status().state == SetupState::ReadyToReceive
                    && protected.status().service_protection_verified,
                "P6_TWO_COPY_SETUP",
            )?;
        }
        Ok(json!({"status":"ORIGINAL_KITS_CHECKED","owners":3,"actual_two_copy_protection":true}))
    }
    fn config(&self, input: &Input) -> Check<Value> {
        let n = input.owner;
        let owner = self.owner(n);
        let c = self.genesis.ledger().context();
        Ok(
            json!({"schema":runtime::SCHEMA,"owner_root":self.root,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),
            "socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,false)?.0,"own_change_root_hex":self.card(n,true)?.0,
            "engine_genesis":pin(&self.native.join("engine-genesis.json"))?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,
            "history_blocks":self.root.join("history"),"public_pages":owner.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":self.settings(n,input.change,false)?,"release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][n]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":1800,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":input.height}),
        )
    }
    fn actor<T>(
        &self,
        input: &Input,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        let config: OwnerRuntimeConfig = ck(
            serde_json::from_value(self.config(input)?),
            "P6_OWNER_CONFIG",
        )?;
        let actor = ck(OwnerRuntimeHandle::start(config), "P6_OWNER_START")?;
        let result = (|| {
            let clientdir = self.owner(input.owner).join("client");
            dir(&clientdir)?;
            let client = ck(
                RuntimeClient::open(
                    &self.root.join(format!("owner-{}.sock", input.owner)),
                    &clientdir,
                ),
                "P6_CLIENT",
            )?;
            action(&client, &actor)
        })();
        let report = ck(actor.stop(), "P6_OWNER_STOP")?;
        eprintln!(
            "DPOS_P6_ACTOR proof_jobs={} network_jobs={} terminal={} stage={}",
            report.proof_jobs_started,
            report.network_jobs_started,
            report.terminal_error.unwrap_or("none"),
            report.terminal_stage.unwrap_or("none")
        );
        need(report.terminal_error.is_none(), "P6_OWNER_TERMINAL")?;
        result
    }
    fn contacts(&self, input: &Input) -> Check<Value> {
        self.actor(input, |client, _| {
            for (n, change) in [
                (input.owner, false),
                (input.owner, true),
                ((input.owner + 1).min(2), false),
            ] {
                let (root, raw) = self.card(n, change)?;
                let command = Command::VerifyContact {
                    root_hex: root.clone(),
                    label: "P6 independently enrolled owner".into(),
                    history_b64: vec![cec_api::encode(&raw)],
                };
                let end = Instant::now() + Duration::from_secs(180);
                let mut result = client.contact_payment(command.clone());
                while matches!(result, Err(ClientError::UnknownQueryOriginal))
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(200));
                    result = client.contact_payment(Command::Contact {
                        root_hex: root.clone(),
                    });
                }
                need(
                    ck(result, "P6_CONTACT")?.valid_for(&command),
                    "P6_CONTACT_BINDING",
                )?;
            }
            Ok(json!({"status":"CURRENT_CONTACTS_CHECKED","owner":OWNERS[input.owner]}))
        })
    }
    fn inspect(&self, input: &Input) -> Check<Value> {
        let path = self.owner(input.owner).join(format!(
            "inspection-{}-{}.json",
            input.height,
            if input.change { "change" } else { "receive" }
        ));
        let config = self.config(input)?;
        if path.exists() {
            need(read::<Value>(&path)? == config, "P6_INSPECTION_CHANGED")?;
        } else {
            save(&path, &config)?;
        }
        let (mut owner, services) = ck(
            crate::dpos_i5_native::open_with_services(&path),
            "P6_OPEN_PUBLISHED",
        )?;
        let target = input.height.max(owner.view.height());
        ck(
            services.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                Instant::now() + Duration::from_secs(1800),
            ),
            "P6_SIGNED_HISTORY",
        )?;
        let mut notes = Vec::new();
        for note in ck(owner.wallet.store.nam_notes(None, 32), "P6_NOTES")? {
            let opening = ck(note.opening(), "P6_OPENING")?;
            let eligible = owner
                .wallet
                .pndr_eligible(&mut owner.view, note.nullifier)
                .is_ok();
            notes.push(json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"origin":hex::encode(note.origin),"position":note.position,"asset":hex::encode(opening.asset),"amount":opening.amount,"eligible":eligible,"spent":ck(owner.view.spend(&note.nullifier),"P6_SPEND")?.is_some()}));
        }
        let mut payments = Vec::new();
        for i in 0..owner.view.payment_count() {
            let row = ck(owner.view.payment(i), "P6_PAYMENT")?;
            let candidate = ck(
                cec_nam::operation::Candidate::decode(&row.payment),
                "P6_PAYMENT_BYTES",
            )?;
            if input
                .transaction
                .as_deref()
                .is_none_or(|tx| tx == hex::encode(row.tx))
            {
                payments.push(json!({"transaction":hex::encode(row.tx),"height":row.height,"fee":candidate.body.fee,"ordinary_transfer":matches!(candidate.body.kind,cec_nam::operation::Kind::Transfer),"nullifiers":candidate.body.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"outputs":candidate.body.outputs.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>()}));
            }
        }
        let mut operations = Vec::new();
        for operation in ck(
            owner.wallet.store.pndr_workflow_operations(None, 32),
            "P6_OPERATIONS",
        )? {
            let native = operation.native_command;
            let intent =
                if ck(owner.wallet.store.intent_state(&native), "P6_INTENT_STATE")?.is_some() {
                    Some(ck(owner.wallet.store.intent_data(&native), "P6_INTENT")?)
                } else {
                    None
                };
            let outbox = ck(owner.wallet.store.pndr_outbox(&native), "P6_OUTBOX")?;
            operations.push(json!({"command":hex::encode(operation.command),"native_command":hex::encode(native),"inputs":intent.map(|i|i.inputs.iter().map(hex::encode).collect::<Vec<_>>()),"transaction":outbox.map(|o|hex::encode(o.tx)),"initial_protection":ck(owner.wallet.store.pndr_workflow_initial_protection(&native),"P6_PROTECTION")?}));
        }
        Ok(
            json!({"owner":OWNERS[input.owner],"height":owner.view.height(),"state_hash":hex::encode(owner.view.state_hash()),"tree_root":hex::encode(owner.view.root()),"tree_size":owner.view.tree_size(),"private_generation":owner.wallet.store.generation(),"notes":notes,"payments":payments,"operations":operations,"published_original_reopened":true}),
        )
    }
    fn exact_funding(&self, input: &Input, amount: u64) -> Check<[u8; 32]> {
        let state = self.inspect(input)?;
        let notes = state["notes"]
            .as_array()
            .ok_or("P6_NOTES")?
            .iter()
            .filter(|n| {
                n["asset"] == hex::encode(cec_nam::note::NATIVE)
                    && n["eligible"] == true
                    && n["spent"] == false
            })
            .collect::<Vec<_>>();
        need(
            notes.len() == 1 && notes[0]["amount"] == amount,
            "P6_EXACT_SOLE_INPUT",
        )?;
        if input.owner == 1 {
            let original: Value = read(&self.root.join("T-received.json"))?;
            need(
                original["nullifier"] == notes[0]["nullifier"]
                    && original["commitment"] == notes[0]["commitment"]
                    && original["origin"] == notes[0]["origin"],
                "P6_EXACT_RECEIVED_INPUT",
            )?;
        }
        id(notes[0]["nullifier"].as_str().ok_or("P6_NULLIFIER")?)
    }
    fn send(&self, input: &Input, continuation: bool) -> Check<Value> {
        let (label, from, to, amount, funding) = match input.payment.as_deref() {
            Some("T") => ("T", 0, 1, 100, 1000),
            Some("V") => ("V", 1, 2, 40, 100),
            _ => return Err("P6_PAYMENT_LABEL"),
        };
        need(input.owner == from && !input.change, "P6_SENDER")?;
        let path = self.root.join(format!("{label}-intent.json"));
        // A timeout never creates a replacement quote or candidate. A retained
        // command is observed through its original receipt by the continue stage.
        need(
            path.exists() == continuation,
            "P6_RETAINED_COMMAND_REQUIRES_CONTINUE",
        )?;
        let nf = if continuation {
            id(read::<Value>(&path)?["exact_input_nullifier"]
                .as_str()
                .ok_or("P6_RETAINED_INPUT")?)?
        } else {
            self.exact_funding(input, funding)?
        };
        let result=self.actor(input,|client,actor|{
            let legs=vec![PaymentLeg{root_hex:self.card(to,false)?.0,asset_hex:hex::encode(cec_nam::note::NATIVE),amount}];
            let retained=if continuation {
                let saved:Value=read(&path)?;
                let command=saved["command"].as_str().ok_or("P6_RETAINED_COMMAND")?;
                let retained=ck(client.load(command),"P6_LOAD_ORIGINAL")?;
                need(retained.command_id()==Some(command)&&saved["local_request_id"]==retained.local_request_id()&&saved["request_sha256"]==retained.request_sha256_hex()&&saved["fee"]==7&&saved["recipient_amount"]==amount,"P6_ORIGINAL_BINDING")?;
                retained
            } else {
                let command=Command::Quote{legs:legs.clone(),fee:7,memo:format!("P6 {label} exact native input"),request_id:None};
                let response=ck(client.contact_payment(command.clone()),"P6_QUOTE")?;need(response.valid_for(&command),"P6_QUOTE_BINDING")?;
                let Response::Quote{quote}=response else{return Err("P6_QUOTE_KIND")};
                let command_id=ck(client.new_contact_command_id(),"P6_COMMAND")?;
                let retained=ck(client.retain_contact_confirmation(command_id.clone(),quote),"P6_RETAIN_CONFIRM")?;
                save(&path,&json!({"command":command_id,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"exact_input_nullifier":hex::encode(nf),"fee":7,"recipient_amount":amount}))?;
                retained
            };
            let command_id=retained.command_id().ok_or("P6_COMMAND")?;
            // The durable attempted receipt survives missing/deferred replies.
            let delivery=if continuation {client.continue_original_contact_payment(&retained)} else {client.deliver_once(&retained)};
            if matches!(delivery,Err(ClientError::Invalid|ClientError::Context|ClientError::PrivatePath|ClientError::PrivateFile)){return Err("P6_CONFIRM_BINDING");}
            let end=Instant::now()+Duration::from_secs(1800);
            loop {
                need(!actor.is_finished()&&Instant::now()<end,"P6_PAYMENT_OBSERVATION_DEADLINE")?;
                if let Ok(reply)=client.query_original(&retained) {
                    if let Some(Response::Operation{operation})=reply.contact_payment {
                        need(operation.legs==legs&&operation.fee==Some(7),"P6_OPERATION_BINDING")?;
                        if let Some(tx)=operation.transaction_id_hex {
                            if let Ok(reply)=cec_api::http::post_blocking(ck(self.manifest["validators"][from]["api_address"].as_str().ok_or("P6_API")?.parse(),"P6_API")?,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,Duration::from_secs(3)) {
                                if reply.into_result().is_ok_and(|r|r["status"]=="CHECKPOINTED") {return Ok(json!({"payment":label,"transaction":tx,"command":command_id,"exact_input_nullifier":hex::encode(nf),"scope":"node_hint_signed_import_follows"}));}
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        // Inspect the maintained intent after the actor has released its lease.
        // Amount-only checks cannot establish the received-note input identity.
        let state = self.inspect(input)?;
        let command = result["command"].as_str().ok_or("P6_COMMAND")?;
        let operations = state["operations"].as_array().ok_or("P6_OPERATIONS")?;
        let operation = operations
            .iter()
            .find(|o| o["command"] == command)
            .ok_or("P6_ORIGINAL_OPERATION")?;
        need(
            operation["inputs"] == json!([hex::encode(nf)])
                && operation["transaction"] == result["transaction"]
                && operation["initial_protection"] == true,
            "P6_EXACT_PROTECTED_INPUT",
        )?;
        Ok(result)
    }
    fn receive(&self, input: &Input, duplicate: bool) -> Check<Value> {
        if input.change {
            // The sender's ordinary signed-history reconciliation imports its
            // retained change and retires the exact original input lock. Change
            // is not new incoming discovery work after this has completed.
            return self.inspect(input);
        }
        self.actor(input, |client, actor| {
            let end = Instant::now() + Duration::from_secs(1800);
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "P6_IMPORT_DEADLINE",
                )?;
                match client.discover_contact_payments(crate::pndr_api::MAX_ACTIVITY) {
                    Ok(reply) => match reply.status {
                        crate::runtime_ipc::ResponseStatus::Observed => match reply.contact_payment
                        {
                            Some(Response::Discovery { new_payments, .. })
                                if new_payments > 0 || duplicate =>
                            {
                                return Ok(());
                            }
                            Some(Response::Discovery { .. }) => (),
                            _ => return Err("P6_DISCOVERY_REPLY"),
                        },
                        crate::runtime_ipc::ResponseStatus::Refused
                        | crate::runtime_ipc::ResponseStatus::Stopped => {
                            return Err("P6_DISCOVERY_REFUSED");
                        }
                        _ => (),
                    },
                    Err(
                        ClientError::UnknownQueryOriginal
                        | ClientError::Deferred
                        | ClientError::Io
                        | ClientError::Busy,
                    ) => (),
                    Err(_) => return Err("P6_DISCOVERY_CLIENT"),
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        let state = self.inspect(input)?;
        if input.owner == 1 && !input.change && input.payment.as_deref() == Some("T") {
            let tx = input.transaction.as_deref().ok_or("P6_T_TRANSACTION")?;
            let notes = state["notes"]
                .as_array()
                .ok_or("P6_NOTES")?
                .iter()
                .filter(|n| {
                    n["origin"] == tx
                        && n["amount"] == 100
                        && n["eligible"] == true
                        && n["spent"] == false
                })
                .collect::<Vec<_>>();
            need(notes.len() == 1, "P6_RECEIVED_T_ASSOCIATION")?;
            retain(&self.root.join("T-received.json"), notes[0])?;
        }
        Ok(state)
    }
    fn reopen(&self, input: &Input) -> Check<Value> {
        need(input.owner == 1, "P6_REOPEN_RECIPIENT")?;
        // A separate actor lifetime uses the unchanged published config and
        // original selected head, keyring, grants and client journal.
        self.actor(input, |_, _| Ok(()))?;
        let mut state = self.inspect(input)?;
        state["original_owner_runtime_reopened"] = true.into();
        Ok(state)
    }
}

pub fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    need(
        input.is_absolute()
            && output.is_absolute()
            && input.starts_with(ROOT)
            && output.starts_with(ROOT),
        "P6_ABSOLUTE_PATHS",
    )?;
    let input: Input = read(input)?;
    need(
        input.owner < 3
            && input.height > 0
            && input.height <= cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT,
        "P6_INPUT",
    )?;
    let run = Journey::load()?;
    let value = match stage {
        "create" => run.create()?,
        "protect" => run.protect()?,
        "config" => run.config(&input)?,
        "contacts" => run.contacts(&input)?,
        "send" => run.send(&input, false)?,
        "continue" => run.send(&input, true)?,
        "receive" => run.receive(&input, false)?,
        "discover-again" => run.receive(&input, true)?,
        "status" => run.inspect(&input)?,
        "reopen" => run.reopen(&input)?,
        _ => return Err("P6_STAGE"),
    };
    save(output, &value)?;
    Ok(value)
}
