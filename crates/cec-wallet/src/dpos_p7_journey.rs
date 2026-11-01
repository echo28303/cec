//! Shared original-owner composition for separately admitted P7 and P9 journeys.
//! The normal wallet, signed history and guarded native path own every effect.
use crate::{
    pndr_owner_runtime::{self as runtime, PinnedFile, ServiceSettings},
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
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
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
const OWNER_DIRS: [&str; 1] = ["operator"];
const ENDPOINTS: [&str; 1] = ["p"];
type Check<T> = Result<T, &'static str>;
fn ck<T, E>(r: Result<T, E>, code: &'static str) -> Check<T> {
    r.map_err(|_| code)
}
fn need(ok: bool, code: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn id(s: &str) -> Check<[u8; 32]> {
    ck(cec_api::id(s), "P7_ID")
}
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Check<T> {
    ck(
        serde_json::from_slice(&ck(setup::read(path, 4 * 1024 * 1024), "P7_READ")?),
        "P7_JSON",
    )
}
fn save(path: &Path, v: &impl Serialize) -> Check<()> {
    ck(
        setup::write_new(path, &ck(serde_json::to_vec(v), "P7_ENCODE")?),
        "P7_WRITE",
    )
}
fn retain(path: &Path, v: &impl Serialize) -> Check<()> {
    let expected = ck(serde_json::to_vec(v), "P7_ENCODE")?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => need(
            ck(setup::read(path, 4 * 1024 * 1024), "P7_RETAIN_READ")?.as_slice() == expected,
            "P7_RETAINED_VALUE_CHANGED",
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ck(setup::write_new(path, &expected), "P7_RETAIN_WRITE")
        }
        Err(_) => Err("P7_RETAIN_METADATA"),
    }
}
fn pin(path: &Path) -> Check<PinnedFile> {
    let bytes = ck(setup::read(path, 32 * 1024 * 1024), "P7_PIN_READ")?;
    Ok(PinnedFile {
        path: path.into(),
        sha256_hex: hex::encode(Sha256::digest(bytes.as_slice())),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    height: u64,
    #[serde(default)]
    command: Option<Value>,
}
struct Journey {
    root: PathBuf,
    native: PathBuf,
    manifest: Value,
    roles: Value,
    genesis: Arc<ApplicationGenesis>,
    p9: bool,
}
impl Journey {
    fn load(p9: bool) -> Check<Self> {
        let root = PathBuf::from(if p9 {
            cec_core::pndr_p9_binding::RUN_ROOT
        } else {
            ROOT
        });
        ck(setup::private_directory(&root), "P7_ROOT")?;
        let native = root.join("native");
        let manifest: Value = read(&native.join("manifest.json"))?;
        let runtime: Value = read(&root.join("runtime.json"))?;
        need(
            runtime["schema"]
                == if p9 {
                    "cec-dpos-s05-p9-runtime-v1"
                } else {
                    "cec-dpos-s05-p7-runtime-v1"
                }
                && runtime["native_directory"].as_str() == native.to_str(),
            "P7_RUNTIME",
        )?;
        let roles = runtime["roles"].clone();
        let helper: PinnedFile = ck(serde_json::from_value(roles["helper"].clone()), "P7_HELPER")?;
        ck(helper.worker(), "P7_HELPER_PIN")?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "P7_PROFILE",
        )?;
        let loader = if p9 {
            ApplicationGenesis::load_dpos_p9_local_with_cancel
        } else {
            ApplicationGenesis::load_dpos_p7_local_with_cancel
        };
        let genesis = ck(
            loader(
                &helper.path,
                &native.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("P7_MANIFEST")?)?,
                id(manifest["config_hash_hex"].as_str().ok_or("P7_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &ck(
                    setup::read(&native.join("pndr-local-authorization.json"), 262144),
                    "P7_PERMIT",
                )?,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1800),
            ),
            "P7_GENESIS",
        )?;
        need(
            genesis.ledger().descriptor().members().len() == 4
                && genesis.ledger().descriptor().dpos_enabled(),
            "P7_FIXED_FOUR",
        )?;
        Ok(Self {
            root,
            native,
            manifest,
            roles,
            genesis: Arc::new(genesis),
            p9,
        })
    }
    fn role(&self, name: &str) -> Check<PinnedFile> {
        let p: PinnedFile = ck(serde_json::from_value(self.roles[name].clone()), "P7_ROLE")?;
        ck(p.worker(), "P7_ROLE_PIN")?;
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
        for n in 0..1 {
            let result = ck(setup::create_wallet(&self.request(n), &env), "P7_CREATE")?;
            need(
                result.state == SetupState::AwaitingServiceProtection,
                "P7_AWAITING_PROTECTION",
            )?;
        }
        Ok(json!({"status":"OWNERS_AWAITING_REAL_PROTECTION","owners":1}))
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
            "P7_CARD",
        )?;
        need(
            raw.starts_with(b"PNDRS08B\x02") && raw.len() >= 43,
            "P7_CARD_FORMAT",
        )?;
        Ok((hex::encode(&raw[11..43]), raw.to_vec()))
    }
    fn settings(&self, n: usize, change: bool, setup_mode: bool) -> Check<Value> {
        let owner = self.owner(n);
        let endpoint = self.root.join(ENDPOINTS[n]);
        // The original setup API protects the base outgoing receive key even
        // for a self-owned claim. P7's base recipient is this same owner.
        let key = owner.join("receive-key.cipher");
        let locator = hex::encode(Sha256::digest(
            ck(setup::read(&key, 65536), "P7_OWN_RECEIVE_KEY")?.as_slice(),
        ));
        let mut recipients = serde_json::Map::<String, Value>::new();
        recipients.insert(locator, json!({"enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"key_cipher":pin(&key)?}));
        let funding: Value = read(&self.root.join("service-origin.json"))?;
        let required = funding["unix_seconds"]
            .as_u64()
            .ok_or("P7_SERVICE_ORIGIN")?
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1)
            .ok_or("P7_HORIZON")?;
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
                "P7_DISCOVERY_ROLE",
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
        for n in 0..1 {
            let trust = self.genesis.initialization_trust();
            let source = crate::pndr_owner_restore::CurrentHistorySourceV2 {
                schema: crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: if self.p9 {
                    "dpos-p9-local-v1"
                } else {
                    "dpos-p7-local-v1"
                }
                .into(),
                source: crate::pndr_owner_restore::OriginalHistorySource {
                    schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
                    engine_genesis_sha256_hex: hex::encode(self.genesis.engine_sha256()),
                    address: ck(
                        self.manifest["validators"][0]["api_address"]
                            .as_str()
                            .ok_or("P7_API")?
                            .parse(),
                        "P7_API",
                    )?,
                },
                genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                proof_hex: hex::encode(trust.genesis.proof),
                policy_hex: hex::encode(trust.genesis.policy),
                descriptor_hex: hex::encode(trust.descriptor),
                local_authorization_b64: cec_api::encode(&ck(
                    setup::read(&self.native.join("pndr-local-authorization.json"), 262144),
                    "P7_PERMIT",
                )?),
            };
            let history_trust = self.owner(n).join("history-trust");
            retain(&history_trust, &source)?;
            let settings: ServiceSettings = ck(
                serde_json::from_value(self.settings(n, false, true)?),
                "P7_SETUP_SERVICES",
            )?;
            let protected = ck(
                setup::protect_wallet(&self.request(n), &env, settings, history_trust),
                "P7_PROTECT",
            )?;
            let kit = self.owner(n).join("original-kit");
            match protected.status().state {
                SetupState::SaveRecoveryKit => {
                    ck(
                        protected.save_recovery_kit(kit.clone()),
                        "P7_SAVE_ORIGINAL_KIT",
                    )?;
                }
                SetupState::CheckSavedKit | SetupState::ReadyToReceive => (),
                _ => return Err("P7_PROTECTION_STATE"),
            }
            ck(protected.check_saved_kit(kit), "P7_CHECK_ORIGINAL_KIT")?;
            need(
                protected.status().state == SetupState::ReadyToReceive
                    && protected.status().service_protection_verified,
                "P7_TWO_COPY_SETUP",
            )?;
        }
        Ok(json!({"status":"ORIGINAL_KITS_CHECKED","owners":1,"actual_two_copy_protection":true}))
    }
    fn config(&self, input: &Input) -> Check<Value> {
        let n = 0;
        let owner = self.owner(n);
        let c = self.genesis.ledger().context();
        Ok(
            json!({"schema":runtime::SCHEMA,"owner_root":self.root,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),
            "socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,false)?.0,"own_change_root_hex":self.card(n,true)?.0,
            "engine_genesis":pin(&self.native.join("engine-genesis.json"))?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,
            "history_blocks":self.root.join("history"),"public_pages":owner.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":self.settings(n,false,false)?,"release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][0]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":1800,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":input.height}),
        )
    }
    fn inspect_owner(&self, owner: &mut crate::CurrentWallet) -> Check<Value> {
        let status = ck(
            owner.dpos_command(crate::dpos_owner::Command::Status),
            "P7_CLAIM_STATUS",
        )?;
        let mut candidates = Vec::new();
        for plan in ck(owner.wallet.store.dpos_plans(), "P7_PLANS")? {
            let statement = ck(plan.public(), "P7_PLAN_PUBLIC")?;
            if let Some(retained) = ck(owner.wallet.store.dpos_candidate(&plan.id), "P7_CANDIDATE")?
            {
                let raw = ck(
                    cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE),
                    "P7_CANDIDATE_BYTES",
                )?;
                let candidate = ck(
                    cec_nam::operation::Candidate::decode(&raw),
                    "P7_CANDIDATE_DECODE",
                )?;
                let selection = statement.commission_selection.map(
                    |s| json!({"predecessor":s.predecessor,"through_height":s.through_height}),
                );
                candidates.push(json!({"plan":hex::encode(plan.id),"transaction":hex::encode(retained.id),
                    "candidate_sha256":hex::encode(Sha256::digest(&raw)),"proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
                    "statement_sha256":hex::encode(Sha256::digest(ck(statement.encode(),"P7_STATEMENT")?)),
                    "action":statement.action as u8,"source":hex::encode(statement.entitlement),
                    "selection":selection,"reserve_selection":statement.reserve_selection.map(|s|json!({"pool":hex::encode(s.pool),"predecessor":s.predecessor})),
                    "units":statement.outputs.first().map(|(_,m)|m.units.get()),
                    "pool":statement.reserve_selection.map(|s|hex::encode(s.pool)).or_else(||statement.outputs.first().map(|(_,m)|hex::encode(m.pool))),
                    "outputs":statement.outputs.len(),"output_commitment":statement.outputs.first().map(|(c,_)|hex::encode(c.bytes()))}));
            }
        }
        let mut credits = Vec::new();
        let state = ck(owner.view.staking(), "P7_STAKING")?.ok_or("P7_STAKING")?;
        for pool in state.pool_ids() {
            for credit in ck(state.commission_credits(pool), "P7_CREDITS")?.values() {
                credits.push(json!({"pool":hex::encode(pool),"quote":hex::encode(credit.identity),"from_height":credit.from_height,
                    "through_height":credit.through_height,"applied_height":credit.applied_height,"after_reward":credit.after_reward,
                    "units":credit.metadata.units.get()}));
            }
        }
        let head = ck(owner.wallet.store.joint_head(), "P7_JOINT_HEAD")?;
        let selected = ck(head.selection_hash(), "P7_SELECTION")?;
        let authority = head
            .publication_authority()
            .ok_or("P7_PUBLICATION_AUTHORITY")?;
        need(
            ck(authority.verified_current_head(), "P7_PROTECTED_CURRENT")? == selected,
            "P7_CURRENT_SELECTION",
        )?;
        ck(authority.check_current(selected), "P7_CURRENT_PROTECTION")?;
        Ok(
            json!({"height":owner.view.height(),"state_hash":hex::encode(owner.view.state_hash()),"tree_root":hex::encode(owner.view.root()),
            "tree_size":owner.view.tree_size(),"private_generation":owner.wallet.store.generation(),"claims":status["claims"],"plans":status["plans"],
            "candidates":candidates,"credits":credits,"reserve_results":status["reserve_results"],"published_original_reopened":true,"current_protection_verified":true,
            "protected_selection":hex::encode(selected)}),
        )
    }
    fn command(&self, input: &Input, terminal_retry: bool) -> Check<Value> {
        let config = self.config(input)?;
        let path = self.root.join(format!(
            "owner-open-{}-{}.json",
            input.height,
            hex::encode(Sha256::digest(ck(
                serde_json::to_vec(&config),
                "P7_CONFIG"
            )?))
        ));
        retain(&path, &config)?;
        let (mut owner, services) = ck(
            crate::dpos_i5_native::open_with_services(&path),
            "P7_OPEN_PUBLISHED",
        )?;
        let target = input.height.max(owner.view.height());
        ck(
            services.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                Instant::now() + Duration::from_secs(1800),
            ),
            "P7_AUTHENTICATED_HISTORY",
        )?;
        let result = if let Some(value) = &input.command {
            let command = ck(serde_json::from_value(value.clone()), "P7_OWNER_COMMAND")?;
            if terminal_retry {
                let crate::dpos_owner::Command::Submit { plan } = &command else {
                    return Err("P7_TERMINAL_RETRY_SHAPE");
                };
                let status = ck(
                    owner.wallet.store.dpos_status(&id(plan)?),
                    "P7_TERMINAL_STATUS",
                )?;
                let tx = status.tx.ok_or("P7_TERMINAL_TX")?;
                need(
                    status.confirmed.is_some()
                        && ck(owner.view.applied(&tx), "P7_TERMINAL_INCLUSION")?
                            == status.confirmed,
                    "P7_AUTHENTICATED_TERMINAL_PLAN",
                )?;
                let generation = owner.wallet.store.generation();
                need(
                    owner
                        .dpos_command_with_services(command, &services)
                        .is_err(),
                    "P7_CONSUMED_CANDIDATE_REFUSES",
                )?;
                need(
                    owner.wallet.store.generation() == generation,
                    "P7_DUPLICATE_NO_PRIVATE_EFFECT",
                )?;
                json!({"transaction":hex::encode(tx),"consumed_submit_refused":true,"private_generation_unchanged":true})
            } else {
                owner
                    .dpos_command_with_services(command, &services)
                    .map_err(|_| "P7_OWNER_COMMAND_FAILED")?
            }
        } else {
            Value::Null
        };
        let mut report = self.inspect_owner(&mut owner)?;
        report["result"] = result;
        Ok(report)
    }
}

pub fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    run_selected(stage, input, output, false)
}
pub fn run_p9(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    run_selected(stage, input, output, true)
}
fn run_selected(stage: &str, input: &Path, output: &Path, p9: bool) -> Check<Value> {
    let root = if p9 {
        cec_core::pndr_p9_binding::RUN_ROOT
    } else {
        ROOT
    };
    need(
        input.is_absolute()
            && output.is_absolute()
            && input.starts_with(root)
            && output.starts_with(root),
        "P7_ABSOLUTE_PATHS",
    )?;
    let input: Input = read(input)?;
    need(
        input.height > 0
            && input.height <= cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT,
        "P7_INPUT",
    )?;
    let journey = Journey::load(p9)?;
    let value = match stage {
        "create" => journey.create()?,
        "protect" => journey.protect()?,
        "config" => journey.config(&input)?,
        "command" | "status" | "reopen" => journey.command(&input, false)?,
        "terminal" => journey.command(&input, true)?,
        _ => return Err("P7_STAGE"),
    };
    save(output, &value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "read-only inspection of the original P7 setup; no services or state changes"]
    fn p7_original_setup_selects_its_actual_signed_receive_dependency() {
        let journey = Journey::load(false).unwrap();
        let settings: ServiceSettings =
            serde_json::from_value(journey.settings(0, false, true).unwrap()).unwrap();
        let base = setup::read(&settings.enrollment.path, 16384).unwrap();
        let (pair, outgoing, sender) =
            crate::pndr_send_protection::enrollment_context(&base).unwrap();
        assert_eq!(settings.recipients.len(), 1);
        let (locator, selected) = settings.recipients.iter().next().unwrap();
        let key = selected.key_cipher.private_bytes(65536).unwrap();
        assert_eq!(*locator, hex::encode(Sha256::digest(key.as_slice())));
        let raw = selected.enrollment.private_bytes(16384).unwrap();
        let (selected_pair, selected_outgoing, selected_sender) =
            crate::pndr_send_protection::enrollment_context(&raw).unwrap();
        assert!(selected_pair == pair);
        assert!(selected_outgoing == outgoing && selected_sender == sender);
        assert!(selected.enrollment.path == journey.root.join("p/own-receive-enrollment"));
        assert!(selected.key_cipher.path == journey.owner(0).join("receive-key.cipher"));
    }
}
