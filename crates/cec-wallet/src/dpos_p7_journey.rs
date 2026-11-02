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
    #[serde(default)]
    height: u64,
    #[serde(default)]
    command: Option<Value>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum JourneyProfile {
    P7,
    P9,
    P10,
    P11,
}
impl JourneyProfile {
    fn root(self) -> &'static str {
        match self {
            Self::P7 => ROOT,
            Self::P9 => cec_core::pndr_p9_binding::RUN_ROOT,
            Self::P10 => cec_core::pndr_p10_binding::RUN_ROOT,
            Self::P11 => cec_core::pndr_p11_binding::RUN_ROOT,
        }
    }
    fn recovered(self) -> bool {
        matches!(self, Self::P10 | Self::P11)
    }
    fn restored_root(self) -> &'static str {
        match self {
            Self::P11 => cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT,
            _ => cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT,
        }
    }
    fn history_profile(self) -> &'static str {
        match self {
            Self::P7 => "dpos-p7-local-v1",
            Self::P9 => "dpos-p9-local-v1",
            Self::P10 => "dpos-p10-local-v1",
            Self::P11 => "dpos-p11-local-v1",
        }
    }
}
struct Journey {
    root: PathBuf,
    native: PathBuf,
    manifest: Value,
    roles: Value,
    genesis: Arc<ApplicationGenesis>,
    profile: JourneyProfile,
}
impl Journey {
    fn load(p9: bool) -> Check<Self> {
        Self::load_profile(if p9 {
            JourneyProfile::P9
        } else {
            JourneyProfile::P7
        })
    }
    fn load_profile(profile: JourneyProfile) -> Check<Self> {
        let root = PathBuf::from(profile.root());
        ck(setup::private_directory(&root), "P7_ROOT")?;
        let native = root.join("native");
        let manifest: Value = read(&native.join("manifest.json"))?;
        let runtime: Value = read(&root.join("runtime.json"))?;
        need(
            runtime["schema"]
                == if profile == JourneyProfile::P11 {
                    "cec-dpos-s05-p11-runtime-v1"
                } else if profile == JourneyProfile::P10 {
                    "cec-dpos-s05-p10-runtime-v1"
                } else if profile == JourneyProfile::P9 {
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
        let profile_files = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "P7_PROFILE",
        )?;
        let loader = if profile == JourneyProfile::P11 {
            ApplicationGenesis::load_dpos_p11_local_with_cancel
        } else if profile == JourneyProfile::P10 {
            ApplicationGenesis::load_dpos_p10_local_with_cancel
        } else if profile == JourneyProfile::P9 {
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
                profile_files.artifacts(),
                profile_files.trust(),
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
            profile,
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
                &if self.profile.recovered() {
                    self.root.join("public-cards").join(if change {
                        "operator-change"
                    } else {
                        "operator-receive"
                    })
                } else {
                    self.owner(n).join(if change {
                        "change-bundle"
                    } else {
                        "receive-bundle"
                    })
                },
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
                profile: self.profile.history_profile().into(),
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
            if self.profile.recovered() {
                let helper = self.role("helper")?;
                if self.profile == JourneyProfile::P11 {
                    let source = crate::pndr_owner_restore::P11HistorySourceV1 {
                        schema: crate::pndr_owner_restore::P11_HISTORY_SOURCE_SCHEMA.into(),
                        history: source,
                        history_helper_path: helper.path,
                        history_helper_sha256_hex: helper.sha256_hex,
                    };
                    retain(&history_trust, &source)?;
                } else {
                    let source = crate::pndr_owner_restore::P10HistorySourceV1 {
                        schema: crate::pndr_owner_restore::P10_HISTORY_SOURCE_SCHEMA.into(),
                        history: source,
                        history_helper_path: helper.path,
                        history_helper_sha256_hex: helper.sha256_hex,
                    };
                    retain(&history_trust, &source)?;
                }
            } else {
                retain(&history_trust, &source)?;
            }
            let settings: ServiceSettings = ck(
                serde_json::from_value(self.settings(n, false, true)?),
                "P7_SETUP_SERVICES",
            )?;
            let protected = ck(
                setup::protect_wallet(&self.request(n), &env, settings, history_trust),
                "P7_PROTECT",
            )?;
            let kit = if self.profile.recovered() {
                let saved = self.root.join("saved-recovery");
                if !saved.exists() {
                    ck(setup::new_directory(&saved), "P10_SAVED_RECOVERY")?;
                }
                saved.join("operator-original-kit")
            } else {
                self.owner(n).join("original-kit")
            };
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
            if self.profile.recovered() {
                let card = protected.recovery_card();
                retain(
                    &self.root.join("saved-recovery/operator-trust.json"),
                    &json!({
                    "original":hex::encode(card.original),"receive_root":hex::encode(card.receive_root),
                    "change_root":hex::encode(card.change_root),"required_until":card.required_until}),
                )?;
                let cards = self.root.join("public-cards");
                if !cards.exists() {
                    ck(setup::new_directory(&cards), "P10_PUBLIC_CARDS")?;
                }
                for (name, source) in [
                    ("operator-receive", "receive-bundle"),
                    ("operator-change", "change-bundle"),
                ] {
                    let raw = ck(
                        setup::read(&self.owner(n).join(source), 16384),
                        "P10_PUBLIC_CARD",
                    )?;
                    ck(
                        crate::pndr_owner_restore::retain_exact(&cards.join(name), &raw),
                        "P10_RETAIN_CARD",
                    )?;
                }
            }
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
    fn recovery_trust(&self) -> Check<crate::pndr_recovery_kit::KitTrust> {
        let card: Value = read(&self.root.join("saved-recovery/operator-trust.json"))?;
        let original = ck(
            hex::decode(card["original"].as_str().ok_or("P10_ORIGINAL")?),
            "P10_ORIGINAL",
        )?;
        Ok(crate::pndr_recovery_kit::KitTrust {
            original: ck(original.try_into(), "P10_ORIGINAL")?,
            receive_root: id(card["receive_root"].as_str().ok_or("P10_RECEIVE_ROOT")?)?,
            change_root: id(card["change_root"].as_str().ok_or("P10_CHANGE_ROOT")?)?,
            required_until: card["required_until"].as_u64().ok_or("P10_HORIZON")?,
            transport: TransportMode::Off,
        })
    }
    fn check_saved_kit(&self) -> Check<Value> {
        let kit = self.root.join("saved-recovery/operator-original-kit");
        let card = self.root.join("saved-recovery/operator-trust.json");
        let kit_sha256 = pin(&kit)?.sha256_hex;
        let card_sha256 = pin(&card)?.sha256_hex;
        let checks = self.root.join("kit-checks");
        ck(setup::new_directory(&checks), "P10_FRESH_KIT_CHECKS")?;
        let destination = Path::new(self.profile.restored_root());
        let destination_absent = || {
            matches!(std::fs::symlink_metadata(destination),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        };
        need(destination_absent(), "P10_KIT_CHECK_BEFORE_DESTINATION")?;
        let worker = self.role("archive")?;
        let request = crate::pndr_recovery_kit::KitCheckRequest {
            trust: self.recovery_trust()?,
            factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
            kit: kit.clone(),
            worker: ArchiveWorkerPin {
                path: worker.path,
                sha256: id(&worker.sha256_hex)?,
            },
            workspace: checks.join("original-independent-check"),
        };
        let checked = ck(
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(&request),
            "P10_CHECK_ORIGINAL_KIT",
        )?;
        need(checked.read_back_authenticated, "P10_KIT_AUTHENTICATION")?;
        let refuse =
            |name: &str, trust, factor, expected: fn(&crate::WalletError) -> bool| -> Check<()> {
                let workspace = checks.join(name);
                need(
                    matches!(std::fs::symlink_metadata(&workspace),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "P10_FRESH_KIT_REFUSAL_WORKSPACE",
                )?;
                let negative = crate::pndr_recovery_kit::KitCheckRequest {
                    trust,
                    factor,
                    kit: kit.clone(),
                    worker: ArchiveWorkerPin {
                        path: request.worker.path.clone(),
                        sha256: request.worker.sha256,
                    },
                    workspace: workspace.clone(),
                };
                let result = crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(&negative);
                need(
                    result.as_ref().is_err_and(|error| expected(error)),
                    "P10_ORIGINAL_KIT_EXPECTED_REFUSAL",
                )?;
                need(
                    destination_absent() && !workspace.exists(),
                    "P10_REFUSAL_BEFORE_WRITER",
                )
            };
        refuse(
            "login-only",
            request.trust.clone(),
            crate::pndr_recovery_kit::RecoveryFactor::LoginOnly,
            |error| matches!(error, crate::WalletError::RecoveryGuarded),
        )?;
        let mut wrong_original = request.trust.clone();
        wrong_original.original[0] ^= 1;
        refuse(
            "wrong-original-card",
            wrong_original,
            crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
            |error| matches!(error, crate::WalletError::Network),
        )?;
        let mut wrong_receive = request.trust.clone();
        need(
            wrong_receive.receive_root != wrong_receive.change_root,
            "P10_DISTINCT_ORIGINAL_CONTACT_ROOTS",
        )?;
        wrong_receive.receive_root = wrong_receive.change_root;
        refuse(
            "wrong-receive-root",
            wrong_receive,
            crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
            |error| matches!(error, crate::WalletError::Network),
        )?;
        need(
            pin(&kit)?.sha256_hex == kit_sha256 && pin(&card)?.sha256_hex == card_sha256,
            "P10_ORIGINAL_KIT_CARD_UNCHANGED",
        )?;
        Ok(
            json!({"status":"ORIGINAL_KIT_AND_CARD_CHECKED","kit":kit,"card":card,
            "kit_sha256":kit_sha256,"card_sha256":card_sha256,
            "original_files":checked.original_files,"refreshed":false,
            "login_only_refused":true,"wrong_original_card_refused":true,"wrong_receive_root_refused":true,
            "refusals_before_writable_destination":true,"kit_card_unchanged":true}),
        )
    }
    fn restore(&self, resume: bool, stop_after_fence: bool) -> Check<Value> {
        let parent = self.root.join("restored");
        if !parent.exists() {
            ck(setup::new_directory(&parent), "P10_RESTORE_PARENT")?;
        }
        let role = |name: &str| -> Check<ArchiveWorkerPin> {
            let pin = self.role(name)?;
            Ok(ArchiveWorkerPin {
                path: pin.path,
                sha256: id(&pin.sha256_hex)?,
            })
        };
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: crate::pndr_recovery_kit::KitCheckRequest {
                trust: self.recovery_trust()?,
                factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.root.join("saved-recovery/operator-original-kit"),
                worker: role("archive")?,
                workspace: parent.join(if resume && stop_after_fence {
                    "kit-check-imported-resume01"
                } else if resume {
                    // Phase DATA chooses one fixed fresh checking workspace.
                    // The restore path independently authenticates any saved
                    // FENCE/current provider chain before writer authority.
                    let destination = Path::new(self.profile.restored_root());
                    let present = |name: &str| -> Check<bool> {
                        match std::fs::symlink_metadata(destination.join(name)) {
                            Ok(metadata)
                                if metadata.is_file() && !metadata.file_type().is_symlink() =>
                            {
                                Ok(true)
                            }
                            Ok(_) => Err("P10_RESUME_PHASE_TYPE"),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                            Err(_) => Err("P10_RESUME_PHASE_METADATA"),
                        }
                    };
                    match (present("writer-context")?, present("same-pair-fence")?) {
                        (true, true) => "kit-check-writer-resume01",
                        (false, false) => {
                            need(
                                ck(
                                    crate::pndr_owner_restore::pre_history_resume(destination),
                                    "P10_PRE_HISTORY_PHASE",
                                )?,
                                "P10_PRE_HISTORY_PHASE",
                            )?;
                            "kit-check-resume"
                        }
                        _ => return Err("P10_RESUME_PARTIAL_FENCE"),
                    }
                } else {
                    "kit-check"
                }),
            },
            destination: self.profile.restored_root().into(),
            coordinator: self.root.join("p/c.sock"),
            archive_verifier: role("verifier")?,
            envelope_worker: role("envelope")?,
            provider_worker: role("provider")?,
            history_helper: role("helper")?,
            engine_genesis: self.native.join("engine-genesis.json"),
            clock: self.root.join("clock"),
            archive_codec: runtime::ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds: 7200,
        };
        let report = ck(
            if stop_after_fence && resume {
                if self.profile == JourneyProfile::P11 {
                    crate::pndr_owner_restore::resume_p11_imported_to_fence(request)
                } else {
                    crate::pndr_owner_restore::resume_p10_imported_to_fence(request)
                }
            } else if stop_after_fence {
                crate::pndr_owner_restore::restore_to_fence(request)
            } else if resume {
                crate::pndr_owner_restore::resume(request)
            } else {
                crate::pndr_owner_restore::restore(request)
            },
            "P10_ORIGINAL_KIT_RESTORE",
        )?;
        if stop_after_fence {
            need(!report.disk_reopened, "P10_FENCE_REMAINS_GUARDED")?;
            return Ok(
                json!({"status":"FENCE_DURABLE_GUARDED","verified_height":report.verified_height,
                "writer_generation":report.writer_generation,"writer_context":report.writer_context,
                "disk_reopened":false,"writable_owner":false}),
            );
        }
        need(report.disk_reopened, "P10_RESTORE_REOPEN")?;
        let output = json!({"status":"ORIGINAL_KIT_RESTORED","verified_height":report.verified_height,
            "writer_generation":report.writer_generation,"indexed_wallet":report.indexed_wallet,
            "keyring":report.keyring,"public_pages":report.public_pages,"history_cache":report.history_cache,
            "original_inputs":report.original_inputs,"writer_context":report.writer_context,
            "available_received":report.available_received,"disk_reopened":report.disk_reopened,
            "history_policy":report.history_policy});
        retain(
            &Path::new(self.profile.restored_root()).join("owner-paths.json"),
            &output,
        )?;
        Ok(output)
    }
    fn restored_config(&self, input: &Input) -> Check<Value> {
        need(self.profile.recovered(), "P10_RESTORED_PROFILE")?;
        let root = PathBuf::from(self.profile.restored_root());
        need(
            ck(
                setup::read(&root.join("restore-complete"), 64),
                "P10_RESTORE_COMPLETE",
            )?
            .as_slice()
                == b"CEC-S26-RESTORED-REOPENED\n",
            "P10_RESTORE_COMPLETE",
        )?;
        let material = root.join("original-inputs");
        let paths: Value = read(&root.join("owner-paths.json"))?;
        for name in ["indexed_wallet", "keyring", "public_pages", "history_cache"] {
            let path = Path::new(paths[name].as_str().ok_or("P10_RESTORED_PATH")?);
            need(path.starts_with(&root) && path != root, "P10_RESTORED_PATH")?;
        }
        let endpoint = self.root.join("p");
        let key = material.join("receive-key-cipher");
        let locator = pin(&key)?.sha256_hex;
        let mut recipients = serde_json::Map::new();
        recipients.insert(locator, json!({"enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"key_cipher":pin(&key)?}));
        let trust = self.recovery_trust()?;
        let services = json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":null,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,
            "receive_enrollment":pin(&material.join("enrollment"))?,"writer_context":pin(&root.join("writer-context"))?,
            "original":pin(&material.join("original"))?,"recovery_backend":pin(&material.join("software-backend"))?,
            "clock":self.root.join("clock"),"recipients":recipients,
            "sender_key_cipher":pin(&material.join("change-key-cipher"))?,
            "discovery_original":pin(&material.join("receive-discovery"))?,"discovery_key_cipher":pin(&key)?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,
            "envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,
            "required_until":trust.required_until,"current_discovery_worker":self.role("current_discovery")?});
        let c = self.genesis.ledger().context();
        Ok(
            json!({"schema":runtime::SCHEMA,"owner_root":root,"wallet_directory":paths["indexed_wallet"],
            "restored_indexed_directory":paths["indexed_wallet"],"keyring_directory":paths["keyring"],
            "socket":root.join("owner.sock"),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),
                "genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(trust.receive_root),"own_change_root_hex":hex::encode(trust.change_root),
            "engine_genesis":pin(&self.native.join("engine-genesis.json"))?,"profile_directory":self.native.join("profile"),
            "history_helper":self.role("helper")?,"history_blocks":paths["history_cache"],"public_pages":paths["public_pages"],
            "contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,"services":services,
            "release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,
                "api_address":self.manifest["validators"][0]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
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
        let share_recovery_audit = if self.profile == JourneyProfile::P11
            && status["claims"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
            && status["plans"].as_array().is_some_and(|rows| {
                !rows.is_empty() && rows.iter().all(|row| !row["confirmed"].is_null())
            }) {
            ck(
                crate::wallet_store::pndr_recovery::audit_p11_share_recovery_summary(
                    &mut owner.wallet.store,
                    &mut owner.view,
                    &self.genesis,
                ),
                "P11_COMPLETE_PRIVATE_NATIVE_AUDIT",
            )?
        } else {
            Value::Null
        };
        Ok(
            json!({"height":owner.view.height(),"state_hash":hex::encode(owner.view.state_hash()),"tree_root":hex::encode(owner.view.root()),
            "tree_size":owner.view.tree_size(),"private_generation":owner.wallet.store.generation(),"claims":status["claims"],"plans":status["plans"],
            "candidates":candidates,"credits":credits,"reserve_results":status["reserve_results"],"published_original_reopened":true,"current_protection_verified":true,
            "protected_selection":hex::encode(selected),"share_recovery_audit":share_recovery_audit}),
        )
    }
    fn command(&self, input: &Input, terminal_retry: bool) -> Check<Value> {
        self.command_selected(input, terminal_retry, false)
    }
    fn command_selected(
        &self,
        input: &Input,
        terminal_retry: bool,
        restored: bool,
    ) -> Check<Value> {
        let deadline = Instant::now() + Duration::from_secs(1800);
        let config = if restored {
            self.restored_config(input)?
        } else {
            self.config(input)?
        };
        let config_root = if restored {
            PathBuf::from(self.profile.restored_root())
        } else {
            self.root.clone()
        };
        let path = config_root.join(format!(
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
        let opened_height = owner.view.height();
        let target = input.height.max(owner.view.height());
        if restored {
            let maximum_height = cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT;
            need(
                opened_height > 0 && opened_height <= maximum_height,
                "P10_OPENED_HISTORY_BOUND",
            )?;
            // The restored prefix is its own authenticated original transcript.
            // Fetch newer DATA independently from the endpoint in the imported
            // original kit, using the actual reopened selection as the cursor.
            // The controller's cache and requested height appoint no authority.
            let observed_tip = ck(
                if self.profile == JourneyProfile::P11 {
                    crate::pndr_owner_restore::p11_refresh_restored_history(
                        &config_root,
                        opened_height,
                        deadline,
                    )
                } else {
                    crate::pndr_owner_restore::p10_refresh_restored_history(
                        &config_root,
                        opened_height,
                        deadline,
                    )
                },
                "P10_ORIGINAL_SERVICE_HISTORY_SUFFIX",
            )?;
            need(
                observed_tip >= target && observed_tip <= maximum_height,
                "P10_DISCOVERED_HISTORY_BOUND",
            )?;
        }
        ck(
            services.advance_history(&mut owner.wallet, &mut owner.view, target, deadline),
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
    run_selected(stage, input, output, JourneyProfile::P7)
}
pub fn run_p9(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    run_selected(stage, input, output, JourneyProfile::P9)
}
pub fn run_p10(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    run_selected(stage, input, output, JourneyProfile::P10)
}
pub fn run_p11(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    run_selected(stage, input, output, JourneyProfile::P11)
}
fn run_selected(stage: &str, input: &Path, output: &Path, profile: JourneyProfile) -> Check<Value> {
    let root = profile.root();
    let recovery = profile.recovered();
    need(
        input.is_absolute()
            && output.is_absolute()
            && input.starts_with(root)
            && output.starts_with(root),
        "P7_ABSOLUTE_PATHS",
    )?;
    let restore = recovery
        && matches!(
            stage,
            "restore" | "restore-fence" | "restore-resume" | "restore-imported-fence"
        );
    let stale_writer = recovery && matches!(stage, "save-stale-writer" | "check-stale-writer");
    let raw: Value = read(input)?;
    if restore || stale_writer {
        need(
            raw.as_object().is_some_and(|fields| fields.is_empty()),
            "P10_RESTORE_NO_SELECTORS",
        )?;
    }
    let input: Input = ck(serde_json::from_value(raw), "P7_INPUT_JSON")?;
    need(
        ((restore || stale_writer) && input.height == 0 && input.command.is_none())
            || (!(restore || stale_writer)
                && input.height > 0
                && input.height <= cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT),
        "P7_INPUT",
    )?;
    if stale_writer {
        let artifact = Path::new(root).join("saved-stale-writer-request");
        let digest = ck(
            match (profile, stage == "save-stale-writer") {
                (JourneyProfile::P11, true) => {
                    crate::pndr_owner_restore::p11_save_stale_writer_request(&artifact)
                }
                (JourneyProfile::P11, false) => {
                    crate::pndr_owner_restore::p11_check_stale_writer_request(&artifact)
                }
                (_, true) => crate::pndr_owner_restore::p10_save_stale_writer_request(&artifact),
                (_, false) => crate::pndr_owner_restore::p10_check_stale_writer_request(&artifact),
            },
            "P10_STALE_WRITER_CHECK",
        )?;
        let value = json!({"status":if stage == "save-stale-writer" {"OLD_WRITER_REQUEST_SAVED"}
            else {"STALE_OLD_WRITER_PUBLICATION_REFUSED"},"request_sha256":hex::encode(digest),
            "old_wallet_opened":false,"new_financial_intent":false,
            "provider_response_class":if stage == "check-stale-writer" {Some("DENIED")} else {None},
            "provider_response_family":if stage == "check-stale-writer" {Some("PNDRS09R")} else {None},
            "providers_checked":if stage == "check-stale-writer" {2} else {0},
            "publication_body_sent":false});
        save(output, &value)?;
        return Ok(value);
    }
    let journey = Journey::load_profile(profile)?;
    let value = match stage {
        "create" => journey.create()?,
        "protect" => journey.protect()?,
        "save-kit" if recovery => journey.check_saved_kit()?,
        "restore" | "restore-fence" | "restore-resume" | "restore-imported-fence" if recovery => {
            journey.restore(
                matches!(stage, "restore-resume" | "restore-imported-fence"),
                matches!(stage, "restore-fence" | "restore-imported-fence"),
            )?
        }
        "config" => journey.config(&input)?,
        "restored-config" if recovery => journey.restored_config(&input)?,
        "restored-command" | "restored-status" | "restored-reopen" if recovery => {
            journey.command_selected(&input, false, true)?
        }
        "restored-terminal" if recovery => journey.command_selected(&input, true, true)?,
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
