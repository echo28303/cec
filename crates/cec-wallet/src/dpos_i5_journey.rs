//! Thin composition for the one isolated I5 journey. Existing setup, published
//! owner, original-kit restore and ordinary payment APIs own every state change.
use crate::{
    dpos_i5_native,
    pndr_api::{Command, PaymentLeg, Response},
    pndr_owner_runtime::{
        self as runtime, OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings,
    },
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
    runtime_client::{ClientError, RuntimeClient},
};
use cec_abci::genesis::ApplicationGenesis;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
const ROOT: &str = crate::dpos_owner::RUN_ROOT;
const OWNERS: [&str; 3] = ["p", "q", "r"];
type Check<T> = Result<T, String>;
fn ck<T, E>(value: Result<T, E>, code: &str) -> Check<T> {
    value.map_err(|_| code.to_owned())
}
fn need(value: bool, code: &str) -> Check<()> {
    if value { Ok(()) } else { Err(code.to_owned()) }
}
fn id(value: &str) -> Check<[u8; 32]> {
    ck(cec_api::id(value), "I5_ID")
}
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Check<T> {
    ck(
        serde_json::from_slice(&ck(setup::read(path, 1024 * 1024), "I5_READ")?),
        "I5_JSON",
    )
}
fn save(path: &Path, value: &impl Serialize) -> Check<()> {
    ck(
        setup::write_new(path, &ck(serde_json::to_vec(value), "I5_JSON")?),
        "I5_WRITE",
    )
}
fn dir(path: &Path) -> Check<()> {
    if path.exists() {
        ck(setup::private_directory(path), "I5_PRIVATE_DIR")
    } else {
        ck(setup::new_directory(path), "I5_NEW_DIR")
    }
}
fn recovered_recipient_binding(
    cipher: &[u8],
    card: &[u8],
    contact_root: [u8; 32],
    context: &cec_crypto::pndr_nd1::Context,
    now: u64,
    original: &[u8; 160],
    own_enrollment: &[u8],
    base_enrollment: &[u8],
    route_enrollment: &[u8],
) -> Check<[u8; 32]> {
    use crate::{
        pndr_send_contact::CheckedReceivingPolicy, pndr_send_protection::enrollment_context,
    };
    let policy = ck(
        CheckedReceivingPolicy::verify(card, contact_root, context, now),
        "I5_RECOVERED_RECIPIENT_CARD",
    )?;
    let (own, recipient, _) = ck(
        enrollment_context(own_enrollment),
        "I5_RECOVERED_RECIPIENT_OWN",
    )?;
    let (base, _, sender) = ck(
        enrollment_context(base_enrollment),
        "I5_RECOVERED_RECIPIENT_BASE",
    )?;
    let (route, routed_recipient, routed_sender) = ck(
        enrollment_context(route_enrollment),
        "I5_RECOVERED_RECIPIENT_ROUTE",
    )?;
    let locator: [u8; 32] = Sha256::digest(cipher).into();
    need(
        !cipher.is_empty()
            && own.original == *original
            && own.capacity == cec_core::pndr_publication::Capacity::DposI5LocalV1
            && route.capacity == own.capacity
            && route == base
            && sender == routed_sender
            && recipient == routed_recipient
            && recipient.directory == policy.directory_root()
            && recipient.arrangement == policy.arrangement_root()
            && recipient.policy == policy.policy_commitment()
            && policy.locator() == locator,
        "I5_RECOVERED_RECIPIENT_BINDING",
    )?;
    Ok(locator)
}
fn pin(path: &Path) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.into(),
        sha256_hex: hex::encode(Sha256::digest(ck(std::fs::read(path), "I5_PIN")?)),
    })
}
fn r1_runtime_roles(
    original: &Value,
    selection: &Value,
    original_sha256: &str,
    manifest_sha256: &str,
    run_id: &Value,
    stage: &str,
) -> Check<Value> {
    need(
        matches!(
            stage,
            "resume-restore-r1"
                | "resume-restore-r1-history"
                | "resume-restore-r1-published"
                | "config"
                | "status"
                | "send"
                | "receive"
        ) && (stage != "resume-restore-r1-history"
            || selection["repair_stage"] == "retained-history-data")
            && (stage != "resume-restore-r1-published"
                || selection["repair_stage"] == "owned-published-restore")
            && selection["schema"] == "cec-dpos-i5-r1-successor-selection-v1"
            && selection["run_id"] == *run_id
            && run_id == "c722be6738b24f25ab61583bb9d8d6f1"
            && selection["original_runtime_sha256"] == original_sha256
            && selection["manifest_sha256"] == manifest_sha256
            && selection["original_roles"] == *original
            && selection["replacement_roles"]
                .as_object()
                .is_some_and(|roles| {
                    roles.len() == 2
                        && roles.contains_key("provider")
                        && roles.contains_key("wallet")
                }),
        "I5_R1_SUCCESSOR_SELECTION",
    )?;
    let mut roles = original.clone();
    for name in ["provider", "wallet"] {
        let replacement = &selection["replacement_roles"][name];
        let pinned: PinnedFile = ck(serde_json::from_value(replacement.clone()), "I5_R1_ROLE")?;
        need(
            replacement != &original[name],
            "I5_R1_CORRECTIVE_ROLE_REQUIRED",
        )?;
        ck(pinned.worker(), "I5_R1_ROLE_PIN")?;
        roles[name] = replacement.clone();
    }
    Ok(roles)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    height: u64,
    owner: usize,
    #[serde(default)]
    restored: bool,
    #[serde(default)]
    payout_nullifier: Option<String>,
    #[serde(default)]
    request: Option<String>,
    #[serde(default)]
    transaction: Option<String>,
    #[serde(default)]
    receive: bool,
}
struct Journey {
    root: PathBuf,
    native: PathBuf,
    manifest: Value,
    roles: Value,
    genesis: Arc<ApplicationGenesis>,
}
impl Journey {
    fn load(stage: &str) -> Check<Self> {
        let root = PathBuf::from(ROOT);
        ck(setup::private_directory(&root), "I5_ROOT")?;
        let native = root.join("native");
        let manifest: Value = read(&native.join("manifest.json"))?;
        let runtime: Value = read(&root.join("runtime.json"))?;
        need(
            runtime["schema"] == "cec-dpos-i5-runtime-v1"
                && runtime["native_directory"].as_str() == native.to_str(),
            "I5_RUNTIME",
        )?;
        let prior_selection_path = root.join("r1-successor-selection.json");
        let published_path = root.join("r1-published-selection.json");
        let (history_path, published_repair) = match std::fs::symlink_metadata(&published_path) {
            Ok(_) => {
                let prior = ck(
                    setup::read(&root.join("r1-history-selection.json"), 1024 * 1024),
                    "I5_R1_HISTORY_SELECTION",
                )?;
                let selection: Value = read(&published_path)?;
                need(
                    hex::encode(Sha256::digest(prior))
                        == "ea93fe697069885ac02830f6a70f4f21aa4f15f2fe77e63b757ed987a9e6fa6d"
                        && selection["prior_history_selection_sha256"]
                            == "ea93fe697069885ac02830f6a70f4f21aa4f15f2fe77e63b757ed987a9e6fa6d"
                        && selection["prior_history_continuation_sha256"]
                            == "730b9c99779cd417e6d72b0506d29e7826ebbdc94862c3a0c032e98478df5a1a",
                    "I5_R1_PUBLISHED_SELECTION_CHAIN",
                )?;
                (published_path, true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                need(
                    matches!(std::fs::symlink_metadata(root.join("r1-published-continuation.json")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "I5_R1_PUBLISHED_SELECTION_REQUIRED",
                )?;
                (root.join("r1-history-selection.json"), false)
            }
            Err(_) => return Err("I5_R1_PUBLISHED_SELECTION".into()),
        };
        let (entry_path, history_repair) = match std::fs::symlink_metadata(&history_path) {
            Ok(_) => {
                let prior = ck(
                    setup::read(&root.join("r1-entry-selection.json"), 1024 * 1024),
                    "I5_R1_ENTRY_SELECTION",
                )?;
                let selection: Value = read(&history_path)?;
                need(
                    hex::encode(Sha256::digest(prior))
                        == "3cc32def3838c3b0deb10d73fbd237f03f70ba49e7277471f34914699315cd4f"
                        && selection["prior_entry_selection_sha256"]
                            == "3cc32def3838c3b0deb10d73fbd237f03f70ba49e7277471f34914699315cd4f"
                        && selection["prior_entry_continuation_sha256"]
                            == "9d464cb81d2167e5d19f5add2d346550b4bc469f8fa3ce8b081bc507b94d0d37",
                    "I5_R1_HISTORY_SELECTION_CHAIN",
                )?;
                (history_path, true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                need(
                    matches!(std::fs::symlink_metadata(root.join("r1-history-continuation.json")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "I5_R1_HISTORY_SELECTION_REQUIRED",
                )?;
                (root.join("r1-entry-selection.json"), false)
            }
            Err(_) => return Err("I5_R1_HISTORY_SELECTION".into()),
        };
        let (startup_selection_path, entry_repair) = match std::fs::symlink_metadata(&entry_path) {
            Ok(_) => {
                let prior = ck(
                    setup::read(&root.join("r1-startup-selection.json"), 1024 * 1024),
                    "I5_R1_STARTUP_SELECTION",
                )?;
                let selection: Value = read(&entry_path)?;
                need(
                    hex::encode(Sha256::digest(prior))
                        == "6625af5833828b280aeff72ae0b6a962df991491e317be7c03d033679ed8fc16"
                        && selection["prior_startup_selection_sha256"]
                            == "6625af5833828b280aeff72ae0b6a962df991491e317be7c03d033679ed8fc16"
                        && selection["prior_startup_continuation_sha256"]
                            == "9b4f5da81c81ecafeeb543795ea74988f1cad023d2a5516787b0c40cec21da05",
                    "I5_R1_ENTRY_SELECTION_CHAIN",
                )?;
                (entry_path, true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                need(
                    matches!(std::fs::symlink_metadata(root.join("r1-entry-continuation.json")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "I5_R1_ENTRY_SELECTION_REQUIRED",
                )?;
                (root.join("r1-startup-selection.json"), false)
            }
            Err(_) => return Err("I5_R1_ENTRY_SELECTION".into()),
        };
        let selection_path = match std::fs::symlink_metadata(&startup_selection_path) {
            Ok(_) => {
                let prior = ck(
                    setup::read(&prior_selection_path, 1024 * 1024),
                    "I5_R1_PRIOR_SELECTION",
                )?;
                let selection: Value = read(&startup_selection_path)?;
                let prior_sha = hex::encode(Sha256::digest(&prior));
                need(
                    prior_sha == "df02122386d7b0eb7a9002d0211f8091c525c52c7f296200b0ab2ab794eedda2"
                        && selection["prior_selection_sha256"] == prior_sha
                        && selection["prior_continuation_sha256"]
                            == "af9c7a58b70e9a6ce41765ec90543fa62b129ef4f74e447b52bf6698f96338b2"
                        && selection["prior_outcome_sha256"]
                            == if published_repair {
                                "f0df10f73f5b24a80b0f98ec06d4f6acde8c05f394aad1e03769f71a20d358e2"
                            } else if history_repair {
                                "fd2fa71269acdb05c3598f8ed1747921d8be047cc4bcdd9a6fe5c6b0538d790a"
                            } else if entry_repair {
                                "3f830d11510f50bae8cdfb1be33f89b8680fc7002c2b48be6748979679435bbf"
                            } else {
                                "c776eb8f4105098304b2a3c3171d159be293cc0719f0a741bf80194790a26288"
                            }
                        && selection["repair_stage"]
                            == if published_repair {
                                "owned-published-restore"
                            } else if history_repair {
                                "retained-history-data"
                            } else if entry_repair {
                                "coordinator-entry"
                            } else {
                                "bare-history-startup"
                            },
                    "I5_R1_STARTUP_SELECTION_CHAIN",
                )?;
                startup_selection_path
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                need(
                    matches!(std::fs::symlink_metadata(root.join("r1-startup-continuation.json")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "I5_R1_STARTUP_SELECTION_REQUIRED",
                )?;
                prior_selection_path
            }
            Err(_) => return Err("I5_R1_STARTUP_SELECTION".into()),
        };
        let roles = match std::fs::symlink_metadata(&selection_path) {
            Ok(_) => r1_runtime_roles(
                &runtime["roles"],
                &read(&selection_path)?,
                &hex::encode(Sha256::digest(ck(
                    setup::read(&root.join("runtime.json"), 1024 * 1024),
                    "I5_RUNTIME",
                )?)),
                &hex::encode(Sha256::digest(ck(
                    setup::read(&native.join("manifest.json"), 1024 * 1024),
                    "I5_MANIFEST",
                )?)),
                &manifest["run_id"],
                stage,
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                need(
                    !matches!(
                        stage,
                        "resume-restore-r1"
                            | "resume-restore-r1-history"
                            | "resume-restore-r1-published"
                    ),
                    "I5_R1_SUCCESSOR_SELECTION_REQUIRED",
                )?;
                runtime["roles"].clone()
            }
            Err(_) => return Err("I5_R1_SUCCESSOR_SELECTION".into()),
        };
        let helper: PinnedFile = ck(serde_json::from_value(roles["helper"].clone()), "I5_HELPER")?;
        ck(helper.worker(), "I5_HELPER_PIN")?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "I5_PROFILE",
        )?;
        let genesis = ck(
            ApplicationGenesis::load_dpos_i5_local(
                &helper.path,
                &native.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("I5_MANIFEST")?)?,
                id(manifest["config_hash_hex"].as_str().ok_or("I5_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &ck(
                    setup::read(&native.join("pndr-local-authorization.json"), 262144),
                    "I5_PERMIT",
                )?,
            ),
            "I5_GENESIS",
        )?;
        need(
            genesis.ledger().descriptor().dpos_enabled()
                && genesis.ledger().descriptor().members().len() == 1,
            "I5_DPOS_PROFILE",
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
        let p: PinnedFile = ck(serde_json::from_value(self.roles[name].clone()), "I5_ROLE")?;
        ck(p.worker(), "I5_ROLE_PIN")?;
        Ok(p)
    }
    fn owner(&self, n: usize) -> PathBuf {
        self.root.join("w").join(OWNERS[n])
    }
    fn public_object(&self, directory: &Path, hash: [u8; 32], cap: u64) -> Check<Vec<u8>> {
        let path = directory.join(hex::encode(hash));
        let mut file = ck(
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path),
            "I5_PUBLIC_OBJECT",
        )?;
        let metadata = ck(file.metadata(), "I5_PUBLIC_OBJECT_METADATA")?;
        need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o400
                && metadata.len() <= cap,
            "I5_PUBLIC_OBJECT_BOUND",
        )?;
        let mut bytes = Vec::new();
        ck(
            (&mut file).take(cap + 1).read_to_end(&mut bytes),
            "I5_PUBLIC_OBJECT_READ",
        )?;
        need(
            bytes.len() as u64 == metadata.len()
                && <[u8; 32]>::from(Sha256::digest(&bytes)) == hash,
            "I5_PUBLIC_OBJECT_HASH",
        )?;
        Ok(bytes)
    }
    fn dependency_inventory(&self, n: usize, boundary: &str) -> Check<Value> {
        need(
            n < 3 && matches!(boundary, "before-kit" | "before-loss"),
            "I5_INVENTORY_BOUNDARY",
        )?;
        let owner = self.owner(n);
        let head_path = owner.join("keyring/current-head");
        let head = ck(setup::read(&head_path, 4096), "I5_INVENTORY_HEAD")?;
        let selected: Value = ck(
            serde_json::from_slice(
                head.strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
                    .ok_or("I5_INVENTORY_HEAD")?,
            ),
            "I5_INVENTORY_HEAD",
        )?;
        let c = self.genesis.ledger().context();
        let context = cec_abci::joint_head::Context {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: self.genesis.ledger().genesis_hash(),
        };
        let original = ck(
            setup::read(&owner.join("original"), 160),
            "I5_INVENTORY_ORIGINAL",
        )?;
        need(original.len() == 160, "I5_INVENTORY_ORIGINAL")?;
        let wallet: [u8; 32] = ck(original[128..].try_into(), "I5_INVENTORY_WALLET")?;
        let selected_context: cec_abci::joint_head::Context = ck(
            serde_json::from_value(selected["context"].clone()),
            "I5_INVENTORY_CONTEXT",
        )?;
        let selected_wallet: [u8; 32] = ck(
            serde_json::from_value(selected["wallet"].clone()),
            "I5_INVENTORY_WALLET",
        )?;
        need(
            selected["version"] == 2 && selected_context == context && selected_wallet == wallet,
            "I5_INVENTORY_CONTEXT",
        )?;
        let record_id: [u8; 32] = ck(
            serde_json::from_value(selected["public_record"].clone()),
            "I5_INVENTORY_RECORD",
        )?;
        let objects = owner.join("wallet/indexed-objects-v2/objects");
        let record = self.public_object(&objects, record_id, 1024 * 1024)?;
        ck(
            cec_abci::joint_head::validate_archived_replay_record(&record, &context, wallet),
            "I5_INVENTORY_RECORD",
        )?;
        let value: Value = ck(serde_json::from_slice(&record), "I5_INVENTORY_RECORD")?;
        let manifest_id: [u8; 32] = ck(
            serde_json::from_value(value["public_history"].clone()),
            "I5_INVENTORY_MANIFEST",
        )?;
        let raw = self.public_object(
            &objects,
            manifest_id,
            cec_abci::recovery_history::MANIFEST_CAP as u64,
        )?;
        let manifest = ck(
            cec_abci::joint_head::validate_archived_public_history(&record, &raw, &context, wallet),
            "I5_INVENTORY_BINDING",
        )?;
        let mut inventory = Vec::new();
        for item in &manifest.objects {
            let bytes = self.public_object(&objects, item.sha256, item.kind.limit())?;
            ck(item.verify(&bytes), "I5_INVENTORY_SOURCE")?;
            inventory.push(json!({"kind":item.kind as u8,"height":item.height,"length":item.length,"sha256":hex::encode(item.sha256)}));
        }
        need(
            ck(setup::read(&head_path, 4096), "I5_INVENTORY_HEAD")?.as_slice() == head.as_slice(),
            "I5_INVENTORY_SNAPSHOT_MOVED",
        )?;
        let result = json!({"schema":"cec-dpos-i5-r1-public-source-inventory-v1","boundary":boundary,"owner":OWNERS[n],"selected_head_sha256":hex::encode(Sha256::digest(&head)),"public_record_sha256":hex::encode(record_id),"manifest_sha256":hex::encode(manifest_id),"height":manifest.height,"evidence_descriptor_sha256":hex::encode(Sha256::digest(&manifest.evidence)),"manifest_bytes":raw.len(),"source_objects":manifest.objects.len(),"source_bytes":ck(manifest.source_bytes(),"I5_INVENTORY_SIZE")?,"source_bytes_cap":cec_abci::recovery_history::SOURCE_BYTES_CAP,"objects":inventory});
        save(
            &self.root.join(format!(
                "{}-{boundary}-public-source-inventory.json",
                OWNERS[n]
            )),
            &result,
        )?;
        Ok(result)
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
        let archive = ArchiveWorkerPin {
            sha256: id(&archive.sha256_hex)?,
            path: archive.path,
        };
        let engine = self.native.join("engine-genesis.json");
        let history = self.root.join("history");
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper.path,
            engine_genesis: &engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: archive,
        };
        for n in 0..3 {
            let status = ck(setup::create_wallet(&self.request(n), &env), "I5_CREATE")?;
            need(
                status.state == SetupState::AwaitingServiceProtection,
                "I5_CREATE_STATE",
            )?;
        }
        Ok(json!({"status":"OWNERS_AWAITING_REAL_PROTECTION","owners":3}))
    }
    fn card(&self, n: usize, change: bool) -> Check<(String, Vec<u8>)> {
        let raw = ck(
            setup::read(
                &self.root.join("public-cards").join(format!(
                    "{}-{}",
                    OWNERS[n],
                    if change { "change" } else { "receive" }
                )),
                16384,
            ),
            "I5_CARD",
        )?;
        need(
            raw.starts_with(b"PNDRS08B\x02") && raw.len() >= 43,
            "I5_CARD_FORMAT",
        )?;
        Ok((hex::encode(&raw[11..43]), raw.to_vec()))
    }
    fn recovered_recipient_key(&self, endpoint: &Path) -> Check<PathBuf> {
        let restored = self.root.join("recovery/r");
        let material = restored.join("original-inputs");
        need(
            ck(
                setup::read(&restored.join("restore-complete"), 64),
                "I5_RECIPIENT_RESTORE_COMPLETE",
            )?
            .as_slice()
                == b"CEC-S26-RESTORED-REOPENED\n"
                && matches!(std::fs::symlink_metadata(restored.join("restored/keyring/pndr-restore-incomplete")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "I5_RECIPIENT_RESTORE_NOT_COMPLETE",
        )?;
        let independent: Value = read(&self.root.join("saved-recovery/r-trust.json"))?;
        let original: [u8; 160] = ck(
            ck(
                hex::decode(independent["original"].as_str().ok_or("I5_ORIGINAL")?),
                "I5_ORIGINAL",
            )?
            .try_into(),
            "I5_ORIGINAL",
        )?;
        let c = self.genesis.ledger().context();
        need(
            ck(
                setup::read(&material.join("original"), 160),
                "I5_RECIPIENT_ORIGINAL",
            )?
            .as_slice()
                == original
                && original[..32] == c.network
                && original[32..64] == c.config
                && original[64..96] == c.profile
                && original[96..128] == self.genesis.ledger().genesis_hash(),
            "I5_RECIPIENT_ORIGINAL_CONTEXT",
        )?;
        let history = ck(
            crate::pndr_owner_restore::CurrentHistorySourceV2::decode(
                &ck(
                    setup::read(&material.join("history-trust"), 262144),
                    "I5_RECIPIENT_HISTORY_TRUST",
                )?,
                &original,
            ),
            "I5_RECIPIENT_HISTORY_CONTEXT",
        )?;
        let trust = ck(history.initialization_trust(), "I5_RECIPIENT_INITIAL_TRUST")?;
        let descriptor = self.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or("I5_RECIPIENT_ADMISSION")?;
        need(
            trust.genesis.artifact == descriptor.nam_genesis().artifact_identity()
                && trust.genesis.proof == descriptor.profile_id()
                && trust.genesis.policy == descriptor.nam_context().policy
                && trust.descriptor == cec_ledger::descriptor_digest(descriptor.bytes())
                && history.source.engine_genesis_sha256_hex
                    == hex::encode(self.genesis.engine_sha256())
                && ck(history.authorization(), "I5_RECIPIENT_PERMIT")?
                    == ck(
                        cec_core::cj::encode(permit.manifest()),
                        "I5_RECIPIENT_PERMIT",
                    )?,
            "I5_RECIPIENT_INDEPENDENT_PINS",
        )?;
        let own = ck(
            setup::read(&material.join("enrollment"), 16384),
            "I5_RECIPIENT_ENROLLMENT",
        )?;
        need(
            own.as_slice()
                == ck(
                    setup::read(&self.root.join("r/own-receive-enrollment"), 16384),
                    "I5_RECIPIENT_ORIGINAL_ENROLLMENT",
                )?
                .as_slice(),
            "I5_RECIPIENT_EXACT_ENROLLMENT",
        )?;
        let (pair, _, _) = ck(
            crate::pndr_send_protection::enrollment_context(&own),
            "I5_RECIPIENT_PAIR",
        )?;
        let fence = ck(
            crate::pndr_owner_restore::committed(
                &ck(
                    setup::read(&restored.join("same-pair-fence"), pair.capacity.max_body()),
                    "I5_RECIPIENT_FENCE",
                )?,
                &pair,
            ),
            "I5_RECIPIENT_SIGNED_FENCE",
        )?;
        let epoch = ck(
            crate::pndr_owner_restore::epoch(&fence),
            "I5_RECIPIENT_EPOCH",
        )?;
        let writer = ck(
            setup::read(&restored.join("writer-context"), 40),
            "I5_RECIPIENT_WRITER",
        )?;
        need(
            fence.statement().kind == cec_core::pndr_publication::FENCE
                && fence.statement().native.parent == fence.statement().native.head
                && writer.len() == 40
                && writer[..8] == epoch.0.to_be_bytes()
                && writer[8..] == epoch.1,
            "I5_RECIPIENT_COMPLETED_FENCE_EPOCH",
        )?;
        let key = material.join("receive-key-cipher");
        let cipher = ck(setup::read(&key, 65536), "I5_RECIPIENT_IMPORTED_KEY")?;
        let locator = hex::encode(Sha256::digest(&cipher));
        let (_, card) = self.card(2, false)?;
        let context = ck(
            cec_crypto::pndr_nd1::Context::new(
                c.network,
                c.config,
                c.profile,
                self.genesis.ledger().genesis_hash(),
                cec_crypto::pndr_nd1::Purpose::Delivery,
                1,
                1,
            ),
            "I5_RECIPIENT_CONTEXT",
        )?;
        let now = u64::from_be_bytes(ck(
            ck(
                setup::read(&self.root.join("clock"), 8),
                "I5_RECIPIENT_CLOCK",
            )?
            .as_slice()
            .try_into(),
            "I5_RECIPIENT_CLOCK",
        )?);
        recovered_recipient_binding(
            &cipher,
            &card,
            id(independent["receive_root"].as_str().ok_or("I5_ROOT")?)?,
            &context,
            now,
            &original,
            &own,
            &ck(
                setup::read(&endpoint.join("enrollment"), 16384),
                "I5_RECIPIENT_BASE",
            )?,
            &ck(
                setup::read(
                    &endpoint.join("routes").join(&locator).join("enrollment"),
                    16384,
                ),
                "I5_RECIPIENT_ROUTE",
            )?,
        )?;
        Ok(key)
    }
    fn settings(&self, n: usize, change: bool, restored: bool, setup_mode: bool) -> Check<Value> {
        let owner = self.owner(n);
        let endpoint = self.root.join(OWNERS[n]);
        let material = if restored {
            self.root.join("recovery/r/original-inputs")
        } else {
            owner.clone()
        };
        let mut recipients = serde_json::Map::new();
        for other in 0..3 {
            if other != n {
                let key = if other == 2
                    && !setup_mode
                    && self.root.join("original-owner-offline.json").exists()
                {
                    self.recovered_recipient_key(&endpoint)?
                } else {
                    self.owner(other).join("receive-key.cipher")
                };
                let locator =
                    hex::encode(Sha256::digest(ck(std::fs::read(&key), "I5_RECIPIENT_KEY")?));
                recipients.insert(locator.clone(),json!({"enrollment":pin(&endpoint.join("routes").join(&locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
            }
        }
        let funding: Value = read(&self.root.join("service-origin.json"))?;
        let required = funding["unix_seconds"]
            .as_u64()
            .ok_or("I5_SERVICE_ORIGIN")?
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1)
            .ok_or("I5_SERVICE_HORIZON")?;
        let mut result = json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":if restored {None} else {Some(pin(&self.root.join("provider-setup-plan"))?)},
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&if restored {material.join("enrollment")} else {endpoint.join("own-receive-enrollment")})?,
            "writer_context":pin(&if restored {self.root.join("recovery/r/writer-context")} else {endpoint.join("writer-context")})?,
            "original":pin(&material.join("original"))?,"recovery_backend":pin(&material.join(if restored {"software-backend"} else {"recovery-backend"}))?,
            "clock":self.root.join("clock"),"recipients":recipients,
            "sender_key_cipher":pin(&material.join(if restored {"change-key-cipher"} else {"change-key.cipher"}))?,
            "discovery_original":pin(&if restored {material.join(if change {"change-discovery"} else {"receive-discovery"})} else {endpoint.join(if change {"sender-original"} else {"own-receive-original"})})?,
            "discovery_key_cipher":pin(&material.join(if restored {if change {"change-key-cipher"} else {"receive-key-cipher"}} else {if change {"change-key.cipher"} else {"receive-key.cipher"}}))?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":required});
        if !setup_mode && !change {
            result["current_discovery_worker"] = ck(
                serde_json::to_value(self.role("current_discovery")?),
                "I5_CURRENT_DISCOVERY",
            )?;
        }
        if restored && material.join("replacement-bootstrap").exists() {
            return Err("I5_CHANGED_PROVIDER_REPLACEMENT_UNSUPPORTED".into());
        }
        Ok(result)
    }
    fn protect(&self) -> Check<Value> {
        dir(&self.root.join("saved-recovery"))?;
        dir(&self.root.join("public-cards"))?;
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
            let owner = self.owner(n);
            let source = crate::pndr_owner_restore::OriginalHistorySource {
                schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
                engine_genesis_sha256_hex: hex::encode(self.genesis.engine_sha256()),
                address: ck(
                    self.manifest["validators"][0]["api_address"]
                        .as_str()
                        .ok_or("I5_API")?
                        .parse(),
                    "I5_API",
                )?,
            };
            let trust = self.genesis.initialization_trust();
            let source = crate::pndr_owner_restore::CurrentHistorySourceV2 {
                schema: crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: "dpos-i5-local-v1".into(),
                source,
                genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                proof_hex: hex::encode(trust.genesis.proof),
                policy_hex: hex::encode(trust.genesis.policy),
                descriptor_hex: hex::encode(trust.descriptor),
                local_authorization_b64: cec_api::encode(&ck(
                    setup::read(&self.native.join("pndr-local-authorization.json"), 262144),
                    "I5_ORIGINAL_PERMIT",
                )?),
            };
            let trust = owner.join("history-trust");
            let original_trust = ck(serde_json::to_vec(&source), "I5_ORIGINAL_TRUST")?;
            match std::fs::symlink_metadata(&trust) {
                Ok(_) => need(
                    ck(setup::read(&trust, 262144), "I5_RETAINED_TRUST")?.as_slice()
                        == original_trust.as_slice(),
                    "I5_ORIGINAL_TRUST_CHANGED",
                )?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ck(
                        setup::write_new(&trust, &original_trust),
                        "I5_ORIGINAL_TRUST_WRITE",
                    )?;
                }
                Err(_) => return Err("I5_ORIGINAL_TRUST_METADATA".into()),
            }
            let services: ServiceSettings = ck(
                serde_json::from_value(self.settings(n, false, false, true)?),
                "I5_SETUP_SERVICES",
            )?;
            if n == 2 {
                // Independently capture ORIGINAL admitted setup identities before
                // any r kit/loss. Imported recovery DATA never supplies these
                // provider-side expectations. Existing signed kit/setup checks
                // and wallet native-context authentication remain mandatory.
                let mut bindings = b"CEC-DPOS-I5-ORIGINAL-PUBLIC-BINDINGS-v1\0".to_vec();
                bindings.extend(self.genesis.engine_sha256());
                bindings.extend(Sha256::digest(ck(
                    setup::read(&self.native.join("pndr-local-authorization.json"), 262144),
                    "I5_ORIGINAL_PERMIT",
                )?));
                bindings.extend(Sha256::digest(&original_trust));
                let setup_binding = ck(
                    setup::read(&self.root.join("provider-setup-inputs"), 32),
                    "I5_ORIGINAL_SETUP_BINDING",
                )?;
                need(setup_binding.len() == 32, "I5_ORIGINAL_SETUP_BINDING")?;
                bindings.extend(Sha256::digest(&*setup_binding));
                ck(
                    setup::write_new(&self.root.join("original-public-bindings"), &bindings),
                    "I5_ORIGINAL_PUBLIC_BINDINGS",
                )?;
            }
            let protected = ck(
                setup::protect_wallet(&self.request(n), &env, services, trust),
                "I5_PROTECT",
            )?;
            need(
                protected.status().state == SetupState::SaveRecoveryKit,
                "I5_FRESH_KIT_STATE",
            )?;
            self.dependency_inventory(n, "before-kit")?;
            let kit = self
                .root
                .join("saved-recovery")
                .join(format!("{}-original-kit", OWNERS[n]));
            ck(protected.save_recovery_kit(kit.clone()), "I5_SAVE_KIT")?;
            ck(protected.check_saved_kit(kit), "I5_CHECK_KIT")?;
            need(
                protected.status().state == SetupState::ReadyToReceive
                    && protected.status().service_protection_verified,
                "I5_REAL_PROTECTION",
            )?;
            let card = protected.recovery_card();
            save(
                &self
                    .root
                    .join("saved-recovery")
                    .join(format!("{}-trust.json", OWNERS[n])),
                &json!({"original":hex::encode(card.original),"receive_root":hex::encode(card.receive_root),"change_root":hex::encode(card.change_root),"required_until":card.required_until}),
            )?;
            for (name, source) in [("receive", "receive-bundle"), ("change", "change-bundle")] {
                ck(
                    setup::write_new(
                        &self
                            .root
                            .join("public-cards")
                            .join(format!("{}-{name}", OWNERS[n])),
                        &ck(setup::read(&owner.join(source), 16384), "I5_PUBLIC_CARD")?,
                    ),
                    "I5_PUBLIC_CARD_SAVE",
                )?;
            }
        }
        Ok(json!({"status":"ORIGINAL_KITS_CHECKED","actual_two_copy_protection":true}))
    }
    fn config(&self, input: &Input) -> Check<Value> {
        let n = input.owner;
        let restored = input.restored;
        need(!restored || n == 2, "I5_RESTORE_OWNER")?;
        let owner = self.owner(n);
        let c = self.genesis.ledger().context();
        let mut value = json!({"schema":runtime::SCHEMA,"owner_root":self.root,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),
            "socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,false)?.0,"own_change_root_hex":self.card(n,true)?.0,
            "engine_genesis":pin(&self.native.join("engine-genesis.json"))?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,
            "history_blocks":self.root.join("history"),"public_pages":owner.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":self.settings(n,!input.receive,restored,false)?,"release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][0]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":1800,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":input.height});
        if restored {
            let result: Value = read(&self.root.join("restore-result.json"))?;
            value["wallet_directory"] = result["indexed_wallet"].clone();
            value["restored_indexed_directory"] = result["indexed_wallet"].clone();
            value["keyring_directory"] = result["keyring"].clone();
            value["public_pages"] = result["public_pages"].clone();
            value["history_blocks"] = result["history_cache"].clone();
        }
        Ok(value)
    }
    fn actor<T>(
        &self,
        input: &Input,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        let config: OwnerRuntimeConfig = ck(
            serde_json::from_value(self.config(input)?),
            "I5_OWNER_CONFIG",
        )?;
        let actor = ck(OwnerRuntimeHandle::start(config), "I5_OWNER_START")?;
        let clientdir = if input.restored {
            self.root.join("recovery/r/client")
        } else {
            self.owner(input.owner).join("client")
        };
        let result = (|| {
            dir(&clientdir)?;
            let client = ck(
                RuntimeClient::open(
                    &self.root.join(format!("owner-{}.sock", input.owner)),
                    &clientdir,
                ),
                "I5_OWNER_CLIENT",
            )?;
            action(&client, &actor)
        })();
        let report = ck(actor.stop(), "I5_OWNER_STOP")?;
        need(report.terminal_error.is_none(), "I5_OWNER_TERMINAL")?;
        result
    }
    fn contacts(&self, input: &Input) -> Check<Value> {
        self.actor(input, |client, _| {
            let contacts = [(input.owner, false), (input.owner, true), (1, false)]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>();
            for (n, change) in contacts {
                let (root, raw) = self.card(n, change)?;
                let command = Command::VerifyContact {
                    root_hex: root.clone(),
                    label: "I5 independently enrolled owner".into(),
                    history_b64: vec![cec_api::encode(&raw)],
                };
                let result = client.contact_payment(command.clone());
                let deadline = Instant::now() + Duration::from_secs(180);
                let mut result = result;
                while matches!(result, Err(ClientError::UnknownQueryOriginal))
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(200));
                    result = client.contact_payment(Command::Contact {
                        root_hex: root.clone(),
                    });
                }
                let response = ck(result, "I5_CONTACT")?;
                need(response.valid_for(&command), "I5_CONTACT_BINDING")?;
            }
            Ok(json!({"status":"CURRENT_CONTACTS_CHECKED"}))
        })
    }
    fn restore(&self, check: u8) -> Check<Value> {
        let workspace = match check {
            0 => "recovery/kit-check",
            1 => "recovery/kit-check-resume-01",
            2 => "recovery/kit-check-resume-02",
            3 => "recovery/kit-check-resume-03",
            4 => "recovery/kit-check-resume-04",
            5 => "recovery/kit-check-r1-successor",
            6 => "recovery/kit-check-r1-history",
            7 => "recovery/kit-check-r1-published",
            _ => return Err("I5_RESTORE_CHECKING_WORKSPACE".into()),
        };
        let resume_existing = check != 0;
        let trust: Value = read(&self.root.join("saved-recovery/r-trust.json"))?;
        let original: [u8; 160] = ck(
            ck(
                hex::decode(trust["original"].as_str().ok_or("I5_ORIGINAL")?),
                "I5_ORIGINAL",
            )?
            .try_into(),
            "I5_ORIGINAL",
        )?;
        let pin_role = |name: &str| -> Check<ArchiveWorkerPin> {
            let p = self.role(name)?;
            Ok(ArchiveWorkerPin {
                sha256: id(&p.sha256_hex)?,
                path: p.path,
            })
        };
        dir(&self.root.join("recovery"))?;
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: KitCheckRequest {
                trust: KitTrust {
                    original,
                    receive_root: id(trust["receive_root"].as_str().ok_or("I5_ROOT")?)?,
                    change_root: id(trust["change_root"].as_str().ok_or("I5_ROOT")?)?,
                    required_until: trust["required_until"].as_u64().ok_or("I5_UNTIL")?,
                    transport: TransportMode::Off,
                },
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.root.join("saved-recovery/r-original-kit"),
                worker: pin_role("archive")?,
                workspace: self.root.join(workspace),
            },
            destination: self.root.join("recovery/r"),
            coordinator: self.root.join("r/c.sock"),
            archive_verifier: pin_role("verifier")?,
            envelope_worker: pin_role("envelope")?,
            provider_worker: pin_role("provider")?,
            history_helper: pin_role("helper")?,
            engine_genesis: self.native.join("engine-genesis.json"),
            clock: self.root.join("clock"),
            archive_codec: runtime::ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds: 7200,
        };
        let refusal_record = json!({"status":"EXPECTED_REFUSAL","scope":"required original-kit preflight","writer_created":false,"credit_created":false,"original_saved_kit_retained":true});
        if matches!(check, 5 | 6 | 7) {
            let destination = &request.destination;
            need(
                setup::read(
                    &destination.join("restored/keyring/pndr-restore-incomplete"),
                    64,
                )
                .is_ok_and(|raw| raw.as_slice() == b"CEC-OWNER-RESTORE-INCOMPLETE\n")
                    && setup::read(&destination.join("writer-context"), 40)
                        .is_ok_and(|raw| raw.len() == 40)
                    && setup::read(&destination.join("same-pair-fence"), 65536)
                        .is_ok_and(|raw| !raw.is_empty())
                    && matches!(std::fs::symlink_metadata(destination.join("restore-complete")), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                    && read::<Value>(&self.root.join("missing-kit-refusal.json"))?
                        == refusal_record
                    && matches!(std::fs::symlink_metadata(&request.kit.workspace), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                "I5_R1_POST_FENCE_RETAINED_ONLY",
            )?;
        } else if matches!(check, 3 | 4) {
            // Phase recognition is DATA only. The maintained restore path must
            // still authenticate the original kit, guarded archive, history and
            // current provider epoch before obtaining writer authority.
            need(
                ck(
                    crate::pndr_owner_restore::imported_guarded_resume(&request.destination),
                    "I5_RESTORE_IMPORTED_GUARDED_STATE",
                )? && read::<Value>(&self.root.join("missing-kit-refusal.json"))? == refusal_record
                    && matches!(std::fs::symlink_metadata(&request.kit.workspace), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                "I5_RESTORE_IMPORTED_GUARDED_ONLY",
            )?;
        } else if resume_existing {
            need(
                ck(
                    crate::pndr_owner_restore::pre_history_resume(&request.destination),
                    "I5_RESTORE_PARTIAL_STATE",
                )? && read::<Value>(&self.root.join("missing-kit-refusal.json"))? == refusal_record
                    && !request.kit.workspace.exists(),
                "I5_RESTORE_PRE_HISTORY_ONLY",
            )?;
        } else {
            // Exercise the same required-kit check used before restore can obtain
            // writer authority. No working-wallet data or substitute kit is offered.
            let missing = KitCheckRequest {
                trust: request.kit.trust.clone(),
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.root.join("saved-recovery/required-kit-unavailable"),
                worker: ArchiveWorkerPin {
                    path: request.kit.worker.path.clone(),
                    sha256: request.kit.worker.sha256,
                },
                workspace: self.root.join("recovery/missing-kit-check"),
            };
            need(!missing.kit.exists(), "I5_MISSING_KIT_FIXTURE")?;
            let refusal = crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(&missing);
            need(
                matches!(refusal, Err(crate::WalletError::Permissions))
                    && !missing.workspace.exists()
                    && !request.destination.exists(),
                "I5_MISSING_KIT_MUST_REFUSE_BEFORE_WRITER_OR_CREDIT",
            )?;
            save(&self.root.join("missing-kit-refusal.json"), &refusal_record)?;
        }
        let report = ck(
            if resume_existing {
                crate::pndr_owner_restore::resume(request)
            } else {
                crate::pndr_owner_restore::restore(request)
            },
            "I5_ORIGINAL_KIT_RESTORE",
        )?;
        need(report.disk_reopened, "I5_RESTORE_REOPEN")?;
        Ok(
            json!({"status":"ORIGINAL_KIT_RESTORED","verified_height":report.verified_height,"writer_generation":report.writer_generation,
            "indexed_wallet":report.indexed_wallet,"keyring":report.keyring,"public_pages":report.public_pages,"history_cache":report.history_cache,
            "original_inputs":report.original_inputs,"writer_context":report.writer_context,"available_received":report.available_received}),
        )
    }
    fn snapshot(&self, input: &Input) -> Check<Value> {
        let config = self.config(input)?;
        let path = self.root.join(format!(
            "inspect-{}-{}-{}.json",
            input.owner,
            input.height,
            if input.restored {
                "restored"
            } else {
                "original"
            }
        ));
        if path.exists() {
            need(
                read::<Value>(&path)? == config,
                "I5_INSPECTION_CONFIGURATION_CHANGED",
            )?;
        } else {
            save(&path, &config)?;
        }
        let mut owner = ck(dpos_i5_native::open(&path), "I5_OPEN_PUBLISHED")?;
        ck(
            owner.dpos_command(crate::dpos_owner::Command::Sync {
                height: input.height,
            }),
            "I5_SYNC",
        )?;
        let mut rows = Vec::new();
        for note in ck(owner.wallet.store.nam_notes(None, 32), "I5_NOTES")? {
            let opening = ck(note.opening(), "I5_OPENING")?;
            let eligible = owner
                .wallet
                .pndr_eligible(&mut owner.view, note.nullifier)
                .is_ok();
            rows.push(json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"origin":hex::encode(note.origin),"position":note.position,
                "asset":hex::encode(opening.asset),"amount":opening.amount,"eligible":eligible,"spent":ck(owner.view.spend(&note.nullifier),"I5_SPEND")?.is_some()}));
        }
        let state = ck(owner.view.staking(), "I5_STAKING")?.ok_or("I5_STAKING")?;
        let d = state.diagnostics();
        let result = if let Some(request) = &input.request {
            state.result(id(request)?).map(|r|json!({"request":hex::encode(r.request),"result_id":r.identity().map(hex::encode).ok(),
                "effective_height":r.effective_height,"effective_seconds":r.effective_seconds,"effective_nanos":r.effective_nanos,
                "block":hex::encode(r.block),"reserve_quanta":r.metadata.units.get(),"requested_units":r.requested_units.get(),
                "quote_backing_quanta":r.quote_backing.get(),"quote_supply":r.quote_supply.get(),
                "maturity_seconds":r.metadata.maturity_seconds.to_string(),"liability_deadline":r.liability_deadline}))
        } else {
            None
        };
        let registry = ck(owner.view.nam_registry(), "I5_REGISTRY")?;
        let native = registry.native();
        let mut payment = None;
        if let Some(tx) = &input.transaction {
            let tx = id(tx)?;
            for index in 0..owner.view.payment_count() {
                let row = ck(owner.view.payment(index), "I5_PAYMENT")?;
                if row.tx == tx {
                    let candidate = ck(
                        cec_nam::operation::Candidate::decode(&row.payment),
                        "I5_PAYMENT_BYTES",
                    )?;
                    payment = Some(
                        json!({"transaction":hex::encode(tx),"height":row.height,"fee":candidate.body.fee,
                        "ordinary_transfer":matches!(candidate.body.kind,cec_nam::operation::Kind::Transfer),
                        "nullifiers":candidate.body.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),
                        "outputs":candidate.body.outputs.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>()}),
                    );
                    break;
                }
            }
        }
        Ok(
            json!({"height":owner.view.height(),"state_hash":hex::encode(owner.view.state_hash()),"native_seconds":state.seconds(),"native_nanos":state.nanos(),
            "notes":rows,"claims":ck(owner.dpos_command(crate::dpos_owner::Command::Status),"I5_CLAIMS")?,"exit_result":result,
            "staking":{"backing_quanta":d.backing.get(),"reserve_quanta":d.held_reserve.get(),"paid_native_quanta":d.paid_native.to_string(),
                "funded_rewards_quanta":d.funded_rewards.to_string(),"operator_units":d.operator_units.get(),"delegator_units":d.delegator_units.get(),
                "supply_units":state.pool().supply.get(),"claim_count":d.claim_count,"reserved_slots":d.reserved_slots,"evidence_complete":matches!(d.evidence,cec_ledger::staking::EvidenceStatus::Complete)},
            "native_supply":{"genesis_issued":native.genesis_issued.to_string(),"future_issued":native.future_issued.to_string(),"burned":native.burned.to_string(),"eligible_rewards":native.eligible_rewards.to_string()},
            "payment":payment,"collected_fees_atomic":ck(owner.view.collected_fees(),"I5_FEES")?.to_string()}),
        )
    }
    fn send(&self, input: &Input) -> Check<Value> {
        need(
            input.owner == 2 && input.restored,
            "I5_ONWARD_RESTORED_OWNER",
        )?;
        let nf = id(input
            .payout_nullifier
            .as_deref()
            .ok_or("I5_REDEEMED_NOTE_REQUIRED")?)?;
        let before = self.snapshot(input)?;
        let eligible = before["notes"]
            .as_array()
            .ok_or("I5_NOTES")?
            .iter()
            .filter(|n| {
                n["asset"] == hex::encode(cec_nam::note::NATIVE)
                    && n["eligible"] == true
                    && n["spent"] == false
            })
            .collect::<Vec<_>>();
        need(
            eligible.len() == 1 && eligible[0]["nullifier"] == hex::encode(nf),
            "I5_EXACT_REDEEMED_FUNDING",
        )?;
        self.actor(input,|client,actor| {
            let legs=vec![PaymentLeg {root_hex:self.card(1,false)?.0,asset_hex:hex::encode(cec_nam::note::NATIVE),amount:100}];
            let command=Command::Quote {legs:legs.clone(),fee:7,memo:"I5 exact redeemed native note".into(),request_id:None};
            let response=ck(client.contact_payment(command.clone()),"I5_ONWARD_QUOTE")?;need(response.valid_for(&command),"I5_ONWARD_QUOTE_BINDING")?;
            let Response::Quote {quote}=response else {return Err("I5_ONWARD_QUOTE_KIND".into())};
            let command_id=ck(client.new_contact_command_id(),"I5_ONWARD_COMMAND")?;
            let retained=ck(client.retain_contact_confirmation(command_id.clone(),quote),"I5_ONWARD_INTENT")?;
            save(&self.root.join("onward-intent.json"),&json!({"command":command_id,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"exact_input_nullifier":hex::encode(nf),"fee":7,"recipient_amount":100}))?;
            ck(client.deliver_once(&retained),"I5_ONWARD_RELEASE")?;
            let end=Instant::now()+Duration::from_secs(1800);
            loop {need(!actor.is_finished() && Instant::now()<end,"I5_ONWARD_OBSERVATION_DEADLINE")?;
                if let Ok(reply)=client.query_original(&retained) {if let Some(Response::Operation {operation})=reply.contact_payment {
                    need(operation.legs==legs && operation.fee==Some(7),"I5_ONWARD_OPERATION_BINDING")?;
                    if let Some(tx)=operation.transaction_id_hex {
                        let address=ck(self.manifest["validators"][0]["api_address"].as_str().ok_or("I5_API")?.parse(),"I5_API")?;
                        // A retained candidate already has a transaction ID. Keep
                        // its actor alive through protection and actual dispatch.
                        // This node response is a wake-up hint; the following
                        // signed replay establishes financial inclusion.
                        if let Ok(reply)=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()},65536,Duration::from_secs(3)) {
                            if reply.into_result().is_ok_and(|data|data["status"]=="CHECKPOINTED") {
                                return Ok(json!({"transaction":tx,"command":command_id,"exact_input_nullifier":hex::encode(nf),"scope":"node_hint_authenticated_receipt_follows"}));
                            }
                        }
                    }}}
                std::thread::sleep(Duration::from_millis(250));}
        })
    }
    fn receive(&self, input: &Input) -> Check<Value> {
        self.actor(input, |client, actor| {
            let end = Instant::now() + Duration::from_secs(1800);
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "I5_RECIPIENT_IMPORT_DEADLINE",
                )?;
                if let Ok(Response::Discovery { new_payments, .. }) =
                    client.contact_payment(Command::Discover { limit: 8 })
                {
                    if new_payments > 0 {
                        return Ok(json!({"new_payments":new_payments}));
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        self.snapshot(input)
    }
}
pub fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    need(
        input.is_absolute() && output.is_absolute() && output.starts_with(ROOT),
        "I5_PHASE_PATH",
    )?;
    let input: Input = read(input)?;
    need(
        input.owner < 3 && input.height > 0 && input.height <= 4096,
        "I5_PHASE_CONTEXT",
    )?;
    let run = Journey::load(stage)?;
    let result = match stage {
        "create" => run.create(),
        "protect" => run.protect(),
        "inventory" => run.dependency_inventory(input.owner, "before-loss"),
        "config" => run.config(&input),
        "contacts" => run.contacts(&input),
        "restore" => run.restore(0),
        "resume-restore" => run.restore(1),
        "resume-restore-02" => run.restore(2),
        "resume-restore-03" => run.restore(3),
        "resume-restore-04" => run.restore(4),
        "resume-restore-r1" => run.restore(5),
        "resume-restore-r1-history" => run.restore(6),
        "resume-restore-r1-published" => run.restore(7),
        "status" => run.snapshot(&input),
        "send" => run.send(&input),
        "receive" => run.receive(&input),
        _ => Err("I5_PHASE_STAGE".into()),
    }?;
    save(output, &result)?;
    Ok(result)
}

#[cfg(test)]
#[test]
fn r1_corrective_roles_keep_original_context_and_refuse_extra_roles() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "cec-i5-r1-role-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&root).unwrap();
    let mut replacements = json!({});
    for name in ["provider", "wallet"] {
        let path = root.join(name);
        std::fs::write(&path, name).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        replacements[name] = serde_json::to_value(pin(&path).unwrap()).unwrap();
    }
    let original = json!({"provider":{"old":1},"wallet":{"old":2},"helper":{"unchanged":3}});
    let run_id = json!("c722be6738b24f25ab61583bb9d8d6f1");
    let selection = json!({"schema":"cec-dpos-i5-r1-successor-selection-v1", "run_id":run_id,
        "original_runtime_sha256":"original", "manifest_sha256":"manifest",
        "original_roles":original, "replacement_roles":replacements});
    let roles = r1_runtime_roles(
        &original,
        &selection,
        "original",
        "manifest",
        &run_id,
        "resume-restore-r1",
    )
    .unwrap();
    assert_eq!(roles["helper"], original["helper"]);
    assert_eq!(
        roles["provider"],
        selection["replacement_roles"]["provider"]
    );
    for stage in [
        "create",
        "protect",
        "restore",
        "resume-restore-03",
        "resume-restore-r1-history",
        "resume-restore-r1-published",
    ] {
        assert!(
            r1_runtime_roles(
                &original, &selection, "original", "manifest", &run_id, stage
            )
            .is_err()
        );
    }
    let mut history_selection = selection.clone();
    history_selection["repair_stage"] = json!("retained-history-data");
    assert!(
        r1_runtime_roles(
            &original,
            &history_selection,
            "original",
            "manifest",
            &run_id,
            "resume-restore-r1-history"
        )
        .is_ok()
    );
    let mut published_selection = selection.clone();
    published_selection["repair_stage"] = json!("owned-published-restore");
    assert!(
        r1_runtime_roles(
            &original,
            &published_selection,
            "original",
            "manifest",
            &run_id,
            "resume-restore-r1-published"
        )
        .is_ok()
    );
    assert!(
        r1_runtime_roles(
            &original,
            &history_selection,
            "original",
            "manifest",
            &run_id,
            "resume-restore-r1-published"
        )
        .is_err()
    );
    for key in [
        "run_id",
        "original_runtime_sha256",
        "manifest_sha256",
        "original_roles",
    ] {
        let mut wrong = selection.clone();
        wrong[key] = json!("changed");
        assert!(
            r1_runtime_roles(&original, &wrong, "original", "manifest", &run_id, "config").is_err()
        );
    }
    let mut extra = selection.clone();
    extra["replacement_roles"]["helper"] = replacements["wallet"].clone();
    assert!(
        r1_runtime_roles(&original, &extra, "original", "manifest", &run_id, "config").is_err()
    );
    let mut corrupt = selection.clone();
    corrupt["replacement_roles"]["wallet"]["sha256_hex"] = json!(hex::encode([0; 32]));
    assert!(
        r1_runtime_roles(
            &original, &corrupt, "original", "manifest", &run_id, "config"
        )
        .is_err()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
#[test]
fn recovered_recipient_exact_signed_binding_and_refusals() {
    // Original public receiving metadata and imported ciphertext only. This
    // reads no lost wallet/backend and creates no service, writer or payment.
    let root = Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
    );
    let raw = setup::read(&root.join("saved-recovery/r-trust.json"), 16384).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        "22fc4833846320676f7b184f7541bdae30117123381422ba65da689e95833a45"
    );
    let trust: Value = serde_json::from_slice(&raw).unwrap();
    let original: [u8; 160] = hex::decode(trust["original"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let context = cec_crypto::pndr_nd1::Context::new(
        original[..32].try_into().unwrap(),
        original[32..64].try_into().unwrap(),
        original[64..96].try_into().unwrap(),
        original[96..128].try_into().unwrap(),
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let independent = id(trust["receive_root"].as_str().unwrap()).unwrap();
    let cipher = setup::read(
        &root.join("recovery/r/original-inputs/receive-key-cipher"),
        65536,
    )
    .unwrap();
    let card = setup::read(&root.join("public-cards/r-receive"), 16384).unwrap();
    let own = setup::read(&root.join("r/own-receive-enrollment"), 16384).unwrap();
    let base = setup::read(&root.join("q/enrollment"), 16384).unwrap();
    let locator: [u8; 32] = Sha256::digest(&cipher).into();
    let route = setup::read(
        &root
            .join("q/routes")
            .join(hex::encode(locator))
            .join("enrollment"),
        16384,
    )
    .unwrap();
    let now = u64::from_be_bytes(
        setup::read(&root.join("clock"), 8)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap(),
    );
    let check = |cipher: &[u8], card: &[u8], root, context: &_, own: &[u8], route: &[u8]| {
        recovered_recipient_binding(
            cipher, card, root, context, now, &original, own, &base, route,
        )
    };
    assert!(
        matches!(check(&cipher, &card, independent, &context, &own, &route), Ok(value) if value == locator)
    );
    assert!(check(&[], &card, independent, &context, &own, &route).is_err());
    assert!(
        check(
            b"changed ciphertext",
            &card,
            independent,
            &context,
            &own,
            &route
        )
        .is_err()
    );
    assert!(check(&cipher, &card, [0; 32], &context, &own, &route).is_err());
    assert!(check(&cipher, &card, independent, &context, &[], &route).is_err());
    assert!(check(&cipher, &card, independent, &context, &own, &own).is_err());
    let wrong = cec_crypto::pndr_nd1::Context::new(
        [0; 32],
        context.config(),
        context.profile(),
        context.genesis(),
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    assert!(check(&cipher, &card, independent, &wrong, &own, &route).is_err());
    let mut changed_card = card.to_vec();
    let last = changed_card.len() - 1;
    changed_card[last] ^= 1;
    assert!(check(&cipher, &changed_card, independent, &context, &own, &route).is_err());
}
