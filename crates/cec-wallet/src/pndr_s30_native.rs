//! Focused original-kit journey. Controller assertions never become restore inputs.
//! Financial operations use the ordinary owner actor and its durable exact intent.
use super::*;
use crate::{
    pndr_owner_setup::{self, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
};

const SETUP_HEIGHT: u64 = 1;

pub(super) const S30_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01";

fn transport_marker_names(label: &str, ready: &str, handoff: &str) -> Check {
    need(
        matches!(label, "sender-1" | "sender-2"),
        "S30_NATIVE_READY_LABEL",
    )?;
    let nonce = ready
        .strip_prefix(&format!("{label}-transport-ready-"))
        .and_then(|name| name.strip_suffix(".json"))
        .ok_or("S30_NATIVE_READY_NAME")?;
    need(
        !nonce.is_empty()
            && nonce.len() <= 32
            && nonce.bytes().all(|b| b.is_ascii_digit())
            && handoff == format!("{label}-transport-handoff-{nonce}.json"),
        "S30_NATIVE_READY_NAME",
    )
}

#[test]
fn native_ready_marker_names_bind_sender_and_fresh_leaf_nonce() {
    for sender in ["sender-1", "sender-2"] {
        assert!(
            transport_marker_names(
                sender,
                &format!("{sender}-transport-ready-123.json"),
                &format!("{sender}-transport-handoff-123.json")
            )
            .is_ok()
        );
    }
    for (label, ready, handoff) in [
        (
            "sender-3",
            "sender-3-transport-ready-123.json",
            "sender-3-transport-handoff-123.json",
        ),
        (
            "sender-1",
            "sender-2-transport-ready-123.json",
            "sender-2-transport-handoff-123.json",
        ),
        (
            "sender-1",
            "sender-1-transport-ready-123.json",
            "sender-1-transport-handoff-124.json",
        ),
        (
            "sender-1",
            "../sender-1-transport-ready-123.json",
            "sender-1-transport-handoff-123.json",
        ),
        (
            "sender-1",
            "sender-1-transport-ready-.json",
            "sender-1-transport-handoff-.json",
        ),
        (
            "sender-1",
            "sender-1-transport-ready-../123.json",
            "sender-1-transport-handoff-../123.json",
        ),
    ] {
        assert!(transport_marker_names(label, ready, handoff).is_err());
    }
}

fn wait_transport_signal(path: &Path, expected: &Value, deadline: Instant) -> Check {
    loop {
        need(Instant::now() < deadline, "S30_NATIVE_READY_PARENT_EXPIRED")?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let signal: Value = check(
                    serde_json::from_slice(&read_private(path, 4096)?),
                    "S30_NATIVE_READY_HANDOFF",
                )?;
                need(
                    &signal == expected && Instant::now() < deadline,
                    "S30_NATIVE_READY_HANDOFF_BINDING",
                )?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::thread::sleep(
                Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now())),
            ),
            Err(_) => return Err("S30_NATIVE_READY_HANDOFF_FILE"),
        }
    }
}

/// Scheduling only: keep the selected local engine live during real HTTP
/// guards, then resume the quorum after the matching node queue ACK. Neither
/// marker authenticates payment inclusion or changes release authority.
pub(super) fn actor_native_hooks(
    root: &Path,
    label: &str,
    deadline: Instant,
) -> Check<(
    crate::pndr_owner_runtime::NativeReadyHook,
    crate::pndr_owner_runtime::NativeResponseHook,
)> {
    need(root == Path::new(S30_ROOT), "S30_NATIVE_READY_ROOT")?;
    private_dir(root)?;
    need(
        root.canonicalize().ok().as_deref() == Some(root),
        "S30_NATIVE_READY_ROOT",
    )?;
    need(
        std::env::var("CEC_PNDR_S30_NATIVE_READY_GATE").as_deref() == Ok("1")
            && std::env::var("CEC_PNDR_S30_PHASE").as_deref()
                == Ok(if label == "sender-1" {
                    "send-1"
                } else {
                    "send-2"
                }),
        "S30_NATIVE_READY_ENVIRONMENT",
    )?;
    let ready =
        std::env::var("CEC_PNDR_S30_NATIVE_READY_NAME").map_err(|_| "S30_NATIVE_READY_NAME")?;
    let handoff =
        std::env::var("CEC_PNDR_S30_NATIVE_HANDOFF_NAME").map_err(|_| "S30_NATIVE_READY_NAME")?;
    let response =
        std::env::var("CEC_PNDR_S30_NATIVE_RESPONSE_NAME").map_err(|_| "S30_NATIVE_READY_NAME")?;
    let resumed =
        std::env::var("CEC_PNDR_S30_NATIVE_RESUMED_NAME").map_err(|_| "S30_NATIVE_READY_NAME")?;
    transport_marker_names(label, &ready, &handoff)?;
    need(
        response == ready.replace("-transport-ready-", "-transport-response-")
            && resumed == ready.replace("-transport-ready-", "-transport-resumed-"),
        "S30_NATIVE_RESPONSE_NAME",
    )?;
    let ready = root.join(ready);
    let handoff = root.join(handoff);
    let response = root.join(response);
    let resumed = root.join(resumed);
    for path in [&ready, &handoff, &response, &resumed] {
        need(
            matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S30_NATIVE_READY_FRESH_INVOCATION_REQUIRED",
        )?;
    }
    let ready_for_response = ready.clone();
    let handoff_for_response = handoff.clone();
    let response_label = label.to_owned();
    let label = label.to_owned();
    let ready_hook: crate::pndr_owner_runtime::NativeReadyHook = Arc::new(move || {
        let result = (|| -> Check {
            need(Instant::now() < deadline, "S30_NATIVE_READY_PARENT_EXPIRED")?;
            publish_handoff(
                &ready,
                &json!({
                    "schema":"cec-pndr-s30-transport-ready-v1", "label":label,
                    "phase":"AFTER_INITIAL_RELEASE_GUARD_BEFORE_TCP_CONNECT",
                    "initial_release_guard_completed":true, "tcp_connect_started":false, "release_authority":"NONE"
                }),
            )?;
            let ready_sha256 = hex::encode(Sha256::digest(read_private(&ready, 4096)?.as_slice()));
            eprintln!("S30_NATIVE_READY stage=WAITING_FOR_PAUSED_QUORUM_ACK");
            wait_transport_signal(
                &handoff,
                &json!({
                    "schema":"cec-pndr-s30-transport-handoff-v1", "label":label,
                    "transport_ready_sha256":ready_sha256, "owned_quorum_paused":true, "release_authority":"NONE"
                }),
                deadline,
            )?;
            need(
                hex::encode(Sha256::digest(read_private(&ready, 4096)?.as_slice())) == ready_sha256,
                "S30_NATIVE_READY_MARKER_CHANGED",
            )?;
            eprintln!("S30_NATIVE_READY stage=PAUSED_QUORUM_ACKNOWLEDGED");
            Ok(())
        })();
        result.map_err(|stage| {
            eprintln!("S30_NATIVE_READY stage={stage}");
            cec_api::Code::Unavailable
        })
    });
    let response_hook: crate::pndr_owner_runtime::NativeResponseHook = Arc::new(move |actual| {
        let result = (|| -> Check {
            need(Instant::now() < deadline, "S30_NATIVE_READY_PARENT_EXPIRED")?;
            let ready_sha256 = hex::encode(Sha256::digest(
                read_private(&ready_for_response, 4096)?.as_slice(),
            ));
            wait_transport_signal(
                &handoff_for_response,
                &json!({
                    "schema":"cec-pndr-s30-transport-handoff-v1", "label":response_label,
                    "transport_ready_sha256":ready_sha256, "owned_quorum_paused":true, "release_authority":"NONE"
                }),
                deadline,
            )?;
            let response_sha256 = hex::encode(Sha256::digest(check(
                serde_json::to_vec(actual),
                "S30_NATIVE_RESPONSE_ENCODING",
            )?));
            publish_handoff(
                &response,
                &json!({
                    "schema":"cec-pndr-s30-transport-response-v1", "label":response_label,
                    "transport_ready_sha256":ready_sha256, "transport_response_sha256":response_sha256,
                    "status":"QUEUE_ADMITTED", "native_inclusion_verified":false, "release_authority":"NONE"
                }),
            )?;
            eprintln!("S30_NATIVE_READY stage=WAITING_FOR_NODE_ACK_QUORUM_RESUME");
            wait_transport_signal(
                &resumed,
                &json!({
                    "schema":"cec-pndr-s30-transport-resumed-v1", "label":response_label,
                    "transport_ready_sha256":ready_sha256, "transport_response_sha256":response_sha256,
                    "owned_quorum_resumed":true, "release_authority":"NONE"
                }),
                deadline,
            )?;
            eprintln!("S30_NATIVE_READY stage=NODE_ACK_QUORUM_RESUMED");
            Ok(())
        })();
        result.map_err(|stage| {
            eprintln!("S30_NATIVE_READY stage={stage}");
            cec_api::Code::Unavailable
        })
    });
    Ok((ready_hook, response_hook))
}

#[path = "pndr_s30_checks.rs"]
mod checks;

fn load() -> Check<Run> {
    let root = PathBuf::from(std::env::var_os("CEC_PNDR_S30_ROOT").ok_or("S30_ROOT")?);
    need(
        [S30_ROOT, checks::OPPOSITE_ROOT, checks::MISSING_ROOT]
            .iter()
            .any(|allowed| root == Path::new(allowed)),
        "S30_SCOPE",
    )?;
    let observation_seconds =
        if std::env::var("CEC_PNDR_S30_PHASE").as_deref() == Ok("handoff-held") {
            21600
        } else if matches!(
            std::env::var("CEC_PNDR_S30_PHASE").as_deref(),
            Ok("send-1"
                | "send-2"
                | "observe-1"
                | "observe-2"
                | "observe-3"
                | "final-obligations"
                | "current-directory-readiness")
        ) {
            6900
        } else {
            1800
        };
    Run::load_scoped(root, Instant::now(), Some(observation_seconds), true)
}
fn read_json(path: &Path) -> Check<Value> {
    check(
        serde_json::from_slice(&read_private(path, 4 * 1024 * 1024)?),
        "S30_JSON",
    )
}
fn private_data_digest<T: serde::Serialize>(value: &T) -> Check<String> {
    Ok(hex::encode(Sha256::digest(check(
        serde_json::to_vec(value),
        "S30_PRIVATE_DATA_ENCODING",
    )?)))
}
fn signed_audit_leaf() -> Check<String> {
    let name =
        std::env::var("CEC_PNDR_S30_SIGNED_AUDIT_NAME").map_err(|_| "S30_SIGNED_AUDIT_NAME")?;
    check_signed_audit_leaf(&name)?;
    Ok(name)
}
fn check_signed_audit_leaf(name: &str) -> Check {
    let nonce = name
        .strip_prefix("sender-1-signed-audit-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or("S30_SIGNED_AUDIT_NAME")?;
    need(
        !nonce.is_empty() && nonce.len() <= 32 && nonce.bytes().all(|b| b.is_ascii_digit()),
        "S30_SIGNED_AUDIT_NAME",
    )
}
fn signed_batch_fix() -> Check<bool> {
    match std::env::var("CEC_PNDR_S30_SIGNED_BATCH_FIX") {
        Ok(value) if value == "1" => Ok(true),
        Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err("S30_SIGNED_BATCH_FIX_ENVIRONMENT"),
    }
}
fn signed_transport_fix() -> Check<bool> {
    match std::env::var("CEC_PNDR_S30_SIGNED_TRANSPORT_FIX") {
        Ok(value) if value == "1" => Ok(true),
        Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err("S30_SIGNED_TRANSPORT_FIX_ENVIRONMENT"),
    }
}
fn worker_pin(pin: PinnedFile) -> Check<ArchiveWorkerPin> {
    Ok(ArchiveWorkerPin {
        path: pin.path,
        sha256: hash(&pin.sha256_hex)?,
    })
}
fn retain(path: &Path, raw: &[u8]) -> Check {
    crate::pndr_s18_local_network::retain_exact(path, raw)
}
fn setup_root(path: &Path) -> Check {
    match std::fs::symlink_metadata(path) {
        Ok(_) => private_dir(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => new_dir(path),
        Err(_) => Err("S30_SETUP_ROOT_METADATA"),
    }
}
fn card_bytes(t: &KitTrust) -> Vec<u8> {
    let mut raw = b"CECS30CARD\x01".to_vec();
    raw.extend(t.original);
    raw.extend(t.receive_root);
    raw.extend(t.change_root);
    raw.extend(t.required_until.to_be_bytes());
    raw.push(match t.transport {
        TransportMode::Off => 0,
        TransportMode::Tor => 1,
    });
    raw
}
fn read_card(path: &Path) -> Check<KitTrust> {
    let raw = read_private(path, 256)?;
    let tag = b"CECS30CARD\x01";
    need(
        raw.len() == tag.len() + 233 && raw.starts_with(tag) && raw[raw.len() - 1] == 0,
        "S30_ORIGINAL_CARD",
    )?;
    let mut at = tag.len();
    let original = raw[at..at + 160].try_into().map_err(|_| "S30_CARD")?;
    at += 160;
    let receive_root = raw[at..at + 32].try_into().map_err(|_| "S30_CARD")?;
    at += 32;
    let change_root = raw[at..at + 32].try_into().map_err(|_| "S30_CARD")?;
    at += 32;
    let required_until = u64::from_be_bytes(raw[at..at + 8].try_into().map_err(|_| "S30_CARD")?);
    Ok(KitTrust {
        original,
        receive_root,
        change_root,
        required_until,
        transport: TransportMode::Off,
    })
}

impl Run {
    fn s30_verify_retained_sender(&self) -> Check {
        let baseline = read_json(&self.root.join("baseline.json"))?;
        let root = self.a.owner(1);
        private_dir(&root)?;
        let mut owner = self.a.open(1)?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S30_RETAINED_SENDER_NOTES",
        )?;
        need(
            notes.len() == 1
                && locks.is_empty()
                && notes[0].value == self.amount(0)?
                && baseline["issued"] == notes[0].value
                && baseline["initial_input"] == hex::encode(notes[0].nullifier)
                && baseline["ordinary_effects"] == owner.view.payment_count()
                && owner.view.payment_count() == 0
                && baseline["verified_height"] == owner.view.height()
                && check(
                    owner.view.spend(&notes[0].nullifier),
                    "S30_RETAINED_INITIAL_SPEND",
                )?
                .is_none()
                && baseline["initial_input_spent"].is_null(),
            "S30_RETAINED_SENDER_BASELINE",
        )?;
        let original = pndr_recovery::Original(
            read_private(&root.join("original"), 160)?
                .as_slice()
                .try_into()
                .map_err(|_| "S30_RETAINED_ORIGINAL")?,
        );
        need(
            check(owner.wallet.store.joint_head(), "S30_RETAINED_HEAD")?
                .wallet_identity()
                .map_err(|_| "S30_RETAINED_IDENTITY")?
                .as_slice()
                == &original.0[128..],
            "S30_RETAINED_SENDER_IDENTITY",
        )?;
        let ring = check(owner.wallet.store.pndr_ring(), "S30_RETAINED_GRANTS")?;
        need(ring.len() == 4, "S30_RETAINED_GRANT_COUNT")?;
        for role in [1u8, 2] {
            let keyroot = root.join(format!("role-{role}"));
            let recovered = check(
                self.a.archive.recover_delivery_key(
                    &original,
                    &root.join("recovery-backend"),
                    &read_private(&keyroot.join("key.cipher"), 65536)?,
                    &root,
                ),
                "S30_RETAINED_RECOVERY_KEY",
            )?;
            need(
                read_private(&keyroot.join("delivery.public"), 65536)?.as_slice()
                    == recovered.delivery_public(),
                "S30_RETAINED_DELIVERY_PUBLIC",
            )?;
            for purpose in [Purpose::Note, Purpose::LaterReference] {
                let grant = recovered.grant(purpose);
                let context = self.context(role, purpose)?.encode();
                let seed = grant.seed_copy();
                let mut digest = Sha256::new();
                digest.update(b"CEC-ND1-LOCAL-GRANT-v1");
                digest.update(seed.as_slice());
                digest.update(context.as_slice());
                let commitment: [u8; 32] = digest.finalize().into();
                need(
                    grant.context().encode() == context
                        && ring.iter().any(|stored| {
                            stored.context == context.as_slice()
                                && stored.seed_commitment == commitment
                                && stored.seed.as_ref() == Some(&*seed)
                        }),
                    "S30_RETAINED_GRANT_EXACT",
                )?;
            }
        }
        need(
            check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S30_RETAINED_NO_PAYMENT",
            )?
            .is_empty(),
            "S30_RETAINED_SENDER_NO_OPERATION",
        )
    }
    fn s30_genesis(&self) -> Check<Arc<ApplicationGenesis>> {
        Ok(Arc::new(check(
            ApplicationGenesis::load_pndr_local_candidate(
                &self.a.f.helper,
                &self.a.engine,
                self.a.f.genesis.engine_sha256(),
                self.a.f.genesis.ledger().context().config,
                cec_crypto::ProfileArtifacts::embedded(),
                &read_private(&self.a.lab.join("pndr-local-authorization.json"), 262144)?,
            ),
            "S30_GENESIS",
        )?))
    }
    fn s30_setup(&self, n: usize) -> CreateWallet {
        CreateWallet {
            command_id: [0x30 + n as u8; 16],
            directory: self.a.owner(n),
            transport: TransportMode::Off,
        }
    }
    fn s30_key(&self, n: usize, role: u8) -> PathBuf {
        self.a.owner(n).join(if n == 1 {
            format!("role-{role}/key.cipher")
        } else if role == 1 {
            "receive-key.cipher".into()
        } else {
            "change-key.cipher".into()
        })
    }
    fn s30_settings(&self, n: usize) -> Check<ServiceSettings> {
        let root = self.a.owner(n);
        let endpoint = self.endpoint(n);
        check(
            serde_json::from_value(json!({"replacement_bootstrap":null,
            "archive_codec":"s28_local_v1","current_local_plan":pin(&self.root.join("provider-setup-plan"),16384)?,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"),16384)?,
            "writer_context":pin(&endpoint.join("writer-context"),40)?,"original":pin(&root.join("original"),160)?,
            "recovery_backend":pin(&root.join("recovery-backend"),16384)?,"clock":self.root.join("clock"),
            "recipient_key_cipher":pin(&self.s30_key(n,1),65536)?,"sender_key_cipher":pin(&self.s30_key(n,2),65536)?,
            "discovery_original":pin(&endpoint.join(if n==1{"sender-original"}else{"recipient-original"}),16384)?,
            "discovery_key_cipher":pin(&self.s30_key(n,if n==1{2}else{1}),65536)?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,
            "envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,
            "required_until":self.funded_until()?.checked_sub(1).ok_or("S30_FUNDING")?})),
            "S30_SETUP_SETTINGS",
        )
    }
    fn s30_write_config(&self, n: usize, settings: ServiceSettings, published: bool) -> Check {
        let root = self.a.owner(n);
        let c = self.a.f.genesis.ledger().context();
        let receive = read_private(&root.join("receive-bundle"), 16384)?;
        let change = read_private(&root.join("change-bundle"), 16384)?;
        let manifest = read_json(&self.a.lab.join("manifest.json"))?;
        let settings = json!({"archive_codec":"s28_local_v1","current_local_plan":settings.current_local_plan,
            "replacement_bootstrap":settings.replacement_bootstrap,"endpoint_root":settings.endpoint_root,
            "enrollment":settings.enrollment,"writer_context":settings.writer_context,"original":settings.original,
            "recovery_backend":settings.recovery_backend,"clock":settings.clock,
            "recipient_key_cipher":settings.recipient_key_cipher,"sender_key_cipher":settings.sender_key_cipher,
            "discovery_original":settings.discovery_original,"discovery_key_cipher":settings.discovery_key_cipher,
            "archive_worker":settings.archive_worker,"archive_verifier":settings.archive_verifier,
            "envelope_worker":settings.envelope_worker,"provider_worker":settings.provider_worker,
            "required_until":settings.required_until});
        save(
            &self.root.join(format!("owner-{n}-config.json")),
            &json!({"schema":"cec-pndr-owner-runtime-v1",
            "owner_root":self.root,"wallet_directory":root.join("wallet"),"keyring_directory":root.join("keyring"),
            "socket":self.root.join(format!("o{n}.sock")),"open_mode":if published{"published"}else{"unpublished"},
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),
                "genesis_hex":hex::encode(self.a.f.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(&receive[11..43]),"own_change_root_hex":hex::encode(&change[11..43]),
            "engine_genesis":pin(&self.a.engine,32*1024*1024)?,"history_helper":self.role("helper")?,
            "history_blocks":self.a.blocks,"public_pages":root.join("public-pages"),"contact_history_worker":self.role("contact")?,
            "seal_worker":self.role("seal")?,"services":settings,
            "release":{"mode":"local","authorization":pin(&self.a.lab.join("pndr-local-authorization.json"),262144)?,
                "api_address":manifest["validators"][n-1]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":1200,"seal_timeout_ms":30000,"history_target":SETUP_HEIGHT}),
        )
    }
    fn s30_protect(&self, export: bool) -> Check {
        let manifest = read_json(&self.a.lab.join("manifest.json"))?;
        for n in [2, 3] {
            let root = self.a.owner(n);
            let history = root.join("history-trust");
            let source = crate::pndr_owner_restore::OriginalHistorySource {
                schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
                engine_genesis_sha256_hex: hex::encode(self.a.f.genesis.engine_sha256()),
                address: manifest["validators"][0]["api_address"]
                    .as_str()
                    .ok_or("S30_HISTORY_ADDRESS")?
                    .parse()
                    .map_err(|_| "S30_HISTORY_ADDRESS")?,
            };
            retain(
                &history,
                &check(serde_json::to_vec(&source), "S30_HISTORY_SOURCE")?,
            )?;
            let first_kit_history = root.join("history-trust-first-kit");
            let history = if first_kit_history.exists() {
                first_kit_history
            } else {
                history
            };
            let env = SetupEnvironment {
                genesis: self.s30_genesis()?,
                history_helper: &self.a.f.helper,
                engine_genesis: &self.a.engine,
                history_blocks: &self.a.blocks,
                original_height: SETUP_HEIGHT,
                archive_worker: worker_pin(self.role("archive")?)?,
            };
            let settings = self.s30_settings(n)?;
            // Exercise the implicated read-only boundary directly so its
            // closed error class survives the ordinary setup error adapter.
            check(
                protection::check_enrollment_protection(
                    &settings.endpoint_root.join("c.sock"),
                    &read_private(&settings.enrollment.path, 16384)?,
                    self.now()?,
                    settings.required_until,
                    &read_private(&settings.recipient_key_cipher.path, 65536)?,
                    &read_private(&settings.sender_key_cipher.path, 65536)?,
                )
                .inspect_err(|error| eprintln!("S30_KEY_EVIDENCE owner={n} class={error:?}")),
                "S30_KEY_EVIDENCE_PREFLIGHT",
            )?;
            let protected = check(
                pndr_owner_setup::protect_wallet(&self.s30_setup(n), &env, settings, history)
                    .inspect_err(|error| eprintln!("S30_PROTECTION owner={n} class={error}")),
                "S30_NORMAL_PROTECTION",
            )?;
            let before_kit = protected.status();
            need(
                before_kit.state == SetupState::SaveRecoveryKit
                    || (before_kit.state == SetupState::ReadyToReceive
                        && before_kit.service_protection_verified),
                "S30_PROTECTED_SETUP_STAGE",
            )?;
            for (name, file) in [("receive", "receive-bundle"), ("change", "change-bundle")] {
                retain(
                    &self.root.join(format!("contacts/{name}-{n}.bundle")),
                    &read_private(&root.join(file), 16384)?,
                )?;
            }
            if export {
                let suffix = if n == 2 { "" } else { "-r" };
                let card_path = self.root.join(format!("backup/original{suffix}-card"));
                let kit = check(
                    protected
                        .save_recovery_kit(self.root.join(format!("backup/original{suffix}-kit"))),
                    "S30_SAVE_ORIGINAL_KIT",
                )?;
                check(
                    protected.check_saved_kit(kit.path.clone()),
                    "S30_CHECK_ORIGINAL_KIT",
                )?;
                let ready = protected.status();
                need(
                    ready.state == SetupState::ReadyToReceive && ready.service_protection_verified,
                    "S30_READY_AFTER_ORIGINAL_KIT_CHECK",
                )?;
                if self.input["history_source_address"].is_string() {
                    let context = read_private(&root.join("protection-context"), 32)?;
                    let descriptor = read_private(&root.join("history-trust-first-kit"), 4096)?;
                    let source = check(
                        serde_json::from_slice::<crate::pndr_owner_restore::OriginalHistorySource>(
                            &descriptor,
                        ),
                        "S30_EXPORTED_HISTORY_SOURCE",
                    )?;
                    need(
                        matches!(
                            pndr_owner_setup::set_first_kit_history_source(
                                &self.s30_setup(n),
                                &env,
                                &self.s30_settings(n)?,
                                &root.join("history-trust"),
                                &source,
                                &kit.path,
                            ),
                            Err(crate::WalletError::RecoveryGuarded)
                        ) && read_private(&root.join("protection-context"), 32)? == context
                            && read_private(&root.join("history-trust-first-kit"), 4096)?
                                == descriptor,
                        "S30_POSTEXPORT_HISTORY_SOURCE_CHANGE_REFUSED",
                    )?;
                }
                let trust = protected.recovery_card();
                retain(&card_path, &card_bytes(&trust))?;
                let checked = check(
                    crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(&KitCheckRequest {
                        trust,
                        factor: RecoveryFactor::SoftwareRecoveryKitV1,
                        kit: kit.path.clone(),
                        worker: worker_pin(self.role("archive")?)?,
                        workspace: self
                            .root
                            .join(format!("backup/independent-original{suffix}-check")),
                    }),
                    "S30_INDEPENDENT_KIT_CHECK",
                )?;
                need(checked.read_back_authenticated, "S30_KIT_AUTHENTIC")?;
                save(
                    &self
                        .root
                        .join(format!("controller/original{suffix}-kit-capture.json")),
                    &json!({"kit_sha256":hex::encode(Sha256::digest(read_private(&kit.path,8*1024*1024)?.as_slice())),
                    "card_sha256":hex::encode(Sha256::digest(read_private(&card_path,256)?.as_slice())),
                    "incoming_payment_prepared":false,"original_verified_height":SETUP_HEIGHT}),
                )?;
            }
            if !self.root.join(format!("owner-{n}-config.json")).exists() {
                self.s30_write_config(n, self.s30_settings(n)?, true)?;
            }
        }
        let root = self.a.owner(1);
        let mut sender = if self
            .root
            .join("controller/sender-initial-archive.json")
            .exists()
        {
            self.s30_open(&self.s30_config(1, SETUP_HEIGHT)?)?
        } else {
            self.a.open(1)?
        };
        let original = crate::wallet_store::pndr_recovery::Original(
            read_private(&root.join("original"), 160)?
                .as_slice()
                .try_into()
                .map_err(|_| "S30_ORIGINAL")?,
        );
        let (_, _, refs) = check(
            protection::enrollment_context(&read_private(
                &self.endpoint(1).join("enrollment"),
                16384,
            )?),
            "S30_SENDER_ENROLLMENT",
        )?;
        for role in [1u8, 2] {
            let name = if role == 1 { "receive" } else { "change" };
            let path = root.join(format!("{name}-bundle"));
            if !path.exists() {
                let issuer = check(ContactIssuer::generate(), "S30_ISSUER")?;
                write_private_new(
                    &root.join(format!("issuer-{role}")),
                    issuer.export_owner_recovery().owner_recovery_bytes(),
                )?;
                let key = self.s30_key(1, role);
                let recovered = check(
                    self.a.archive.recover_delivery_key(
                        &original,
                        &root.join("recovery-backend"),
                        &read_private(&key, 65536)?,
                        &root,
                    ),
                    "S30_SENDER_KEY",
                )?;
                let bytes = check(
                    pndr_owner_setup::receiving_bundle(
                        &original,
                        check(sender.wallet.store.seed_copy(), "S30_SENDER_SEED")?.as_slice(),
                        &issuer,
                        role,
                        recovered.delivery_public(),
                        &check(
                            self.a.archive.recovery_public_key(
                                &original,
                                &root.join("recovery-backend"),
                                &root,
                            ),
                            "S30_SENDER_RECOVERY_PUBLIC",
                        )?,
                        Sha256::digest(read_private(&key, 65536)?.as_slice()).into(),
                        refs,
                        self.now()?,
                        self.funded_until()?.checked_sub(1).ok_or("S30_FUNDING")?,
                    ),
                    "S30_SENDER_BUNDLE",
                )?;
                write_private_new(&path, &bytes)?;
            }
            retain(
                &self.root.join(format!("contacts/{name}-1.bundle")),
                &read_private(&path, 16384)?,
            )?;
        }
        drop(sender);
        if !self.root.join("owner-1-config.json").exists() {
            let mut settings = self.s30_settings(1)?;
            settings.recipient_key_cipher = pin(
                &self.root.join("service-inputs/owner-2/receive-key.cipher"),
                65536,
            )?;
            self.s30_write_config(1, settings, false)?;
        }
        if !self
            .root
            .join("controller/sender-initial-archive.json")
            .exists()
        {
            let config = self.s30_config(1, SETUP_HEIGHT)?;
            let mut sender = self.a.open(1)?;
            need(
                sender.view.height() <= SETUP_HEIGHT,
                "S30_SENDER_SETUP_PREFIX_AHEAD",
            )?;
            if sender.view.height() < SETUP_HEIGHT {
                self.a.advance(&mut sender, SETUP_HEIGHT)?;
            }
            need(
                sender.view.height() == SETUP_HEIGHT,
                "S30_SENDER_VERIFIED_SETUP_PREFIX",
            )?;
            check(
                self.services(&config)?
                    .bootstrap(&mut sender.wallet, &mut sender.view),
                "S30_SENDER_INITIAL_PROTECTED_ARCHIVE",
            )?;
            save(
                &self.root.join("controller/sender-initial-archive.json"),
                &json!({"native_head":hex::encode(sender.view.selection_hash()),
                "financial_operations":0,"ordinary_effects":sender.view.payment_count(),"archive_protected":true}),
            )?;
        }
        Ok(())
    }
    fn s30_bind_history_source(&self) -> Check {
        let address = self.input["history_source_address"]
            .as_str()
            .ok_or("S30_ORIGINAL_HISTORY_SOURCE_ADDRESS")?
            .parse()
            .map_err(|_| "S30_ORIGINAL_HISTORY_SOURCE_ADDRESS")?;
        let source = crate::pndr_owner_restore::OriginalHistorySource {
            schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
            engine_genesis_sha256_hex: hex::encode(self.a.f.genesis.engine_sha256()),
            address,
        };
        for n in [2, 3] {
            let root = self.a.owner(n);
            let env = SetupEnvironment {
                genesis: self.s30_genesis()?,
                history_helper: &self.a.f.helper,
                engine_genesis: &self.a.engine,
                history_blocks: &self.a.blocks,
                original_height: SETUP_HEIGHT,
                archive_worker: worker_pin(self.role("archive")?)?,
            };
            let suffix = if n == 2 { "" } else { "-r" };
            check(
                pndr_owner_setup::set_first_kit_history_source(
                    &self.s30_setup(n),
                    &env,
                    &self.s30_settings(n)?,
                    &root.join("history-trust"),
                    &source,
                    &self.root.join(format!("backup/original{suffix}-kit")),
                ),
                "S30_BIND_FIRST_KIT_HISTORY_SOURCE",
            )?;
        }
        Ok(())
    }
    fn s30_enroll_sender(&self) -> Check {
        // Only the original sender imports a purpose-tagged genesis allocation.
        // Both recipients use the maintained fresh zero-balance owner setup.
        let root = self.a.owner(1);
        new_dir(&root)?;
        let setup = check(
            crate::wallet_setup::WalletSetup::read_data(
                &self.a.lab.join("wallets/alice"),
                &self.a.lab.join("keyrings/alice"),
            ),
            "S30_GENESIS_SEED",
        )?;
        let (wallet, view) = check(
            crate::pndr_import_history::create_fresh_local_network(
                &root.join("wallet"),
                &root.join("keyring"),
                Zeroizing::new(setup.seed),
                &self.a.f.genesis,
                &crate::pndr_import_history::HistoryPaths {
                    helper: &self.a.f.helper,
                    engine_genesis: &self.a.engine,
                    blocks: &self.a.blocks,
                    pages: &root.join("public-pages"),
                },
                0,
            ),
            "S30_SENDER_CREATE",
        )?;
        let mut sender = Receiver {
            wallet,
            view,
            root: root.clone(),
        };
        let original = check(
            pndr_recovery::joint_enrollment(&mut sender.wallet.store),
            "S30_SENDER_ENROLL",
        )?;
        check(
            sender.wallet.refresh_view(&mut sender.view),
            "S30_SENDER_REFRESH",
        )?;
        write_private_new(&root.join("original"), &original.0)?;
        let backend = root.join("recovery-backend");
        check(
            self.a.archive.enroll_original(&original, &backend, &root),
            "S30_SENDER_BACKEND",
        )?;
        for role in [1u8, 2] {
            let keyroot = root.join(format!("role-{role}"));
            new_dir(&keyroot)?;
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let key = check(
                self.a.archive.protect_delivery_key(
                    &original,
                    &backend,
                    &self.context(role, Purpose::Note)?,
                    &self.context(role, Purpose::LaterReference)?,
                    &seed,
                    &keyroot,
                ),
                "S30_SENDER_KEYS",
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
                    sender.wallet.pndr_enroll_delivery(
                        &mut sender.view,
                        &DeliveryGrant::new(*seed, self.context(role, purpose)?),
                    ),
                    "S30_SENDER_GRANT",
                )?;
            }
        }
        let (notes, locks) = check(
            sender.wallet.store.inspection_notes_and_locks(),
            "S30_SENDER_BASELINE",
        )?;
        need(
            notes.len() == 1 && notes[0].value == self.amount(0)? && locks.is_empty(),
            "S30_SENDER_ISSUANCE",
        )?;
        save(
            &self.root.join("baseline.json"),
            &json!({"ordinary_effects":sender.view.payment_count(),
            "issued":notes[0].value,"initial_input":hex::encode(notes[0].nullifier),"verified_height":sender.view.height(),
            "initial_input_spent":check(sender.view.spend(&notes[0].nullifier),"S30_BASELINE_SPEND")?}),
        )?;
        drop(sender);
        Ok(())
    }
    fn s30_enroll(&self) -> Check {
        if self.root.join("baseline.json").exists() {
            self.s30_verify_retained_sender()?;
        } else {
            self.s30_enroll_sender()?;
        }
        for n in [2, 3] {
            let genesis = self.s30_genesis()?;
            let env = SetupEnvironment {
                genesis,
                history_helper: &self.a.f.helper,
                engine_genesis: &self.a.engine,
                history_blocks: &self.a.blocks,
                original_height: SETUP_HEIGHT,
                archive_worker: worker_pin(self.role("archive")?)?,
            };
            setup_root(&self.a.owner(n))?;
            let status = check(
                pndr_owner_setup::create_wallet(&self.s30_setup(n), &env)
                    .inspect_err(|error| eprintln!("S30_SETUP owner={n} class={error}")),
                "S30_NORMAL_SETUP",
            )?;
            need(
                status.state == SetupState::AwaitingServiceProtection,
                "S30_SETUP_STATE",
            )?;
            let mut fresh = self.a.open(n)?;
            let (notes, locks) = check(
                fresh.wallet.store.inspection_notes_and_locks(),
                "S30_ZERO_BALANCE_SETUP",
            )?;
            need(
                notes.is_empty() && locks.is_empty(),
                "S30_RECIPIENT_HAS_NO_SUBSTITUTE_BALANCE",
            )?;
        }
        save(
            &self.root.join("enrollment-result.json"),
            &json!({"owners":3,"recipient_setup":"ordinary_create_wallet",
            "initial_recipient_balance":0,"genesis_funding_only_first_owner":true}),
        )
    }
    /// The exact config is retained by the controller and read by the ordinary
    /// runtime. It contains no new financial implementation or restore answer.
    fn s30_config(&self, n: usize, target: u64) -> Check<Value> {
        let mut config = read_json(&self.root.join(format!("owner-{n}-config.json")))?;
        need(
            config["schema"] == "cec-pndr-owner-runtime-v1",
            "S30_RUNTIME_CONFIG",
        )?;
        config["history_target"] = json!(target);
        if self.root.join(format!("effect-{n}.json")).exists()
            || n != 1
            || self
                .root
                .join("controller/sender-initial-archive.json")
                .exists()
        {
            config["open_mode"] = json!("published");
        }
        Ok(config)
    }
    fn s30_configure_recovered(&self) -> Check {
        for n in [2, 3] {
            let destination = self.root.join(if n == 2 {
                "restoration/destination"
            } else {
                "restoration-r/destination"
            });
            let report = read_json(&destination.join("s30-restore-report.json"))?;
            need(
                report["disk_reopened"] == true,
                "S30_RESTORED_CONFIG_REQUIRES_REOPEN",
            )?;
            let inputs = PathBuf::from(
                report["original_inputs"]
                    .as_str()
                    .ok_or("S30_RESTORED_INPUTS")?,
            );
            let config_path = self.root.join(format!("owner-{n}-config.json"));
            let original_path = self.root.join(format!("owner-{n}-config-original.json"));
            if !original_path.exists() {
                check(
                    std::fs::rename(&config_path, &original_path),
                    "S30_PRESERVE_ORIGINAL_CONFIG",
                )?;
            }
            let mut config = read_json(&original_path)?;
            let endpoint = self
                .root
                .join(format!("recovery/{}", if n == 2 { "q" } else { "r" }));
            config["open_mode"] = json!("published");
            config["owner_root"] = json!(self.root);
            config["restored_indexed_directory"] = report["indexed_wallet"].clone();
            config["wallet_directory"] = report["indexed_wallet"].clone();
            config["keyring_directory"] = report["keyring"].clone();
            config["public_pages"] = report["public_pages"].clone();
            config["history_blocks"] = json!(self.a.blocks);
            let settings = &mut config["services"];
            settings["current_local_plan"] = Value::Null;
            settings["endpoint_root"] = json!(endpoint);
            settings["enrollment"] = json!(pin(&endpoint.join("enrollment"), 16384)?);
            settings["original"] = json!(pin(&inputs.join("original"), 160)?);
            settings["replacement_bootstrap"] =
                json!(pin(&inputs.join("replacement-bootstrap"), 2 * 1024 * 1024)?);
            settings["recovery_backend"] = json!(pin(&inputs.join("software-backend"), 16384)?);
            settings["writer_context"] = json!(pin(
                Path::new(report["writer_context"].as_str().ok_or("S30_WRITER")?),
                40
            )?);
            settings["sender_key_cipher"] = json!(pin(&inputs.join("change-key-cipher"), 65536)?);
            settings["recipient_key_cipher"] = json!(if n == 2 {
                pin(
                    &self.root.join("service-inputs/owner-3/receive-key.cipher"),
                    65536,
                )?
            } else {
                pin(&inputs.join("receive-key-cipher"), 65536)?
            });
            settings["discovery_original"] = json!(pin(
                &inputs.join(if n == 2 {
                    "change-discovery"
                } else {
                    "receive-discovery"
                }),
                16384
            )?);
            settings["discovery_key_cipher"] = json!(pin(
                &inputs.join(if n == 2 {
                    "change-key-cipher"
                } else {
                    "receive-key-cipher"
                }),
                65536
            )?);
            if config_path.exists() {
                need(
                    read_json(&config_path)? == config,
                    "S30_RETAINED_RECOVERY_CONFIG_CHANGED",
                )?;
            } else {
                save(&config_path, &config)?;
            }
        }
        Ok(())
    }
    fn s30_configure_current_discovery(&self) -> Check {
        need(
            self.root == Path::new(S30_ROOT),
            "S30_CURRENT_DISCOVERY_SCOPE",
        )?;
        let runtime = read_json(&self.root.join("runtime.json"))?;
        let current: crate::pndr_owner_runtime::PinnedFile = check(
            serde_json::from_value(runtime["coordinator"].clone()),
            "S30_CURRENT_DISCOVERY_PIN",
        )?;
        check(current.worker(), "S30_CURRENT_DISCOVERY_PIN")?;
        for n in [2, 3] {
            let path = self.root.join(format!("owner-{n}-config.json"));
            let previous = self
                .root
                .join(format!("owner-{n}-config-before-current-discovery.json"));
            let original = read_private(&path, 4 * 1024 * 1024)?;
            let mut config: Value = check(
                serde_json::from_slice(&original),
                "S30_CURRENT_DISCOVERY_CONFIG",
            )?;
            need(
                !previous.exists() && config["services"]["current_discovery_worker"].is_null(),
                "S30_EXPLICIT_FIRST_CURRENT_DISCOVERY_CUTOVER",
            )?;
            let bootstrap: crate::pndr_owner_runtime::PinnedFile = check(
                serde_json::from_value(config["services"]["replacement_bootstrap"].clone()),
                "S30_CURRENT_DISCOVERY_BOOTSTRAP",
            )?;
            let bootstrap_path = check(
                bootstrap.private_path(2 * 1024 * 1024),
                "S30_CURRENT_DISCOVERY_BOOTSTRAP",
            )?;
            let keyring = Path::new(config["keyring_directory"].as_str().ok_or("S30_KEYRING")?);
            check(
                crate::pndr_owner_replacement::initialize_directory_floor(
                    &bootstrap_path,
                    &keyring.join("pndr-replacement-directory-floor"),
                ),
                "S30_INITIAL_CURRENT_DIRECTORY_FLOOR",
            )?;
            write_private_new(&previous, &original)?;
            config["services"]["current_discovery_worker"] = runtime["coordinator"].clone();
            let updated = check(
                serde_json::to_vec_pretty(&config),
                "S30_CURRENT_DISCOVERY_CONFIG",
            )?;
            check(
                crate::secret_store::atomic_replace(
                    &self.root,
                    &format!("owner-{n}-config.json"),
                    &updated,
                ),
                "S30_ATOMIC_CURRENT_DISCOVERY_CONFIG",
            )?;
        }
        Ok(())
    }

    fn s30_current_directory_readiness(&self) -> Check {
        need(
            self.root == Path::new(S30_ROOT)
                && !self.root.join("current-directory-readiness.json").exists(),
            "S30_CURRENT_DIRECTORY_READINESS_SCOPE",
        )?;
        let saved = read_json(&self.root.join("second-publication-reconciled.json"))?;
        let (current, _) = self.s30_second_publication_audit()?;
        need(
            saved == current && current["material"]["initial_protection_observed"] == true,
            "S30_CURRENT_DIRECTORY_SIGNED_MATERIAL_UNCHANGED",
        )?;
        let runtime = read_json(&self.root.join("runtime.json"))?;
        let end = self.observation_deadline(6900)?;
        let mut rows = Vec::new();
        for n in [2, 3] {
            let config = self.s30_config(n, if n == 2 { 117 } else { 110 })?;
            need(
                config["services"]["current_discovery_worker"] == runtime["coordinator"],
                "S30_EXPLICIT_CURRENT_DIRECTORY_READER_PIN",
            )?;
            let settings: ServiceSettings = check(
                serde_json::from_value(config["services"].clone()),
                "S30_SERVICE_CONFIG",
            )?;
            let bootstrap = settings
                .replacement_bootstrap
                .ok_or("S30_CURRENT_DISCOVERY_BOOTSTRAP")?;
            let floor = Path::new(config["keyring_directory"].as_str().ok_or("S30_KEYRING")?)
                .join("pndr-replacement-directory-floor");
            let services = self.services(&config)?;
            let data = check(
                services.discover(Some(end)),
                "S30_CURRENT_DIRECTORY_DISCOVERY",
            )?;
            let generations = check(
                crate::pndr_owner_replacement::directory_generations(&bootstrap.path, &floor),
                "S30_ACCEPTED_CURRENT_DIRECTORY_GENERATIONS",
            )?;
            need(
                generations == [2; 5],
                "S30_CURRENT_DIRECTORY2_ACCEPTED_FOR_ALL_SCOPES",
            )?;
            rows.push(json!({"owner":n,"directory_generations":generations,"authenticated_data_frames":data.len(),
                             "native_imports":0,"usable_credit_asserted":false}));
        }
        save(
            &self.root.join("current-directory-readiness.json"),
            &json!({
            "schema":"cec-pndr-s30-current-directory-readiness-v1","status":"PASS","owners":rows,
            "reconciled_audit_sha256":hex::encode(Sha256::digest(read_private(&self.root.join("second-publication-reconciled.json"),65536)?.as_slice())),"selected_head":current["selected_head"],
            "private_generation":current["private_generation"],"data_only":true,"confirm_calls":0,
            "proof_jobs":0,"seal_jobs":0,"native_starts":0,"native_imports":0,"release_authority":"NONE"}),
        )
    }

    fn s30_open(&self, config: &Value) -> Check<Receiver> {
        let settings: ServiceSettings = check(
            serde_json::from_value(config["services"].clone()),
            "S30_SERVICE_CONFIG",
        )?;
        let services = self.services(config)?;
        let authority = check(services.connect(), "S30_AUTHORITY")?;
        let keyring = PathBuf::from(config["keyring_directory"].as_str().ok_or("S30_KEYRING")?);
        check(authority.check_retained_epoch(&keyring), "S30_WRITER_EPOCH")?;
        let wallet = PathBuf::from(config["wallet_directory"].as_str().ok_or("S30_WALLET")?);
        let indexed = match config["restored_indexed_directory"].as_str() {
            Some(path) => PathBuf::from(path),
            None => wallet.join("indexed-objects-v2"),
        };
        let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S30_IDENTITY")?;
        let c = self.a.f.genesis.ledger().context();
        let head = check(
            OpenedJointHead::open_publication(
                &keyring,
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    profile: c.profile,
                    genesis: self.a.f.genesis.ledger().genesis_hash(),
                },
                identity,
                authority,
            ),
            "S30_JOINT_OPEN",
        )?;
        let store = check(WalletStore::open_joint(&indexed, head), "S30_WALLET_OPEN")?;
        let pages = PathBuf::from(config["public_pages"].as_str().ok_or("S30_PAGES")?);
        let view = check(
            VerifiedIncremental::restore(
                &self.a.f.genesis,
                store.joint_head().map_err(|_| "S30_HEAD")?,
                &pages,
            ),
            "S30_VIEW_OPEN",
        )?;
        let _ = settings;
        Ok(Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: wallet.parent().ok_or("S30_WALLET_PARENT")?.to_owned(),
        })
    }
    fn s30_second_signed_material(
        &self,
        owner: &mut Receiver,
        config: &Value,
    ) -> Check<(
        Value,
        crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    )> {
        need(self.root == Path::new(S30_ROOT), "S30_SECOND_SIGNED_SCOPE")?;
        check(
            owner.wallet.store.audit_pndr_send(),
            "S30_SECOND_SEND_AUDIT",
        )?;
        let saved = read_json(&self.root.join("operation-2.json"))?;
        let received = read_json(&self.root.join("received-2.json"))?;
        let first = read_json(&self.root.join("effect-1.json"))?;
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S30_SECOND_WORKFLOW",
        )?;
        need(operations.len() == 1, "S30_SECOND_SOLE_OPERATION")?;
        let operation = operations[0].clone();
        need(
            saved["command"] == hex::encode(operation.command)
                && saved["quote"]
                    == check(serde_json::to_value(&operation.quote), "S30_SECOND_QUOTE")?
                && operation.quote.amount == self.amount(2)?
                && operation.quote.fee == self.a.f.genesis.ledger().descriptor().fee()
                && operation.quote.request_id.is_none(),
            "S30_SECOND_ORIGINAL_COMMAND_QUOTE",
        )?;
        let context = self.a.f.genesis.ledger().context();
        let mut derived = Sha256::new();
        derived.update(b"CEC-PNDR-S25-NATIVE-COMMAND\x01");
        derived.update(context.network);
        derived.update(self.a.f.genesis.ledger().genesis_hash());
        derived.update(hash(
            config["own_contact_root_hex"]
                .as_str()
                .ok_or("S30_SECOND_OWN_ROOT")?,
        )?);
        derived.update(operation.command);
        need(
            operation.native_command == <[u8; 32]>::from(derived.finalize()),
            "S30_SECOND_NATIVE_COMMAND",
        )?;
        let command = operation.native_command;
        let request = check(
            owner.wallet.store.pndr_send_request(&command),
            "S30_SECOND_REQUEST",
        )?
        .ok_or("S30_SECOND_REQUEST")?;
        let intent = check(
            owner.wallet.store.intent_data(&command),
            "S30_SECOND_INTENT",
        )?;
        let outbox = check(
            owner.wallet.store.pndr_outbox(&command),
            "S30_SECOND_OUTBOX",
        )?
        .ok_or("S30_SECOND_OUTBOX")?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S30_SECOND_NOTES_LOCKS",
        )?;
        need(
            notes.len() == 1
                && notes[0].value == self.amount(1)?
                && received["value"] == notes[0].value
                && received["nullifier"] == hex::encode(notes[0].nullifier)
                && received["origin"] == first["transaction"]
                && received["internal"] == false
                && hex::encode(notes[0].origin) == first["transaction"]
                && intent.id == command
                && intent.original.is_none()
                && intent.inputs == vec![notes[0].nullifier]
                && intent.amount == request.amount
                && intent.amount == operation.quote.amount
                && request.fee == operation.quote.fee
                && intent.change == 199
                && intent
                    .amount
                    .checked_add(intent.change)
                    .and_then(|v| v.checked_add(request.fee))
                    == Some(notes[0].value)
                && request.command == command
                && request.local_command != [0; 16]
                && request.memo == operation.quote.memo.as_bytes()
                && outbox.command == command
                && outbox.packages.len() == 2
                && outbox.references.len() == 2
                && locks.len() == 1
                && locks[0].0 == notes[0].nullifier
                && locks[0].1.original == outbox.tx
                && locks[0].1.current_child.is_none()
                && matches!(check(owner.wallet.store.intent_state(&command), "S30_SECOND_INTENT_STATE")?, Some(crate::wallet_store::IntentState::Proved {tx}) if tx == outbox.tx)
                && check(
                    owner.wallet.pndr_owner_proof_dispatched(command),
                    "S30_SECOND_PROOF_DISPATCH",
                )?,
            "S30_SECOND_EXACT_RECEIVED_INPUT_SIGNED_RESERVATION_LOCK",
        )?;
        let parsed = check(
            cec_crypto::pndr_public::parse(&outbox.bytes),
            "S30_SECOND_NATIVE_PARSE",
        )?;
        need(
            check(
                owner.view.accepted_root(&parsed.effects.anchor),
                "S30_SECOND_ANCHOR",
            )?,
            "S30_SECOND_ANCHOR",
        )?;
        let payment_context = cec_crypto::PaymentContext {
            network_id: context.network,
            config_hash: context.config,
            profile_id: context.profile,
            fee: request.fee,
        };
        let verified = self
            .a
            .f
            .genesis
            .crypto()
            .verify_checked_payment(
                &outbox.bytes,
                &payment_context,
                &owner.view.genesis_hash(),
                &[parsed.effects.anchor],
                owner.view.network_descriptor().payment_profile(),
            )
            .map_err(|_| "S30_SECOND_NATIVE_VERIFY")?;
        let native = check(
            owner.wallet.store.operation(&outbox.tx),
            "S30_SECOND_NATIVE_OPERATION",
        )?
        .ok_or("S30_SECOND_NATIVE_OPERATION")?;
        need(
            verified.kind() == cec_crypto::PaymentKind::Ordinary
                && *verified.tx_id() == outbox.tx
                && parsed.effects.id() == outbox.eid
                && *verified.nullifiers() == native.candidate_scope
                && native.owned_real_inputs == intent.inputs
                && native.original.is_none()
                && verified.nullifiers().contains(&notes[0].nullifier)
                && check(owner.view.applied(&outbox.tx), "S30_SECOND_LOCAL_APPLIED")?.is_none()
                && check(
                    owner.view.spend(&notes[0].nullifier),
                    "S30_SECOND_LOCAL_SPENT",
                )?
                .is_none()
                && check(
                    owner.view.sealed_by(&notes[0].nullifier),
                    "S30_SECOND_LOCAL_SEALED",
                )?
                .is_none()
                && owner.view.height() == 117
                && owner.view.payment_count() == 1,
            "S30_SECOND_SIGNED_NATIVE_AND_VERIFIED_PREFIX117",
        )?;
        let mut frames = Vec::new();
        for (output, purpose) in [
            (0, Purpose::Note),
            (0, Purpose::LaterReference),
            (1, Purpose::Note),
            (1, Purpose::LaterReference),
        ] {
            let bytes = check(
                owner.wallet.store.pndr_frame(&command, output, purpose),
                "S30_SECOND_FRAME",
            )?
            .ok_or("S30_SECOND_FRAME")?;
            need(
                check(
                    cec_crypto::pndr_nd1::parse_frame(&bytes, purpose),
                    "S30_SECOND_FRAME_PARSE",
                )?
                .policy
                    == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
                "S30_SECOND_FRAME_POLICY",
            )?;
            frames.push(hex::encode(Sha256::digest(bytes)));
        }
        need(
            check(
                owner.wallet.store.pndr_frames(&command),
                "S30_SECOND_FRAME_PAIRS",
            )?
            .is_some(),
            "S30_SECOND_FRAME_PAIRS",
        )?;
        let initial = check(
            owner
                .wallet
                .store
                .pndr_workflow_initial_protection(&command),
            "S30_SECOND_INITIAL_PROTECTION",
        )?;
        let services = self.services(config)?;
        let authority = check(services.connect(), "S30_SECOND_EXPOSURE_AUTHORITY")?;
        need(
            matches!(
                check(
                    services.retained_exposure(&mut owner.wallet, &operation, &authority),
                    "S30_SECOND_EXPOSURE"
                )?,
                crate::wallet_store::pndr_send_store::ExposureObservation::Unknown
            ),
            "S30_SECOND_EXPECTED_UNKNOWN_EXPOSURE_NOT_NONINCLUSION",
        )?;
        let material = json!({"transaction":hex::encode(outbox.tx),"native_bytes_sha256":hex::encode(Sha256::digest(&outbox.bytes)),
            "command":hex::encode(operation.command),"native_command":hex::encode(command),
            "input_nullifier":hex::encode(notes[0].nullifier),"input_origin":first["transaction"],"input_value":notes[0].value,
            "request_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&request),"S30_SECOND_REQUEST_DATA")?)),
            "reservation_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&intent),"S30_SECOND_RESERVATION_DATA")?)),
            "frames_sha256":frames,"initial_protection_observed":initial,"proof_dispatched":true,
            "exposure":"UNKNOWN_NOT_A_NEGATIVE_CERTIFICATE"});
        Ok((material, operation))
    }

    /// Ordinary publication reconciliation and signed-state inspection only.
    /// No actor, confirmation, proof, sealing or native transport is started.
    fn s30_reconcile_second_publication(&self) -> Check {
        need(
            self.root == Path::new(S30_ROOT)
                && !self
                    .root
                    .join("second-publication-reconciled.json")
                    .exists(),
            "S30_SECOND_PUBLICATION_SCOPE",
        )?;
        let (report, _) = self.s30_second_publication_audit()?;
        save(
            &self.root.join("second-publication-reconciled.json"),
            &report,
        )
    }

    fn s30_second_publication_audit(
        &self,
    ) -> Check<(
        Value,
        crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    )> {
        need(
            self.root == Path::new(S30_ROOT),
            "S30_SECOND_PUBLICATION_SCOPE",
        )?;
        let name = std::env::var("CEC_PNDR_S30_HANDOFF_REPORT")
            .map_err(|_| "S30_SECOND_HANDOFF_REPORT")?;
        need(
            name.starts_with("current-handoff-")
                && name.ends_with("-complete.json")
                && name.len() < 100
                && !name.contains('/')
                && !name.contains(".."),
            "S30_SECOND_HANDOFF_REPORT",
        )?;
        let report_raw = read_private(&self.root.join(name), 65536)?;
        let report: Value = check(
            serde_json::from_slice(&report_raw),
            "S30_SECOND_HANDOFF_REPORT",
        )?;
        need(
            report["schema"] == "cec-pndr-s30-held-handoff-complete-v1"
                && report["status"] == "PASS"
                && report["bob_writer_generation"] == 3
                && report["carol_writer_generation"] == 3,
            "S30_SECOND_GENUINE_HANDOFF_REPORT",
        )?;
        let config = self.s30_config(2, 117)?;
        let mut owner = self.s30_open(&config)?;
        let (material, operation) = self.s30_second_signed_material(&mut owner, &config)?;
        let old_initial = report["material"]["initial_protection_observed"]
            .as_bool()
            .ok_or("S30_SECOND_OLD_PROTECTION")?;
        let initial = material["initial_protection_observed"]
            .as_bool()
            .ok_or("S30_SECOND_CURRENT_PROTECTION")?;
        let mut unchanged = material.clone();
        unchanged["initial_protection_observed"] = json!(old_initial);
        need(
            unchanged == report["material"] && (!old_initial || initial),
            "S30_SECOND_RECONCILED_MATERIAL_ONLY_MONOTONIC_PROTECTION",
        )?;
        // Reconstruct the original typed request without retaining or delivering
        // it. The three consumed intents retain their original protection state.
        let request = crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm {
                    command_id: hex::encode(operation.command),
                    quote: operation.quote.clone(),
                },
            },
        };
        let mut expected = json!({"schema":"cec-pndr-s30-second-signed-resume-intent-v1",
            "scope":"ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_CURRENT_OWNER_HANDOFF",
            "command":hex::encode(operation.command),"native_command":hex::encode(operation.native_command),
            "retained_request_sha256":private_data_digest(&request)?,
            "signed_material":{"material":report["material"],"handoff_sha256":hex::encode(Sha256::digest(report_raw.as_slice()))},
            "confirm_calls_authorized":1,"proof_jobs_authorized":0,"seal_jobs_authorized":0,"release_authority":"NONE"});
        let mut intents = Vec::new();
        for (index, leaf) in [
            "sender-2-current-owner-resume-intent.json",
            "sender-2-retained-prepare-resume-intent.json",
            "sender-2-retained-evidence-resume-intent.json",
        ]
        .iter()
        .enumerate()
        {
            let raw = read_private(&self.root.join(leaf), 65536)?;
            let prior: Value = check(serde_json::from_slice(&raw), "S30_SECOND_CONSUMED_INTENT")?;
            need(
                prior == expected,
                "S30_SECOND_CONSUMED_INTENT_CHAIN_UNCHANGED",
            )?;
            let digest = hex::encode(Sha256::digest(raw.as_slice()));
            intents.push(json!({"name":leaf,"sha256":digest}));
            if index == 0 {
                expected["scope"] = json!("ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_PREPARE_REPAIR");
                expected["previous_resume_intent_sha256"] = json!(digest);
            } else if index == 1 {
                expected["scope"] =
                    json!("ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_EVIDENCE_REPAIR");
                expected["previous_prepare_intent_sha256"] = json!(digest);
            }
        }
        Ok((
            json!({
                "schema":"cec-pndr-s30-second-publication-reconciled-v1","status":"PASS",
                "material":material,"selected_head":hex::encode(owner.view.selection_hash()),
                "private_generation":owner.wallet.store.generation(),"verified_height":owner.view.height(),
                "handoff_report_sha256":hex::encode(Sha256::digest(report_raw.as_slice())),"consumed_intents":intents,
                "confirm_calls":0,"proof_jobs":0,"seal_jobs":0,"native_transport_calls":0,
                "native_inclusion_verified":false,"all_native_effects_reconciled":false,"release_authority":"NONE"
            }),
            operation,
        ))
    }

    fn s30_current_handoff(&self) -> Check {
        use crate::pndr_owner_handoff::OwnerHandoff;
        let name = std::env::var("CEC_PNDR_S30_HANDOFF_NAME").map_err(|_| "S30_HANDOFF_NAME")?;
        let nonce = name
            .strip_prefix("current-handoff-")
            .ok_or("S30_HANDOFF_NAME")?;
        need(
            self.root == Path::new(S30_ROOT)
                && !nonce.is_empty()
                && nonce.len() <= 32
                && nonce.bytes().all(|b| b.is_ascii_digit()),
            "S30_HANDOFF_NAME",
        )?;
        let ready_path = self.root.join(format!("{name}-ready.json"));
        let continue_path = self.root.join(format!("{name}-continue.json"));
        let report_path = self.root.join(format!("{name}-complete.json"));
        need(
            [&ready_path, &continue_path, &report_path]
                .iter()
                .all(|p| !p.exists()),
            "S30_HANDOFF_FRESH_MARKERS",
        )?;
        let end = self.observation_deadline(21600)?;
        let mut bob_config = self.s30_config(2, 117)?;
        let mut carol_config = self.s30_config(3, 110)?;
        let bob_work = PathBuf::from(
            bob_config["keyring_directory"]
                .as_str()
                .ok_or("S30_HANDOFF_KEYRING")?,
        )
        .join("s30-current-handoff-2");
        let carol_work = PathBuf::from(
            carol_config["keyring_directory"]
                .as_str()
                .ok_or("S30_HANDOFF_KEYRING")?,
        )
        .join("s30-current-handoff-2");
        let services_b = Arc::new(self.services(&bob_config)?);
        let services_r = Arc::new(self.services(&carol_config)?);
        let baseline_path = bob_work
            .parent()
            .ok_or("S30_HANDOFF_KEYRING")?
            .join("s30-second-handoff-material.json");
        let (bob_result, carol_result, baseline) = if bob_work.join("target.json").exists()
            || carol_work.join("target.json").exists()
            || self
                .root
                .join("recovery/q/arrangement-2/all-five-selected")
                .exists()
        {
            need(
                bob_work.join("source.json").is_file() && carol_work.join("source.json").is_file(),
                "S30_HANDOFF_RETAINED_BOTH_OWNERS",
            )?;
            let baseline = read_json(&baseline_path)?;
            // The maintained resume API authenticates local selected head/pages
            // and its exact persisted source. Original history110 is not replayed.
            let bob = check(
                OwnerHandoff::resume(services_b, bob_work.clone(), end),
                "S30_HANDOFF_BOB_RESUME",
            )?;
            let carol = check(
                OwnerHandoff::resume(services_r, carol_work.clone(), end),
                "S30_HANDOFF_CAROL_RESUME",
            )?;
            (bob, carol, baseline)
        } else {
            let (bob, baseline) = if bob_work.join("source.json").exists() {
                (
                    check(
                        OwnerHandoff::resume_hold(services_b, bob_work.clone(), end),
                        "S30_HANDOFF_BOB_RESUME_HOLD",
                    )?,
                    read_json(&baseline_path)?,
                )
            } else {
                let mut owner = self.s30_open(&bob_config)?;
                let (baseline, _) = self.s30_second_signed_material(&mut owner, &bob_config)?;
                if baseline_path.exists() {
                    need(
                        read_json(&baseline_path)? == baseline,
                        "S30_HANDOFF_RETAINED_MATERIAL",
                    )?;
                } else {
                    save(&baseline_path, &baseline)?;
                }
                (
                    check(
                        OwnerHandoff::begin(
                            owner.wallet,
                            owner.view,
                            services_b,
                            bob_work.clone(),
                            end,
                        ),
                        "S30_HANDOFF_BOB_BEGIN",
                    )?,
                    baseline,
                )
            };
            let carol = if carol_work.join("source.json").exists() {
                check(
                    OwnerHandoff::resume_hold(services_r, carol_work.clone(), end),
                    "S30_HANDOFF_CAROL_RESUME_HOLD",
                )?
            } else {
                let mut owner = self.s30_open(&carol_config)?;
                let (notes, locks) = check(
                    owner.wallet.store.inspection_notes_and_locks(),
                    "S30_HANDOFF_CAROL_NOTES",
                )?;
                need(
                    owner.view.height() == 110 && notes.is_empty() && locks.is_empty(),
                    "S30_HANDOFF_CAROL_VERIFIED_SOURCE",
                )?;
                check(
                    OwnerHandoff::begin(
                        owner.wallet,
                        owner.view,
                        services_r,
                        carol_work.clone(),
                        end,
                    ),
                    "S30_HANDOFF_CAROL_BEGIN",
                )?
            };
            let ready = json!({"schema":"cec-pndr-s30-held-owners-ready-v1","bob_head":hex::encode(bob.info().selection),
                "bob_height":bob.info().verified_height,"carol_head":hex::encode(carol.info().selection),
                "carol_height":carol.info().verified_height,"material_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&baseline),"S30_HANDOFF_MATERIAL")?)),
                "sole_writers_held":true,"financial_actions":0,"release_authority":"NONE"});
            save(&ready_path, &ready)?;
            let ready_hash =
                hex::encode(Sha256::digest(read_private(&ready_path, 16384)?.as_slice()));
            loop {
                need(
                    Instant::now() < end,
                    "S30_HANDOFF_CURRENT_ENDPOINT_DEADLINE",
                )?;
                if continue_path.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            need(
                read_json(&continue_path)?
                    == json!({"schema":"cec-pndr-s30-held-owners-continue-v1",
                "ready_sha256":ready_hash,"arrangement_generation":2,"all_scopes":5,"release_authority":"NONE"}),
                "S30_HANDOFF_CURRENT_ENDPOINT_HANDSHAKE",
            )?;
            let bob = check(bob.complete(), "S30_HANDOFF_BOB_COMPLETE")?;
            let carol = check(carol.complete(), "S30_HANDOFF_CAROL_COMPLETE")?;
            (bob, carol, baseline)
        };
        need(
            bob_result.writer_generation == 3 && carol_result.writer_generation == 3,
            "S30_HANDOFF_REAL_WRITER3",
        )?;
        bob_config["services"]["writer_context"] = json!(pin(&bob_result.writer_context, 40)?);
        carol_config["services"]["writer_context"] = json!(pin(&carol_result.writer_context, 40)?);
        let mut bob = Receiver {
            wallet: bob_result.wallet,
            view: bob_result.view,
            root: bob_work.clone(),
        };
        let carol = Receiver {
            wallet: carol_result.wallet,
            view: carol_result.view,
            root: carol_work.clone(),
        };
        let (after, _) = self.s30_second_signed_material(&mut bob, &bob_config)?;
        need(
            after == baseline && carol.view.height() == 110,
            "S30_HANDOFF_EXACT_SIGNED_MATERIAL_AND_VIEWS_RETAINED",
        )?;
        save(
            &report_path,
            &json!({"schema":"cec-pndr-s30-held-handoff-complete-v1","status":"PASS",
            "bob_writer_context":bob_config["services"]["writer_context"],"carol_writer_context":carol_config["services"]["writer_context"],
            "bob_writer_generation":3,"carol_writer_generation":3,"bob_height":bob.view.height(),"carol_height":carol.view.height(),
            "material":after,"proof_jobs":0,"seal_jobs":0,"confirm_calls":0,"release_authority":"NONE"}),
        )?;
        Ok(())
    }

    /// Provider-only ordinary authenticated open. This classifies a signed
    /// candidate at the verified prefix; it supplies no negative certificate
    /// and performs no confirmation, proof, encryption or native release.
    fn s30_signed_audit(
        &self,
    ) -> Check<(
        Value,
        crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    )> {
        need(self.root == Path::new(S30_ROOT), "S30_SIGNED_AUDIT_SCOPE")?;
        let config = self.s30_config(1, SETUP_HEIGHT)?;
        let mut owner = self.s30_open(&config)?;
        let selected = owner.view.selection_hash();
        check(
            owner.wallet.store.audit_pndr_send(),
            "S30_SIGNED_SEND_AUDIT",
        )?;
        let saved = read_json(&self.root.join("operation-1.json"))?;
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S30_SIGNED_WORKFLOW",
        )?;
        need(operations.len() == 1, "S30_SIGNED_SOLE_OPERATION")?;
        let operation = operations[0].clone();
        need(
            saved["command"] == hex::encode(operation.command)
                && saved["quote"]
                    == check(serde_json::to_value(&operation.quote), "S30_SIGNED_QUOTE")?
                && operation.quote.amount == self.amount(1)?
                && operation.quote.fee == self.a.f.genesis.ledger().descriptor().fee()
                && operation.quote.request_id.is_none(),
            "S30_SIGNED_ORIGINAL_COMMAND_AND_QUOTE",
        )?;
        let context = self.a.f.genesis.ledger().context();
        let mut native_command = Sha256::new();
        native_command.update(b"CEC-PNDR-S25-NATIVE-COMMAND\x01");
        native_command.update(context.network);
        native_command.update(self.a.f.genesis.ledger().genesis_hash());
        // Use the same original S30 own root as the ordinary owner runtime.
        // The authenticated stored workflow must match this exact derivation.
        native_command.update(hash(
            config["own_contact_root_hex"]
                .as_str()
                .ok_or("S30_SIGNED_OWN_CONTACT_ROOT")?,
        )?);
        native_command.update(operation.command);
        need(
            operation.native_command == <[u8; 32]>::from(native_command.finalize()),
            "S30_SIGNED_NATIVE_COMMAND",
        )?;
        let command = operation.native_command;
        let request = check(
            owner.wallet.store.pndr_send_request(&command),
            "S30_SIGNED_REQUEST",
        )?
        .ok_or("S30_SIGNED_REQUEST")?;
        let intent = check(
            owner.wallet.store.intent_data(&command),
            "S30_SIGNED_INTENT",
        )?;
        let outbox = check(
            owner.wallet.store.pndr_outbox(&command),
            "S30_SIGNED_OUTBOX",
        )?
        .ok_or("S30_SIGNED_OUTBOX")?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S30_SIGNED_NOTES_LOCKS",
        )?;
        need(
            notes.len() == 1
                && notes[0].value == self.amount(0)?
                && read_json(&self.root.join("baseline.json"))?["initial_input"]
                    == hex::encode(notes[0].nullifier)
                && intent.id == command
                && intent.original.is_none()
                && intent.inputs == vec![notes[0].nullifier]
                && intent.amount == request.amount
                && intent.amount == operation.quote.amount
                && request.fee == operation.quote.fee
                && intent.change == 199
                && intent
                    .amount
                    .checked_add(intent.change)
                    .and_then(|v| v.checked_add(request.fee))
                    == Some(notes[0].value)
                && request.command == command
                && request.local_command != [0; 16]
                && request.memo == operation.quote.memo.as_bytes()
                && outbox.command == command
                && outbox.packages.len() == 2
                && outbox.references.len() == 2
                && locks.len() == 1
                && locks[0].0 == notes[0].nullifier
                && locks[0].1.original == outbox.tx
                && locks[0].1.current_child.is_none()
                && matches!(check(owner.wallet.store.intent_state(&command), "S30_SIGNED_INTENT_STATE")?, Some(crate::wallet_store::IntentState::Proved {tx}) if tx == outbox.tx)
                && check(
                    owner.wallet.pndr_owner_proof_dispatched(command),
                    "S30_SIGNED_PROOF_DISPATCH",
                )?,
            "S30_EXACT_SIGNED_REQUEST_INPUT_AND_LOCK",
        )?;
        let parsed = check(
            cec_crypto::pndr_public::parse(&outbox.bytes),
            "S30_SIGNED_NATIVE_PARSE",
        )?;
        need(
            check(
                owner.view.accepted_root(&parsed.effects.anchor),
                "S30_SIGNED_NATIVE_ANCHOR",
            )?,
            "S30_SIGNED_NATIVE_ANCHOR",
        )?;
        let payment_context = cec_crypto::PaymentContext {
            network_id: context.network,
            config_hash: context.config,
            profile_id: context.profile,
            fee: request.fee,
        };
        let verified = self
            .a
            .f
            .genesis
            .crypto()
            .verify_checked_payment(
                &outbox.bytes,
                &payment_context,
                &owner.view.genesis_hash(),
                &[parsed.effects.anchor],
                owner.view.network_descriptor().payment_profile(),
            )
            .map_err(|_| "S30_SIGNED_NATIVE_VERIFY")?;
        let native = check(
            owner.wallet.store.operation(&outbox.tx),
            "S30_SIGNED_NATIVE_OPERATION",
        )?
        .ok_or("S30_SIGNED_NATIVE_OPERATION")?;
        need(
            verified.kind() == cec_crypto::PaymentKind::Ordinary
                && *verified.tx_id() == outbox.tx
                && parsed.effects.id() == outbox.eid
                && *verified.nullifiers() == native.candidate_scope
                && native.owned_real_inputs == intent.inputs
                && native.original.is_none()
                && verified.nullifiers().contains(&notes[0].nullifier)
                && check(owner.view.applied(&outbox.tx), "S30_SIGNED_LOCAL_APPLIED")?.is_none()
                && check(
                    owner.view.spend(&notes[0].nullifier),
                    "S30_SIGNED_LOCAL_SPENT",
                )?
                .is_none()
                && check(
                    owner.view.sealed_by(&notes[0].nullifier),
                    "S30_SIGNED_LOCAL_SEALED",
                )?
                .is_none(),
            "S30_SIGNED_NATIVE_AND_VERIFIED_PREFIX",
        )?;
        let mut frame_hashes = Vec::new();
        for (output, purpose) in [
            (0, Purpose::Note),
            (0, Purpose::LaterReference),
            (1, Purpose::Note),
            (1, Purpose::LaterReference),
        ] {
            let frame = check(
                owner.wallet.store.pndr_frame(&command, output, purpose),
                "S30_SIGNED_FRAME",
            )?;
            if let Some(bytes) = &frame {
                need(
                    check(
                        cec_crypto::pndr_nd1::parse_frame(bytes, purpose),
                        "S30_SIGNED_FRAME_PARSE",
                    )?
                    .policy
                        == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
                    "S30_SIGNED_FRAME_POLICY",
                )?;
            }
            frame_hashes.push(frame.map(|bytes| hex::encode(Sha256::digest(bytes))));
        }
        let complete = frame_hashes.iter().all(Option::is_some);
        need(
            check(
                owner.wallet.store.pndr_frames(&command),
                "S30_SIGNED_FRAME_PAIRS",
            )?
            .is_some()
                == complete,
            "S30_SIGNED_FRAME_INVENTORY",
        )?;
        let initial = check(
            owner
                .wallet
                .store
                .pndr_workflow_initial_protection(&command),
            "S30_SIGNED_INITIAL_PROTECTION",
        )?;
        need(
            complete || !initial,
            "S30_SIGNED_INCOMPLETE_FRAMES_PRECEDE_INITIAL_PROTECTION",
        )?;
        let mut client_hashes = serde_json::Map::new();
        for name in [
            "context.json".to_owned(),
            format!("{}.request.json", hex::encode(operation.command)),
            format!("{}.receipt.json", hex::encode(operation.command)),
            format!("{}.delivery.lock", hex::encode(operation.command)),
        ] {
            client_hashes.insert(
                name.clone(),
                json!(hex::encode(Sha256::digest(
                    read_private(&self.root.join("c1").join(name), 128 * 1024)?.as_slice()
                ))),
            );
        }
        let mut prior = Vec::new();
        let mut raw_prior = Vec::new();
        for name in [
            "sender-1-accepted-preproof-resume-intent.json",
            "sender-1-read-fix-preproof-resume-intent.json",
            "sender-1-unsigned-reservation-resume-intent.json",
        ] {
            let raw = read_private(&self.root.join(name), 65536)?;
            let value: Value = check(serde_json::from_slice(&raw), "S30_SIGNED_PRIOR_INTENT")?;
            need(
                value["command"] == hex::encode(operation.command)
                    && value["native_command"] == hex::encode(command)
                    && value["confirm_calls_authorized"] == 1
                    && value["release_authority"] == "NONE",
                "S30_SIGNED_PRIOR_INTENT_BINDING",
            )?;
            prior.push(hex::encode(Sha256::digest(raw.as_slice())));
            raw_prior.push(value);
        }
        let client_request = read_json(
            &self
                .root
                .join("c1")
                .join(format!("{}.request.json", hex::encode(operation.command))),
        )?;
        need(
            client_request["request"]
                == json!({"schema":"cec-wallet-runtime-ipc-v1", "command":{"command":"contact_payment", "operation":{"operation":"confirm", "command_id":hex::encode(operation.command), "quote":operation.quote}}})
                && raw_prior.iter().all(|value| {
                    value["retained_request_sha256"] == client_request["request_sha256_hex"]
                }),
            "S30_SIGNED_ORIGINAL_CLIENT_CONFIRMATION",
        )?;
        need(
            raw_prior[1]["previous_resume_intent_sha256"] == prior[0]
                && raw_prior[2]["original_resume_intent_sha256"] == prior[0]
                && raw_prior[2]["previous_resume_intent_sha256"] == prior[1]
                && raw_prior[2]["unsigned_reservation"]["retained_send_request_sha256"]
                    == private_data_digest(&request)?
                && raw_prior[2]["unsigned_reservation"]["retained_reservation_sha256"]
                    == private_data_digest(&intent)?
                && raw_prior[2]["unsigned_reservation"]["retained_checked_at"]
                    == request.checked_at,
            "S30_SIGNED_ORIGINAL_UNSIGNED_MATERIAL_PRESERVED",
        )?;
        check(
            owner.wallet.store.check_joint_selection(selected),
            "S30_SIGNED_SELECTION_UNCHANGED",
        )?;
        let mut material = json!({"command":hex::encode(operation.command),"native_command":hex::encode(command),
            "quote_sha256":private_data_digest(&operation.quote)?,"transaction":hex::encode(outbox.tx),
            "native_bytes_sha256":hex::encode(Sha256::digest(&outbox.bytes)),"send_request_sha256":private_data_digest(&request)?,
            "intent_sha256":private_data_digest(&intent)?,"outbox_sha256":private_data_digest(&outbox)?,
            "input_locks_sha256":private_data_digest(&locks)?,"retained_checked_at":request.checked_at,
            "frame_sha256":frame_hashes,"frames_complete":complete,"initial_protection_observed":initial,
            "proof_dispatched":true,"prior_resume_intent_sha256":prior,"client_files":client_hashes});
        need(
            !signed_transport_fix()? || signed_batch_fix()?,
            "S30_SIGNED_TRANSPORT_REQUIRES_PRIOR_BATCH_SCOPE",
        )?;
        let fourth_path = self.root.join("sender-1-signed-outbox-resume-intent.json");
        if signed_batch_fix()? {
            let raw = read_private(&fourth_path, 65536)?;
            let fourth: Value = check(serde_json::from_slice(&raw), "S30_SIGNED_FOURTH_INTENT")?;
            need(
                fourth["schema"] == "cec-pndr-s30-signed-operator-resume-intent-v1"
                    && fourth["scope"] == "ONE_EXACT_RETAINED_SIGNED_CONFIRM"
                    && fourth["command"] == material["command"]
                    && fourth["native_command"] == material["native_command"]
                    && fourth["retained_request_sha256"] == client_request["request_sha256_hex"]
                    && fourth["confirm_calls_authorized"] == 1
                    && fourth["proof_jobs_authorized"] == 0
                    && fourth["retained_frames_must_remain_exact"] == true
                    && fourth["release_authority"] == "NONE",
                "S30_SIGNED_FOURTH_INTENT_BINDING",
            )?;
            let pointer = read_json(&self.root.join("controller/signed-outbox-audit.json"))?;
            let name = pointer["name"]
                .as_str()
                .ok_or("S30_SIGNED_PREVIOUS_AUDIT")?;
            check_signed_audit_leaf(name)?;
            let old_raw = read_private(&self.root.join(name), 65536)?;
            let old: Value = check(
                serde_json::from_slice(&old_raw),
                "S30_SIGNED_PREVIOUS_AUDIT",
            )?;
            let digest = hex::encode(Sha256::digest(old_raw.as_slice()));
            need(
                pointer["schema"] == "cec-pndr-s30-signed-audit-binding-v1"
                    && pointer["sha256"] == digest
                    && fourth["signed_audit"]["audit_sha256"] == digest
                    && old["schema"] == "cec-pndr-s30-signed-audit-v1"
                    && old["status"] == "PASS"
                    && old["material"] == fourth["signed_audit"]["material"],
                "S30_SIGNED_PREVIOUS_AUDIT_PRESERVED",
            )?;
            for key in [
                "command",
                "native_command",
                "quote_sha256",
                "transaction",
                "native_bytes_sha256",
                "send_request_sha256",
                "intent_sha256",
                "outbox_sha256",
                "input_locks_sha256",
                "retained_checked_at",
                "proof_dispatched",
                "prior_resume_intent_sha256",
                "client_files",
            ] {
                need(
                    old["material"][key] == material[key],
                    "S30_SIGNED_BATCH_IMMUTABLE_MATERIAL",
                )?;
            }
            let old_frames = old["material"]["frame_sha256"]
                .as_array()
                .ok_or("S30_SIGNED_PREVIOUS_FRAMES")?;
            let current_frames = material["frame_sha256"]
                .as_array()
                .ok_or("S30_SIGNED_CURRENT_FRAMES")?;
            need(
                old_frames.len() == 4
                    && current_frames.len() == 4
                    && old_frames
                        .iter()
                        .zip(current_frames)
                        .all(|(old, current)| old.is_null() || old == current)
                    && (old["material"]["initial_protection_observed"] != true || initial),
                "S30_SIGNED_PREVIOUS_FRAMES_PRESERVED",
            )?;
            material["prior_resume_intent_sha256"]
                .as_array_mut()
                .ok_or("S30_SIGNED_PRIOR_CHAIN")?
                .push(json!(hex::encode(Sha256::digest(raw.as_slice()))));
            material["previous_audit_sha256"] = json!(digest);
            material["previous_audit_binding_sha256"] = json!(hex::encode(Sha256::digest(
                read_private(
                    &self.root.join("controller/signed-outbox-audit.json"),
                    65536
                )?
                .as_slice()
            )));
        } else {
            need(!fourth_path.exists(), "S30_SIGNED_FIRST_INTENT_UNCONSUMED")?;
        }
        if signed_transport_fix()? {
            let raw = read_private(
                &self.root.join("sender-1-signed-batch-resume-intent.json"),
                65536,
            )?;
            let fifth: Value = check(serde_json::from_slice(&raw), "S30_SIGNED_FIFTH_INTENT")?;
            need(
                fifth["schema"] == "cec-pndr-s30-signed-operator-resume-intent-v1"
                    && fifth["scope"] == "ONE_EXACT_RETAINED_SIGNED_CONFIRM_AFTER_BATCH_FIX"
                    && fifth["command"] == material["command"]
                    && fifth["native_command"] == material["native_command"]
                    && fifth["retained_request_sha256"] == client_request["request_sha256_hex"]
                    && fifth["confirm_calls_authorized"] == 1
                    && fifth["proof_jobs_authorized"] == 0
                    && fifth["retained_frames_must_remain_exact"] == true
                    && fifth["release_authority"] == "NONE"
                    && fifth["previous_resume_intent_sha256"]
                        == material["prior_resume_intent_sha256"][3],
                "S30_SIGNED_FIFTH_INTENT_BINDING",
            )?;
            let pointer = read_json(&self.root.join("controller/signed-outbox-batch-audit.json"))?;
            let name = pointer["name"]
                .as_str()
                .ok_or("S30_SIGNED_PREVIOUS_BATCH_AUDIT")?;
            check_signed_audit_leaf(name)?;
            let old_raw = read_private(&self.root.join(name), 65536)?;
            let old: Value = check(
                serde_json::from_slice(&old_raw),
                "S30_SIGNED_PREVIOUS_BATCH_AUDIT",
            )?;
            let digest = hex::encode(Sha256::digest(old_raw.as_slice()));
            need(
                pointer["schema"] == "cec-pndr-s30-signed-audit-binding-v1"
                    && pointer["sha256"] == digest
                    && fifth["signed_audit"]["audit_sha256"] == digest
                    && old["schema"] == "cec-pndr-s30-signed-audit-v1"
                    && old["status"] == "PASS"
                    && old["material"] == fifth["signed_audit"]["material"],
                "S30_SIGNED_PREVIOUS_BATCH_AUDIT_PRESERVED",
            )?;
            for key in [
                "command",
                "native_command",
                "quote_sha256",
                "transaction",
                "native_bytes_sha256",
                "send_request_sha256",
                "intent_sha256",
                "outbox_sha256",
                "input_locks_sha256",
                "retained_checked_at",
                "proof_dispatched",
                "prior_resume_intent_sha256",
                "client_files",
                "previous_audit_sha256",
                "previous_audit_binding_sha256",
            ] {
                need(
                    old["material"][key] == material[key],
                    "S30_SIGNED_TRANSPORT_IMMUTABLE_MATERIAL",
                )?;
            }
            let old_frames = old["material"]["frame_sha256"]
                .as_array()
                .ok_or("S30_SIGNED_PREVIOUS_BATCH_FRAMES")?;
            let current_frames = material["frame_sha256"]
                .as_array()
                .ok_or("S30_SIGNED_CURRENT_FRAMES")?;
            need(
                old_frames.len() == 4
                    && current_frames.len() == 4
                    && old_frames
                        .iter()
                        .zip(current_frames)
                        .all(|(old, current)| old.is_null() || old == current)
                    && (old["material"]["initial_protection_observed"] != true || initial),
                "S30_SIGNED_PREVIOUS_BATCH_FRAMES_PRESERVED",
            )?;
            material["prior_resume_intent_sha256"]
                .as_array_mut()
                .ok_or("S30_SIGNED_PRIOR_CHAIN")?
                .push(json!(hex::encode(Sha256::digest(raw.as_slice()))));
            material["previous_batch_audit_sha256"] = json!(digest);
            material["previous_batch_audit_binding_sha256"] = json!(hex::encode(Sha256::digest(
                read_private(
                    &self.root.join("controller/signed-outbox-batch-audit.json"),
                    65536
                )?
                .as_slice()
            )));
        }
        Ok((
            json!({"schema":"cec-pndr-s30-signed-audit-v1","status":"PASS", "selected_head":hex::encode(selected),
            "verified_height":owner.view.height(),"private_generation":owner.wallet.store.generation(),
            "native_inclusion_verified":false,"local_verified_prefix_unspent":true,"all_native_effects_reconciled":false,
            "financial_confirm_proof_seal_release_performed":false,"release_authority":"NONE", "material":material}),
            operation,
        ))
    }
    fn s30_protected_binding(
        &self,
        current: &Value,
        audit_path: &Path,
        audit_raw: &[u8],
    ) -> Check<Value> {
        need(
            current["material"]["frames_complete"] == true
                && current["material"]["initial_protection_observed"] == true,
            "S30_FULLY_PROTECTED_RETAINED_CANDIDATE",
        )?;
        let external_raw = read_private(
            &self
                .root
                .join("captures/audit-after-protection-0003/audit-result.json"),
            65536,
        )?;
        let external: Value = check(
            serde_json::from_slice(&external_raw),
            "S30_PROTECTED_EXTERNAL_AUDIT",
        )?;
        let digest = hex::encode(Sha256::digest(audit_raw));
        need(
            external["schema"] == "cec-pndr-s30-after-protection-audit-v1"
                && external["status"] == "PASS"
                && external["audit"] == audit_path.to_str().ok_or("S30_PROTECTED_AUDIT_PATH")?
                && external["audit_sha256"] == digest
                && external["retained_frames"] == 4
                && external["initial_protection_observed"] == true
                && external["verified_prefix"] == current["verified_height"]
                && external["confirm_calls"] == 0
                && external["proof_jobs"] == 0
                && external["seal_jobs"] == 0
                && external["native_release_calls"] == 0
                && external["native_retry_authorized"] == false
                && external["all_native_effects_reconciled"] == false
                && external["release_authority"] == "NONE",
            "S30_PROTECTED_SUCCESSFUL_AUDIT_ONLY_BOUNDARY",
        )?;
        let raw = read_private(
            &self
                .root
                .join("sender-1-signed-transport-resume-intent.json"),
            65536,
        )?;
        let sixth: Value = check(serde_json::from_slice(&raw), "S30_PROTECTED_SIXTH_INTENT")?;
        let sixth_sha = hex::encode(Sha256::digest(raw.as_slice()));
        let mut chain = current["material"]["prior_resume_intent_sha256"]
            .as_array()
            .ok_or("S30_PROTECTED_PRIOR_INTENTS")?
            .clone();
        need(chain.len() == 5, "S30_PROTECTED_PRIOR_INTENTS")?;
        chain.push(json!(sixth_sha));
        need(
            external["external_retained_intent_sha256"] == json!(chain)
                && sixth["schema"] == "cec-pndr-s30-signed-operator-resume-intent-v1"
                && sixth["scope"] == "ONE_EXACT_RETAINED_SIGNED_CONFIRM_AFTER_TRANSPORT_FIX"
                && sixth["command"] == current["material"]["command"]
                && sixth["native_command"] == current["material"]["native_command"]
                && sixth["previous_resume_intent_sha256"]
                    == current["material"]["prior_resume_intent_sha256"][4]
                && sixth["confirm_calls_authorized"] == 1
                && sixth["proof_jobs_authorized"] == 0
                && sixth["retained_frames_must_remain_exact"] == true
                && sixth["release_authority"] == "NONE",
            "S30_PROTECTED_EXACT_SIXTH_INTENT_CHAIN",
        )?;
        let client_request = read_json(&self.root.join("c1").join(format!(
                "{}.request.json",
                current["material"]["command"]
                    .as_str()
                    .ok_or("S30_PROTECTED_COMMAND")?
            )))?;
        need(
            sixth["retained_request_sha256"] == client_request["request_sha256_hex"],
            "S30_PROTECTED_ORIGINAL_REQUEST",
        )?;
        let pointer = read_json(
            &self
                .root
                .join("controller/signed-outbox-transport-audit.json"),
        )?;
        let name = pointer["name"]
            .as_str()
            .ok_or("S30_PROTECTED_PREVIOUS_AUDIT")?;
        check_signed_audit_leaf(name)?;
        let old_raw = read_private(&self.root.join(name), 65536)?;
        let old: Value = check(
            serde_json::from_slice(&old_raw),
            "S30_PROTECTED_PREVIOUS_AUDIT",
        )?;
        let old_sha = hex::encode(Sha256::digest(old_raw.as_slice()));
        need(
            pointer["schema"] == "cec-pndr-s30-signed-audit-binding-v1"
                && pointer["sha256"] == old_sha
                && sixth["signed_audit"]["audit_sha256"] == old_sha
                && sixth["signed_audit"]["material"] == old["material"]
                && old["schema"] == "cec-pndr-s30-signed-audit-v1"
                && old["status"] == "PASS",
            "S30_PROTECTED_THIRD_AUDIT_PRESERVED",
        )?;
        for key in [
            "command",
            "native_command",
            "quote_sha256",
            "transaction",
            "native_bytes_sha256",
            "send_request_sha256",
            "intent_sha256",
            "outbox_sha256",
            "input_locks_sha256",
            "retained_checked_at",
            "proof_dispatched",
            "prior_resume_intent_sha256",
            "client_files",
            "previous_audit_sha256",
            "previous_audit_binding_sha256",
            "previous_batch_audit_sha256",
            "previous_batch_audit_binding_sha256",
        ] {
            need(
                old["material"][key] == current["material"][key],
                "S30_PROTECTED_IMMUTABLE_SIGNED_MATERIAL",
            )?;
        }
        let old_frames = old["material"]["frame_sha256"]
            .as_array()
            .ok_or("S30_PROTECTED_OLD_FRAMES")?;
        let frames = current["material"]["frame_sha256"]
            .as_array()
            .ok_or("S30_PROTECTED_CURRENT_FRAMES")?;
        need(
            old_frames.len() == 4
                && frames.len() == 4
                && frames.iter().all(Value::is_string)
                && old_frames
                    .iter()
                    .zip(frames)
                    .all(|(old, current)| old.is_null() || old == current),
            "S30_PROTECTED_ALL_RETAINED_FRAMES",
        )?;
        let mut pointers = Vec::new();
        for name in [
            "signed-outbox-audit.json",
            "signed-outbox-batch-audit.json",
            "signed-outbox-transport-audit.json",
        ] {
            pointers.push(hex::encode(Sha256::digest(
                read_private(&self.root.join("controller").join(name), 65536)?.as_slice(),
            )));
        }
        Ok(
            json!({"external_audit_result_sha256":hex::encode(Sha256::digest(external_raw.as_slice())),
            "previous_resume_intent_sha256":sixth_sha,"external_retained_intent_sha256":chain,
            "prior_audit_binding_sha256":pointers,"proof_jobs_authorized":0,"seal_jobs_authorized":0}),
        )
    }
    fn s30_exposure_binding(
        &self,
        current: &Value,
        audit_path: &Path,
        audit_raw: &[u8],
    ) -> Check<Value> {
        let old_result = read_json(
            &self
                .root
                .join("captures/audit-after-protection-0003/audit-result.json"),
        )?;
        let old_path = PathBuf::from(
            old_result["audit"]
                .as_str()
                .ok_or("S30_EXPOSURE_OLD_AUDIT")?,
        );
        need(
            old_path.parent() == Some(self.root.as_path()),
            "S30_EXPOSURE_OLD_AUDIT_PATH",
        )?;
        check_signed_audit_leaf(
            old_path
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("S30_EXPOSURE_OLD_AUDIT_PATH")?,
        )?;
        let old_raw = read_private(&old_path, 65536)?;
        let protected = self.s30_protected_binding(current, &old_path, &old_raw)?;
        let seventh_raw = read_private(
            &self
                .root
                .join("sender-1-signed-protected-resume-intent.json"),
            65536,
        )?;
        let seventh: Value = check(
            serde_json::from_slice(&seventh_raw),
            "S30_EXPOSURE_SEVENTH_INTENT",
        )?;
        let old: Value = check(serde_json::from_slice(&old_raw), "S30_EXPOSURE_OLD_AUDIT")?;
        need(
            seventh["schema"] == "cec-pndr-s30-signed-operator-resume-intent-v1"
                && seventh["scope"] == "ONE_EXACT_RETAINED_FULLY_PROTECTED_CONFIRM"
                && seventh["command"] == current["material"]["command"]
                && seventh["native_command"] == current["material"]["native_command"]
                && seventh["confirm_calls_authorized"] == 1
                && seventh["proof_jobs_authorized"] == 0
                && seventh["seal_jobs_authorized"] == 0
                && seventh["release_authority"] == "NONE"
                && seventh["previous_resume_intent_sha256"]
                    == protected["previous_resume_intent_sha256"]
                && seventh["signed_audit"]["audit_sha256"]
                    == hex::encode(Sha256::digest(old_raw.as_slice()))
                && seventh["signed_audit"]["material"] == old["material"]
                && seventh["signed_audit"]["protected_after_sixth"] == protected,
            "S30_EXPOSURE_EXACT_SEVENTH_INTENT",
        )?;
        let raw = read_private(
            &self
                .root
                .join("captures/observe-postescape-0001/postescape-observation.json"),
            4 * 1024 * 1024,
        )?;
        let observed: Value = check(
            serde_json::from_slice(&raw),
            "S30_EXPOSURE_NATIVE_OBSERVATION",
        )?;
        let fresh: Value = check(
            serde_json::from_slice(audit_raw),
            "S30_EXPOSURE_FRESH_AUDIT",
        )?;
        let mut chain = protected["external_retained_intent_sha256"]
            .as_array()
            .ok_or("S30_EXPOSURE_INTENT_CHAIN")?
            .clone();
        let seventh_sha = hex::encode(Sha256::digest(seventh_raw.as_slice()));
        chain.push(json!(seventh_sha));
        need(
            observed["schema"] == "cec-pndr-s30-postescape-observation-v1"
                && observed["status"] == "PASS"
                && observed["wallet_audit"]
                    == audit_path.to_str().ok_or("S30_EXPOSURE_AUDIT_PATH")?
                && observed["wallet_audit_sha256"] == hex::encode(Sha256::digest(audit_raw))
                && observed["external_retained_intent_sha256"] == json!(chain)
                && observed["candidate_bytes_sha256"] == current["material"]["native_bytes_sha256"]
                && observed["candidate_result"] == "ABSENT_AT_AUTHENTICATED_PREFIX"
                && observed["authenticated_escape_observation"]
                    == "AUTHENTICATED_POSSIBLE_EXACT_ANCESTOR"
                && observed["authenticated_escape_decisions"]
                    .as_u64()
                    .is_some_and(|n| n > 0)
                && observed["financial_actions_authorized"] == 0
                && observed["confirm_calls"] == 0
                && observed["release_authority"] == "NONE"
                && observed["unknown_status_is_noninclusion_certificate"] == false
                && observed["latest_or_global_absence_claim"] == false
                && observed["signing_height_advanced_during_cleanup"] == false
                && observed["final_signing_height_above_audited_prefix"] == false
                && fresh["audit_mode"] == "POST_SEVENTH_ESCAPE_OBSERVATION_ONLY"
                && fresh["exposure_observation"] == "AUTHENTICATED_POSSIBLE_EXACT_ANCESTOR"
                && fresh["authenticated_escape_decisions"]
                    == observed["authenticated_escape_decisions"],
            "S30_EXPOSURE_GENUINE_POSITIVE_AND_NATIVE_OBSERVATION",
        )?;
        let through = observed["verified_through"]
            .as_u64()
            .ok_or("S30_EXPOSURE_VERIFIED_HEIGHT")?;
        need(
            through == 106 && through <= cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,
            "S30_EXPOSURE_EXACT_OBSERVED_PREFIX",
        )?;
        let outputs = observed["verifier_outputs"]
            .as_array()
            .ok_or("S30_EXPOSURE_VERIFIER_OUTPUTS")?;
        need(outputs.len() == 4, "S30_EXPOSURE_FOUR_VERIFIER_OUTPUTS")?;
        let mut verifiers = Vec::new();
        for (index, row) in outputs.iter().enumerate() {
            let path = PathBuf::from(row["stdout"].as_str().ok_or("S30_EXPOSURE_VERIFIER_PATH")?);
            need(
                path == self.root.join(format!(
                    "captures/observe-postescape-0001/postescape-replay-{index}/stdout"
                )),
                "S30_EXPOSURE_EXACT_VERIFIER_PATH",
            )?;
            let bytes = read_private(&path, 64 * 1024 * 1024)?;
            let digest = hex::encode(Sha256::digest(bytes.as_slice()));
            let value: Value = check(serde_json::from_slice(&bytes), "S30_EXPOSURE_VERIFIER_JSON")?;
            need(
                row["sha256"] == digest
                    && value["schema"] == "cec-authenticated-prefix-v1"
                    && value["summary"]["height"] == through
                    && value["accepted_ordinary_tx_ids"]
                        == observed["canonical"]["accepted_ordinary_tx_ids"]
                    && value["accepted_ordinary_tx_ids"]
                        .as_array()
                        .is_some_and(|ids| !ids.contains(&current["material"]["transaction"])),
                "S30_EXPOSURE_AUTHENTICATED_PREFIX_BINDING",
            )?;
            verifiers.push(digest);
        }
        Ok(
            json!({"postescape_observation_sha256":hex::encode(Sha256::digest(raw.as_slice())),
            "previous_resume_intent_sha256":seventh_sha,"external_retained_intent_sha256":chain,
            "authenticated_native_prefix":through,"verifier_output_sha256":verifiers,
            "positive_exposure_is_release_authority":false,"absence_is_release_authority":false,
            "ordinary_fresh_protection_escape_and_write_guards_required":true}),
        )
    }
    /// Observation only. Historical ESCAPE is possible exposure, not current
    /// release authority or native inclusion; original wallet prefix stays put.
    fn s30_postescape_audit(&self) -> Check<Value> {
        let (mut audit, operation) = self.s30_signed_audit()?;
        let config = self.s30_config(1, SETUP_HEIGHT)?;
        let services = self.services(&config)?;
        let mut owner = self.s30_open(&config)?;
        let selected = owner.view.selection_hash();
        let generation = owner.wallet.store.generation();
        need(
            audit["selected_head"] == hex::encode(selected)
                && audit["private_generation"] == generation
                && audit["verified_height"] == owner.view.height(),
            "S30_POSTESCAPE_SAME_AUTHENTICATED_SELECTION",
        )?;
        let authority = check(services.connect(), "S30_POSTESCAPE_AUTHORITY")?;
        let exposure = check(
            services
                .retained_exposure(&mut owner.wallet, &operation, &authority)
                .inspect_err(|class| eprintln!("S30_POSTESCAPE_EXPOSURE class={class}")),
            "S30_POSTESCAPE_EXPOSURE",
        )?;
        let (classification, decisions) = match exposure {
            crate::wallet_store::pndr_send_store::ExposureObservation::Unknown => ("UNKNOWN", 0),
            crate::wallet_store::pndr_send_store::ExposureObservation::AuthenticatedPossible {
                decisions,
            } => {
                need(decisions > 0, "S30_POSTESCAPE_POSITIVE_DECISION_COUNT")?;
                ("AUTHENTICATED_POSSIBLE_EXACT_ANCESTOR", decisions)
            }
        };
        check(
            owner.wallet.store.check_joint_selection(selected),
            "S30_POSTESCAPE_SELECTION_UNCHANGED",
        )?;
        need(
            owner.wallet.store.generation() == generation,
            "S30_POSTESCAPE_GENERATION_UNCHANGED",
        )?;
        audit["audit_mode"] = json!("POST_SEVENTH_ESCAPE_OBSERVATION_ONLY");
        audit["exposure_observation"] = json!(classification);
        audit["authenticated_escape_decisions"] = json!(decisions);
        audit["empty_lookup_is_negative_certificate"] = json!(false);
        audit["metadata_or_anti_rewind_markers_may_advance"] = json!(true);
        audit["financial_actions_authorized"] = json!(0);
        Ok(audit)
    }
    fn s30_send(&self, n: usize, target: u64) -> Check {
        let started = Instant::now();
        let config = self.s30_config(n, target)?;
        let retained_path = self.root.join(format!("operation-{n}.json"));
        let existing = if retained_path.exists() {
            Some(read_json(&retained_path)?)
        } else {
            None
        };
        let (
            second_signed,
            second_prepare_repair,
            second_evidence_repair,
            second_publication_resume,
        ) = match std::env::var("CEC_PNDR_S30_RESUME_SECOND_SIGNED") {
            Ok(value) if value == "1" => (true, false, false, false),
            Ok(value) if value == "retained-prepare-1" => (true, true, false, false),
            Ok(value) if value == "retained-evidence-1" => (true, true, true, false),
            Ok(value) if value == "retained-publication-1" => (true, false, false, true),
            Err(std::env::VarError::NotPresent) => (false, false, false, false),
            _ => return Err("S30_SECOND_RESUME_ENVIRONMENT"),
        };
        need(
            !second_signed || (self.root == Path::new(S30_ROOT) && n == 2 && existing.is_some()),
            "S30_SECOND_RESUME_SCOPE",
        )?;
        let accepted_preproof = match std::env::var("CEC_PNDR_S30_RESUME_ACCEPTED_PREPROOF") {
            Ok(value) if value == "1" => Some(0u8),
            Ok(value) if value == "read-fix-1" => Some(1u8),
            Ok(value) if value == "unsigned-reservation-1" => Some(2u8),
            Err(std::env::VarError::NotPresent) => None,
            _ => return Err("S30_ACCEPTED_PREPROOF_GATE"),
        };
        let signed_resume = match std::env::var("CEC_PNDR_S30_RESUME_SIGNED") {
            Ok(value) if value == "1" => true,
            Err(std::env::VarError::NotPresent) => false,
            _ => return Err("S30_SIGNED_RESUME_ENVIRONMENT"),
        };
        need(
            !signed_resume
                || (self.root == Path::new(S30_ROOT)
                    && n == 1
                    && existing.is_some()
                    && accepted_preproof.is_none()),
            "S30_SIGNED_RESUME_SCOPE",
        )?;
        let signed_batch = signed_batch_fix()?;
        let signed_transport = signed_transport_fix()?;
        need(
            !signed_transport || signed_batch,
            "S30_SIGNED_TRANSPORT_CONTINUATION_SCOPE",
        )?;
        need(
            !signed_batch || signed_resume,
            "S30_SIGNED_BATCH_CONTINUATION_SCOPE",
        )?;
        let (fully_protected, after_exposure) = match std::env::var("CEC_PNDR_S30_RESUME_PROTECTED")
        {
            Ok(value) if value == "1" => (true, false),
            Ok(value) if value == "after-exposure-1" => (true, true),
            Err(std::env::VarError::NotPresent) => (false, false),
            _ => return Err("S30_PROTECTED_ENVIRONMENT"),
        };
        need(
            !fully_protected || (signed_resume && signed_batch && signed_transport),
            "S30_PROTECTED_EXACT_SIGNED_SCOPE",
        )?;
        let mut signed_binding = None;
        let mut previous_second_intent = None;
        let mut previous_second_prepare_intent = None;
        let mut original_client = Vec::new();
        let mut unsigned_binding = None;
        let resumed_operation = if signed_resume {
            let (current, operation) = self.s30_signed_audit()?;
            let audit_path = self.root.join(signed_audit_leaf()?);
            let raw = read_private(&audit_path, 65536)?;
            let baseline: Value = check(serde_json::from_slice(&raw), "S30_SIGNED_AUDIT_BASELINE")?;
            need(
                baseline["schema"] == "cec-pndr-s30-signed-audit-v1"
                    && baseline["status"] == "PASS"
                    && baseline["release_authority"] == "NONE"
                    && baseline["selected_head"] == current["selected_head"]
                    && baseline["private_generation"] == current["private_generation"]
                    && baseline["verified_height"] == current["verified_height"]
                    && baseline["material"] == current["material"],
                "S30_SIGNED_AUDIT_MATERIAL_UNCHANGED",
            )?;
            let mut binding = json!({"audit_sha256":hex::encode(Sha256::digest(raw.as_slice())), "material":current["material"]});
            if fully_protected {
                let leaf = if after_exposure {
                    "sender-1-signed-postescape-resume-intent.json"
                } else {
                    "sender-1-signed-protected-resume-intent.json"
                };
                need(
                    matches!(std::fs::symlink_metadata(self.root.join(leaf)),Err(error) if error.kind()==std::io::ErrorKind::NotFound),
                    "S30_PROTECTED_INTENT_UNCONSUMED",
                )?;
                if after_exposure {
                    binding["after_seventh_exposure"] =
                        self.s30_exposure_binding(&current, &audit_path, &raw)?;
                } else {
                    binding["protected_after_sixth"] =
                        self.s30_protected_binding(&current, &audit_path, &raw)?;
                }
            }
            signed_binding = Some(binding);
            for name in [
                "context.json".to_owned(),
                format!("{}.request.json", hex::encode(operation.command)),
                format!("{}.receipt.json", hex::encode(operation.command)),
                format!("{}.delivery.lock", hex::encode(operation.command)),
            ] {
                let path = self.root.join("c1").join(name);
                original_client.push((
                    path.clone(),
                    <[u8; 32]>::from(Sha256::digest(read_private(&path, 128 * 1024)?.as_slice())),
                ));
            }
            Some(operation)
        } else if second_publication_resume {
            need(
                accepted_preproof.is_none()
                    && !fully_protected
                    && !signed_batch
                    && !signed_transport,
                "S30_SECOND_PUBLICATION_RESUME_ONLY",
            )?;
            let raw = read_private(&self.root.join("second-publication-reconciled.json"), 65536)?;
            let saved: Value = check(serde_json::from_slice(&raw), "S30_SECOND_RECONCILED_AUDIT")?;
            let (current, operation) = self.s30_second_publication_audit()?;
            need(
                saved == current
                    && current["material"]["initial_protection_observed"] == true
                    && !self
                        .root
                        .join("sender-2-reconciled-publication-resume-intent.json")
                        .exists(),
                "S30_SECOND_RECONCILED_CURRENT_PUBLICATION_AND_INITIAL_PROTECTION",
            )?;
            signed_binding = Some(
                json!({"material":current["material"],"reconciled_audit":current,
                "reconciled_audit_sha256":hex::encode(Sha256::digest(raw.as_slice()))}),
            );
            for leaf in [
                "sender-2-current-owner-resume-intent.json",
                "sender-2-retained-prepare-resume-intent.json",
                "sender-2-retained-evidence-resume-intent.json",
            ] {
                let path = self.root.join(leaf);
                original_client.push((
                    path.clone(),
                    Sha256::digest(read_private(&path, 65536)?.as_slice()).into(),
                ));
            }
            for leaf in [
                "context.json".to_owned(),
                format!("{}.request.json", hex::encode(operation.command)),
                format!("{}.receipt.json", hex::encode(operation.command)),
                format!("{}.delivery.lock", hex::encode(operation.command)),
            ] {
                let path = self.root.join("c2").join(leaf);
                original_client.push((
                    path.clone(),
                    Sha256::digest(read_private(&path, 128 * 1024)?.as_slice()).into(),
                ));
            }
            Some(operation)
        } else if second_signed {
            need(
                accepted_preproof.is_none() && !fully_protected,
                "S30_SECOND_ONLY_SIGNED_MODE",
            )?;
            let mut owner = self.s30_open(&config)?;
            let (material, operation) = self.s30_second_signed_material(&mut owner, &config)?;
            let name = std::env::var("CEC_PNDR_S30_HANDOFF_REPORT")
                .map_err(|_| "S30_SECOND_HANDOFF_REPORT")?;
            need(
                name.starts_with("current-handoff-")
                    && name.ends_with("-complete.json")
                    && name.len() < 100
                    && !name.contains('/')
                    && !name.contains(".."),
                "S30_SECOND_HANDOFF_REPORT",
            )?;
            let raw = read_private(&self.root.join(name), 65536)?;
            let report: Value = check(serde_json::from_slice(&raw), "S30_SECOND_HANDOFF_REPORT")?;
            need(
                report["schema"] == "cec-pndr-s30-held-handoff-complete-v1"
                    && report["status"] == "PASS"
                    && report["material"] == material
                    && report["bob_writer_generation"] == 3
                    && report["carol_writer_generation"] == 3
                    && (second_prepare_repair
                        || !self
                            .root
                            .join("sender-2-current-owner-resume-intent.json")
                            .exists())
                    && (second_evidence_repair
                        || !self
                            .root
                            .join("sender-2-retained-prepare-resume-intent.json")
                            .exists())
                    && !self
                        .root
                        .join("sender-2-retained-evidence-resume-intent.json")
                        .exists()
                    && !self
                        .root
                        .join("sender-2-reconciled-publication-resume-intent.json")
                        .exists(),
                "S30_SECOND_AUTHENTICATED_HANDOFF_MATERIAL",
            )?;
            signed_binding = Some(
                json!({"material":material,"handoff_sha256":hex::encode(Sha256::digest(raw.as_slice()))}),
            );
            if second_prepare_repair {
                let path = self.root.join("sender-2-current-owner-resume-intent.json");
                let prior = read_private(&path, 65536)?;
                let digest: [u8; 32] = Sha256::digest(prior.as_slice()).into();
                previous_second_intent = Some((
                    check(
                        serde_json::from_slice::<Value>(&prior),
                        "S30_PRIOR_SECOND_INTENT",
                    )?,
                    digest,
                ));
                original_client.push((path, digest));
            }
            if second_evidence_repair {
                let path = self
                    .root
                    .join("sender-2-retained-prepare-resume-intent.json");
                let prior = read_private(&path, 65536)?;
                let digest: [u8; 32] = Sha256::digest(prior.as_slice()).into();
                previous_second_prepare_intent = Some((
                    check(
                        serde_json::from_slice::<Value>(&prior),
                        "S30_PRIOR_SECOND_PREPARE_INTENT",
                    )?,
                    digest,
                ));
                original_client.push((path, digest));
            }
            for name in [
                "context.json".to_owned(),
                format!("{}.request.json", hex::encode(operation.command)),
                format!("{}.receipt.json", hex::encode(operation.command)),
                format!("{}.delivery.lock", hex::encode(operation.command)),
            ] {
                let path = self.root.join("c2").join(name);
                original_client.push((
                    path.clone(),
                    <[u8; 32]>::from(Sha256::digest(read_private(&path, 128 * 1024)?.as_slice())),
                ));
            }
            Some(operation)
        } else if accepted_preproof.is_some() {
            need(
                self.root == Path::new(S30_ROOT) && n == 1 && existing.is_some(),
                "S30_EXACT_ACCEPTED_PREPROOF_SCOPE",
            )?;
            let saved = existing.as_ref().ok_or("S30_RETAINED_OPERATION")?;
            let command = saved["command"].as_str().ok_or("S30_RETAINED_COMMAND")?;
            let command_bytes: [u8; 16] = check(hex::decode(command), "S30_RETAINED_COMMAND")?
                .try_into()
                .map_err(|_| "S30_RETAINED_COMMAND")?;
            let quote: api::Quote = check(
                serde_json::from_value(saved["quote"].clone()),
                "S30_RETAINED_QUOTE",
            )?;
            let mut owner = self.s30_open(&config)?;
            let operations = check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S30_ACCEPTED_PREPROOF_OPERATIONS",
            )?;
            need(
                operations.len() == 1
                    && operations[0].command == command_bytes
                    && operations[0].quote == quote,
                "S30_EXACT_AUTHENTICATED_ACCEPTED_OPERATION",
            )?;
            let operation = operations[0].clone();
            let (notes, locks) = check(
                owner.wallet.store.inspection_notes_and_locks(),
                "S30_ACCEPTED_PREPROOF_LOCKS",
            )?;
            need(
                notes.len() == 1
                    && notes[0].value == self.amount(0)?
                    && read_json(&self.root.join("baseline.json"))?["initial_input"]
                        == hex::encode(notes[0].nullifier)
                    && check(
                        owner.view.spend(&notes[0].nullifier),
                        "S30_ACCEPTED_PREPROOF_UNSPENT",
                    )?
                    .is_none()
                    && check(
                        owner.wallet.store.pndr_outbox(&operation.native_command),
                        "S30_ACCEPTED_PREPROOF_OUTBOX",
                    )?
                    .is_none()
                    && !check(
                        owner
                            .wallet
                            .pndr_owner_proof_dispatched(operation.native_command),
                        "S30_ACCEPTED_PREPROOF_DISPATCH",
                    )?,
                "S30_EXACT_ACCEPTED_WITHOUT_PROOF_OR_OUTBOX",
            )?;
            let send_request = check(
                owner
                    .wallet
                    .store
                    .pndr_send_request(&operation.native_command),
                "S30_ACCEPTED_PREPROOF_SEND_REQUEST",
            )?;
            if accepted_preproof == Some(2) {
                let request = send_request.ok_or("S30_UNSIGNED_RESERVATION_REQUEST")?;
                let reservation = check(
                    owner.wallet.store.intent_data(&operation.native_command),
                    "S30_UNSIGNED_RESERVATION",
                )?;
                need(
                    locks.len() == 1
                        && locks[0].0 == notes[0].nullifier
                        && locks[0].1.original == operation.native_command
                        && locks[0].1.current_child.is_none()
                        && reservation.id == operation.native_command
                        && reservation.original.is_none()
                        && reservation.inputs == vec![notes[0].nullifier]
                        && reservation.amount == quote.amount
                        && request.amount == quote.amount
                        && quote.amount == self.amount(1)?
                        && request.fee == quote.fee
                        && quote.fee == self.a.f.genesis.ledger().descriptor().fee()
                        && reservation
                            .change
                            .checked_add(reservation.amount)
                            .and_then(|v| v.checked_add(request.fee))
                            == Some(notes[0].value)
                        && reservation.change == 199
                        && request.command == operation.native_command
                        && request.local_command != [0; 16]
                        && request.memo == quote.memo.as_bytes()
                        && matches!(
                            check(
                                owner.wallet.store.intent_state(&operation.native_command),
                                "S30_UNSIGNED_RESERVATION_STATE"
                            )?,
                            Some(crate::wallet_store::IntentState::Prepared)
                        ),
                    "S30_EXACT_ORIGINAL_UNSIGNED_REQUEST_RESERVATION_AND_INPUT_LOCK",
                )?;
                unsigned_binding = Some(json!({
                    "retained_send_request_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&request), "S30_UNSIGNED_REQUEST_ENCODING")?)),
                    "retained_reservation_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&reservation), "S30_UNSIGNED_RESERVATION_ENCODING")?)),
                    "retained_checked_at":request.checked_at}));
            } else {
                need(
                    locks.is_empty() && send_request.is_none(),
                    "S30_EXACT_ACCEPTED_BEFORE_RESERVATION_OR_PROOF",
                )?;
            }
            for name in [
                "context.json".to_owned(),
                format!("{command}.request.json"),
                format!("{command}.receipt.json"),
                format!("{command}.delivery.lock"),
            ] {
                let path = self.root.join("c1").join(name);
                let digest: [u8; 32] =
                    Sha256::digest(read_private(&path, 128 * 1024)?.as_slice()).into();
                original_client.push((path, digest));
            }
            Some(operation)
        } else {
            None
        };
        let end = self.observation_deadline(6900)?;
        let mut contacts = Vec::new();
        let mut recipient = String::new();
        if existing.is_none() {
            // Inspect the authenticated selected wallet before starting its sole
            // actor. A completed verification must be observed, never repeated
            // with a newer time floor merely because its reply was lost.
            let mut owner = self.s30_open(&config)?;
            for (contact_owner, role) in [(n, 1), (n, 2), (n + 1, 1)] {
                let bytes = read_private(
                    &self.root.join(format!(
                        "contacts/{}-{contact_owner}.bundle",
                        if role == 1 { "receive" } else { "change" }
                    )),
                    16384,
                )?;
                need(
                    bytes.starts_with(b"PNDRS08B\x01") && bytes.len() > 43,
                    "S30_CONTACT_BUNDLE",
                )?;
                let root: [u8; 32] = bytes[11..43].try_into().map_err(|_| "S30_CONTACT_ROOT")?;
                let root_hex = hex::encode(root);
                if contact_owner == n + 1 {
                    recipient = root_hex.clone();
                }
                let trusted = check(
                    owner.wallet.store.pndr_workflow_contact(&root),
                    "S30_CONTACT_TRUST",
                )?;
                let history = check(
                    owner.wallet.store.pndr_contact(&root),
                    "S30_CONTACT_HISTORY",
                )?;
                let verified = if let Some(trusted) = trusted {
                    let history = history.ok_or("S30_CONTACT_HISTORY")?;
                    need(
                        trusted.root == root
                            && trusted.label == "enrolled local contact"
                            && history.conflict.is_none()
                            && history.history.len() == 1
                            && history.history[0].as_slice() == bytes.as_slice(),
                        "S30_RETAINED_CONTACT_CHANGED",
                    )?;
                    true
                } else {
                    if let Some(history) = history {
                        // Ordinary reopen already reconciled the exact pending
                        // history publication. VerifyContact can finish only
                        // its missing explicit trust label after fresh checks.
                        need(
                            history.conflict.is_none()
                                && history.history.len() == 1
                                && history.history[0].as_slice() == bytes.as_slice(),
                            "S30_RETAINED_CONTACT_CHANGED",
                        )?;
                    }
                    false
                };
                contacts.push((root_hex, bytes, verified));
            }
            // All authenticated disk handles close before actor startup.
        }
        eprintln!(
            "S30_SEND_STAGE stage=RETAINED_CONTACTS_CHECKED elapsed_ms={}",
            started.elapsed().as_millis()
        );
        let label = format!("sender-{n}");
        let action = self.actor(n, config.clone(), &label, |client, actor| {
            for (root_hex, bytes, verified) in &contacts {
                // The selected wallet already authenticated exact history and
                // explicit trust. Quote/Confirm recheck current policy below.
                if *verified {
                    continue;
                }
                let mut observed = None;
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "S30_CONTACT_DEADLINE",
                )?;
                match client.contact_payment(Command::VerifyContact {
                    root_hex: root_hex.clone(),
                    label: "enrolled local contact".into(),
                    history_b64: vec![cec_api::encode(bytes)],
                }) {
                    Ok(response) => observed = Some(response),
                    Err(error) => transient_observation_error(error)?,
                }
                // Only this read may be repeated after an uncertain verification
                // reply. The normal Contact API authenticates selected policy.
                loop {
                    need(
                        !actor.is_finished() && Instant::now() < end,
                        "S30_CONTACT_DEADLINE",
                    )?;
                    let response = match observed.take() {
                        Some(response) => Ok(response),
                        None => client.contact_payment(Command::Contact {
                            root_hex: root_hex.clone(),
                        }),
                    };
                    match response {
                        Ok(Response::Contact { contact }) => {
                            need(
                                contact.root_hex == *root_hex
                                    && contact.label == "enrolled local contact",
                                "S30_CONTACT_VERIFIED",
                            )?;
                            break;
                        }
                        Ok(_) => return Err("S30_CONTACT_RESPONSE"),
                        Err(error) => transient_observation_error(error)?,
                    }
                    std::thread::sleep(
                        Duration::from_millis(250)
                            .min(end.saturating_duration_since(Instant::now())),
                    );
                }
            }
            eprintln!(
                "S30_SEND_STAGE stage=CONTACTS_OBSERVED elapsed_ms={}",
                started.elapsed().as_millis()
            );
            let quote = if let Some(existing) = &existing {
                check(
                    serde_json::from_value::<api::Quote>(existing["quote"].clone()),
                    "S30_RETAINED_QUOTE",
                )?
            } else {
                let request = Command::Quote {
                    root_hex: recipient,
                    amount: self.amount(n)?,
                    memo: "original-kit local payment".into(),
                    request_id: None,
                };
                loop {
                    need(
                        !actor.is_finished() && Instant::now() < end,
                        "S30_QUOTE_DEADLINE",
                    )?;
                    match client.contact_payment(request.clone()) {
                        Ok(response) => {
                            need(response.valid_for(&request), "S30_QUOTE_RESPONSE")?;
                            let Response::Quote { quote } = response else {
                                return Err("S30_QUOTE_RESPONSE");
                            };
                            if quote.valid_until > self.now()? {
                                need(Instant::now() < end, "S30_QUOTE_DEADLINE")?;
                                break quote;
                            }
                        }
                        Err(error) => transient_observation_error(error)?,
                    }
                    std::thread::sleep(
                        Duration::from_millis(250)
                            .min(end.saturating_duration_since(Instant::now())),
                    );
                }
            };
            eprintln!(
                "S30_SEND_STAGE stage=QUOTE_OBSERVED elapsed_ms={}",
                started.elapsed().as_millis()
            );
            need(
                quote.amount == self.amount(n)?
                    && quote.fee == self.a.f.genesis.ledger().descriptor().fee(),
                "S30_QUOTE_ACCOUNTING",
            )?;
            let command = if let Some(existing) = &existing {
                existing["command"]
                    .as_str()
                    .ok_or("S30_RETAINED_COMMAND")?
                    .to_owned()
            } else {
                check(client.new_contact_command_id(), "S30_COMMAND")?
            };
            let (retained, exact_confirm) = if existing.is_some() {
                let (retained, request) = exact_retained_confirmation(client, &command, &quote)?;
                (retained, Some(request))
            } else {
                (
                    check(
                        client.retain_contact_confirmation(command.clone(), quote.clone()),
                        "S30_RETAIN_INTENT",
                    )?,
                    None,
                )
            };
            if existing.is_none() {
                save(&retained_path, &json!({"command":command,"quote":quote}))?;
            }
            let response = if let Some(operation) = &resumed_operation {
                // Explicit continuation of this authenticated exact retained
                // operation. The original attempted receipt stays intact.
                let original_intent = json!({
                    "schema":"cec-pndr-s30-accepted-preproof-resume-intent-v1",
                    "scope":"ONE_EXACT_ACCEPTED_UNSIGNED_CONFIRM",
                    "command":command,"native_command":hex::encode(operation.native_command),
                    "retained_request_sha256":retained.request_sha256_hex(),
                    "confirm_calls_authorized":1,"release_authority":"NONE"});
                let (intent_name, intent) = if second_publication_resume {
                    ("sender-2-reconciled-publication-resume-intent.json",json!({
                        "schema":"cec-pndr-s30-second-publication-resume-intent-v1",
                        "scope":"ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_AUTHENTICATED_INITIAL_PROTECTION",
                        "command":command,"native_command":hex::encode(operation.native_command),
                        "retained_request_sha256":retained.request_sha256_hex(),
                        "signed_material":signed_binding.clone().ok_or("S30_SECOND_RESUME_BINDING")?,
                        "confirm_calls_authorized":1,"proof_jobs_authorized":0,"seal_jobs_authorized":0,"release_authority":"NONE"}))
                } else if second_signed {
                    let mut intent = json!({"schema":"cec-pndr-s30-second-signed-resume-intent-v1",
                        "scope":"ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_CURRENT_OWNER_HANDOFF","command":command,
                        "native_command":hex::encode(operation.native_command),"retained_request_sha256":retained.request_sha256_hex(),
                        "signed_material":signed_binding.clone().ok_or("S30_SECOND_RESUME_BINDING")?,"confirm_calls_authorized":1,
                        "proof_jobs_authorized":0,"seal_jobs_authorized":0,"release_authority":"NONE"});
                    if second_prepare_repair {
                        let (prior, digest) = previous_second_intent.as_ref().ok_or("S30_PRIOR_SECOND_INTENT")?;
                        need(prior == &intent, "S30_EXACT_PREVIOUS_SECOND_CONFIRM_INTENT")?;
                        intent["scope"] = json!("ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_PREPARE_REPAIR");
                        intent["previous_resume_intent_sha256"] = json!(hex::encode(digest));
                        if second_evidence_repair {
                            let (prior, digest) = previous_second_prepare_intent.as_ref().ok_or("S30_PRIOR_SECOND_PREPARE_INTENT")?;
                            need(prior == &intent, "S30_EXACT_PREVIOUS_SECOND_PREPARE_INTENT")?;
                            intent["scope"] = json!("ONE_EXACT_RETAINED_SECOND_CONFIRM_AFTER_EVIDENCE_REPAIR");
                            intent["previous_prepare_intent_sha256"] = json!(hex::encode(digest));
                            ("sender-2-retained-evidence-resume-intent.json", intent)
                        } else {
                            ("sender-2-retained-prepare-resume-intent.json", intent)
                        }
                    } else {
                        ("sender-2-current-owner-resume-intent.json", intent)
                    }
                } else if signed_resume {
                    let binding = signed_binding.clone().ok_or("S30_SIGNED_RESUME_BINDING")?;
                    let mut intent = json!({
                        "schema":"cec-pndr-s30-signed-operator-resume-intent-v1",
                        "scope":"ONE_EXACT_RETAINED_SIGNED_CONFIRM",
                        "command":command,"native_command":hex::encode(operation.native_command),
                        "retained_request_sha256":retained.request_sha256_hex(),
                        "signed_audit":binding,"confirm_calls_authorized":1,
                        "proof_jobs_authorized":0,"retained_frames_must_remain_exact":true,"release_authority":"NONE"});
                    if after_exposure {
                        intent["scope"]=json!("ONE_EXACT_RETAINED_SIGNED_CONFIRM_AFTER_AUTHENTICATED_EXPOSURE");
                        intent["previous_resume_intent_sha256"]=intent["signed_audit"]["after_seventh_exposure"]["previous_resume_intent_sha256"].clone();
                        intent["seal_jobs_authorized"]=json!(0);
                        ("sender-1-signed-postescape-resume-intent.json",intent)
                    } else if fully_protected {
                        intent["scope"] = json!("ONE_EXACT_RETAINED_FULLY_PROTECTED_CONFIRM");
                        intent["previous_resume_intent_sha256"] = intent["signed_audit"]["protected_after_sixth"]["previous_resume_intent_sha256"].clone();
                        intent["seal_jobs_authorized"] = json!(0);
                        ("sender-1-signed-protected-resume-intent.json", intent)
                    } else if signed_transport {
                        intent["scope"] = json!("ONE_EXACT_RETAINED_SIGNED_CONFIRM_AFTER_TRANSPORT_FIX");
                        intent["previous_resume_intent_sha256"] = intent["signed_audit"]["material"]["prior_resume_intent_sha256"][4].clone();
                        ("sender-1-signed-transport-resume-intent.json", intent)
                    } else if signed_batch {
                        intent["scope"] = json!("ONE_EXACT_RETAINED_SIGNED_CONFIRM_AFTER_BATCH_FIX");
                        intent["previous_resume_intent_sha256"] = intent["signed_audit"]["material"]["prior_resume_intent_sha256"][3].clone();
                        ("sender-1-signed-batch-resume-intent.json", intent)
                    } else {
                        ("sender-1-signed-outbox-resume-intent.json", intent)
                    }
                } else if accepted_preproof.is_some_and(|mode| mode >= 1) {
                    let prior = read_private(
                        &self
                            .root
                            .join("sender-1-accepted-preproof-resume-intent.json"),
                        65536,
                    )?;
                    need(
                        check(
                            serde_json::from_slice::<Value>(&prior),
                            "S30_ORIGINAL_RESUME_INTENT",
                        )? == original_intent,
                        "S30_UNCHANGED_ORIGINAL_EXPLICIT_RESUME_INTENT",
                    )?;
                    let first_hash = hex::encode(Sha256::digest(prior.as_slice()));
                    let mut intent = original_intent;
                    intent["scope"] = json!("ONE_EXACT_ACCEPTED_UNSIGNED_CONFIRM_AFTER_READ_FIX");
                    intent["previous_resume_intent_sha256"] = json!(first_hash);
                    if accepted_preproof == Some(2) {
                        let second = read_private(
                            &self
                                .root
                                .join("sender-1-read-fix-preproof-resume-intent.json"),
                            65536,
                        )?;
                        need(
                            check(
                                serde_json::from_slice::<Value>(&second),
                                "S30_READ_FIX_RESUME_INTENT",
                            )? == intent,
                            "S30_UNCHANGED_SECOND_EXPLICIT_RESUME_INTENT",
                        )?;
                        intent["scope"] = json!("ONE_EXACT_RETAINED_UNSIGNED_RESERVATION_CONFIRM");
                        intent["original_resume_intent_sha256"] = json!(first_hash);
                        intent["previous_resume_intent_sha256"] =
                            json!(hex::encode(Sha256::digest(second.as_slice())));
                        intent["unsigned_reservation"] = unsigned_binding
                            .clone()
                            .ok_or("S30_AUTHENTICATED_UNSIGNED_BINDING")?;
                        ("sender-1-unsigned-reservation-resume-intent.json", intent)
                    } else {
                        ("sender-1-read-fix-preproof-resume-intent.json", intent)
                    }
                } else {
                    (
                        "sender-1-accepted-preproof-resume-intent.json",
                        original_intent,
                    )
                };
                save(&self.root.join(intent_name), &intent)?;
                match crate::runtime_ipc::call(
                    &self.root.join(format!("o{n}.sock")),
                    exact_confirm.ok_or("S30_EXACT_ACCEPTED_CONFIRM")?,
                ) {
                    Ok(response) => response,
                    Err(_) => {
                        // A lost reply permits only original-command queries.
                        let mut response =
                            crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Unknown);
                        response.command_id = Some(command.clone());
                        response.error_code = Some(crate::runtime_ipc::ResponseCode::QueryCommand);
                        response
                    }
                }
            } else {
                check(
                    client.deliver_or_query_contact_payment(&retained),
                    "S30_CONFIRM_OR_QUERY",
                )?
            };
            confirmation_observation(&response, &command)?;
            let known = signed_binding.as_ref().filter(|_| fully_protected || second_signed).and_then(|value| value["material"]["transaction"].as_str());
            self.wait_for_checkpoint(n, &config, client, actor, &retained, &command, end, known)
        });
        for (path, expected) in original_client {
            need(
                <[u8; 32]>::from(Sha256::digest(read_private(&path, 128 * 1024)?.as_slice()))
                    == expected,
                "S30_ACCEPTED_PREPROOF_ORIGINAL_CLIENT_CHANGED",
            )?;
        }
        action?;
        self.s30_capture_effect(n, &config)
    }
    fn s30_capture_effect(&self, n: usize, config: &Value) -> Check {
        let mut owner = self.s30_open(config)?;
        let ops = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S30_OPERATIONS",
        )?;
        need(ops.len() == 1, "S30_ONE_OPERATION")?;
        let intent = check(
            owner.wallet.store.intent_data(&ops[0].native_command),
            "S30_INTENT",
        )?;
        let outbox = check(
            owner.wallet.store.pndr_outbox(&ops[0].native_command),
            "S30_OUTBOX",
        )?
        .ok_or("S30_OUTBOX")?;
        need(intent.inputs.len() == 1, "S30_ONE_REAL_INPUT")?;
        if n == 2 {
            let received = read_json(&self.root.join("received-2.json"))?;
            need(
                intent.inputs
                    == vec![hash(
                        received["nullifier"].as_str().ok_or("S30_RECEIVED_INPUT")?,
                    )?],
                "S30_RECOVERED_NOTE_ACTUALLY_SPENT",
            )?;
        }
        save(
            &self.root.join(format!("effect-{n}.json")),
            &json!({"native_command":hex::encode(ops[0].native_command),
            "workflow_command":hex::encode(ops[0].command),"transaction":hex::encode(outbox.tx),
            "native_bytes_sha256":hex::encode(Sha256::digest(&outbox.bytes)),"input":hex::encode(intent.inputs[0])}),
        )
    }
    /// Ask the ordinary coordinator to validate its genuine prepaid grants and
    /// conservative complete-workflow bounds without allocating payment intent.
    fn s30_dry_preflight(&self, n: usize, config: &Value) -> Check {
        let settings: ServiceSettings = check(
            serde_json::from_value(config["services"].clone()),
            "S30_DRY_SETTINGS",
        )?;
        let enrollment = if let Some(bootstrap) = &settings.replacement_bootstrap {
            Zeroizing::new(
                check(
                    crate::pndr_owner_replacement::selection(
                        &bootstrap.path,
                        &settings.endpoint_root.join("c.sock"),
                        &settings.clock,
                    ),
                    "S30_DRY_AUTHENTIC_SELECTION",
                )?
                .enrollment,
            )
        } else {
            read_private(&settings.enrollment.path, 16384)?
        };
        let (pair, _, _) = check(protection::enrollment_context(&enrollment), "S30_DRY_PAIR")?;
        need(
            pair.capacity == cec_core::pndr_publication::Capacity::S28LocalV1,
            "S30_DRY_PROFILE",
        )?;
        let receiver = read_private(&settings.recipient_key_cipher.path, 65536)?;
        let change = read_private(&settings.sender_key_cipher.path, 65536)?;
        let mut request = b"PNDRCURRENTCAP\x02".to_vec();
        request.extend(pair.capacity.identity());
        request.push(cec_core::pndr_publication::S28Local::MAX_SEND_PUBLICATIONS as u8);
        request.extend((receiver.len() as u32).to_be_bytes());
        request.extend((change.len() as u32).to_be_bytes());
        request.extend(settings.required_until.to_be_bytes());
        request.extend(32768u64.to_be_bytes());
        let response = check(
            protection::coordinator_request_for_capacity(
                &settings.endpoint_root.join("c.sock"),
                35,
                &request,
                pair.capacity,
            ),
            "S30_DRY_COMPLETE_WORKFLOW",
        )?;
        let mut r = pndr_recovery::Decoder::new(&response);
        need(
            check(r.take(b"PNDRCURRENTCAPR\x02".len()), "S30_DRY_RESPONSE")?
                == b"PNDRCURRENTCAPR\x02"
                && check(r.array::<32>(), "S30_DRY_RESPONSE")? == pair.capacity.identity(),
            "S30_DRY_RESPONSE_CONTEXT",
        )?;
        let origin = check(r.u64(), "S30_DRY_ORIGIN")?;
        need(
            origin
                .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS)
                .and_then(|v| v.checked_sub(1))
                == Some(settings.required_until)
                && check(r.array::<32>(), "S30_DRY_RESPONSE")?
                    == check(pair.identity(), "S30_DRY_IDENTITY")?,
            "S30_DRY_FUNDED_BINDING",
        )?;
        let now = check(r.u64(), "S30_DRY_NOW")?;
        let until = check(r.u64(), "S30_DRY_UNTIL")?;
        need(
            now >= origin && now <= self.now()? && until == settings.required_until && now < until,
            "S30_DRY_HORIZON",
        )?;
        let observed = check(r.take(1), "S30_DRY_OBSERVED")?[0];
        let remaining = check(r.take(1), "S30_DRY_REMAINING")?[0];
        let stream = u32::from_be_bytes(check(r.array(), "S30_DRY_STREAM")?);
        let maximum = check(r.take(1), "S30_DRY_MAXIMUM")?[0];
        need(
            remaining as usize == cec_core::pndr_publication::S28Local::MAX_SEND_PUBLICATIONS
                && stream as u64 == cec_core::pndr_publication::S28Local::SEALED_ARCHIVE_BYTES
                && maximum as usize == cec_core::pndr_publication::S28Local::MAX_PUBLICATIONS
                && observed
                    .checked_add(remaining)
                    .is_some_and(|count| count <= maximum),
            "S30_DRY_COMPLETE_PUBLICATION_ENVELOPE",
        )?;
        let mut rows = Vec::new();
        for _ in 0..4 {
            let prepaid = check(r.u64(), "S30_DRY_PREPAID")?;
            let charge = check(r.u64(), "S30_DRY_CHARGE")?;
            let objects = check(r.u64(), "S30_DRY_OBJECTS")?;
            let sets = check(r.u64(), "S30_DRY_SETS")?;
            let bytes = check(r.u64(), "S30_DRY_BYTES")?;
            let completion = check(r.u64(), "S30_DRY_COMPLETION")?;
            need(
                prepaid > 0
                    && charge <= prepaid
                    && objects > 0
                    && objects <= pair.capacity.max_members() as u64
                    && sets > 0
                    && sets <= pair.capacity.max_sets() as u64
                    && bytes <= cec_core::pndr_publication::S28Local::PROTECTED_BYTES
                    && completion >= 64,
                "S30_DRY_FINITE_FUNDED_ENVELOPE",
            )?;
            rows.push(json!({"prepaid":prepaid,"charge_upper":charge,"objects":objects,"sets":sets,"bytes":bytes,"completion_records":completion}));
        }
        check(r.end(), "S30_DRY_TRAILING")?;
        save(
            &self.root.join(format!("dry-preflight-{n}.json")),
            &json!({"status":"PASS","financial_effects":0,
            "funding_origin":origin,"logical_now":now,"required_until":until,"observed_publications":observed,
            "remaining_publications":remaining,"rows":rows,"actual_signed_grants_checked_by_current_coordinator":true}),
        )
    }
    fn s30_observe(&self, n: usize, target: u64) -> Check {
        let config = self.s30_config(n, target)?;
        let label = format!("observe-{n}-{target}");
        self.actor(n, config.clone(), &label, |client, actor| {
            let end = self.observation_deadline(6900)?;
            // Discovery schedules authenticated history advancement; Status
            // alone cannot reach a newer requested target.
            let mut discovery = discovery_observation(&check(
                client.discover_contact_payments(api::MAX_ACTIVITY),
                "S30_DISCOVERY",
            )?)?;
            let mut target_verified = false;
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "S30_OBSERVE_DEADLINE",
                )?;
                if !target_verified {
                    let response = check(client.status(), "S30_STATUS")?;
                    target_verified = response
                        .payload
                        .as_ref()
                        .is_some_and(|status| pndr_target_status(status, target));
                }
                if target_verified {
                    // An intervening Status would discard a late Discovery
                    // reply. The reopened-wallet checks below prove eligibility.
                    if !discovery {
                        discovery = discovery_observation(&check(
                            client.discover_contact_payments(api::MAX_ACTIVITY),
                            "S30_DISCOVERY",
                        )?)?;
                    }
                    if discovery {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(())
        })?;
        let mut owner = self.s30_open(&config)?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S30_OBSERVED_NOTES",
        )?;
        let (status, _, _) = check(owner.wallet.runtime_status(), "S30_OBSERVED_STATUS")?;
        need(
            owner.view.height() == target && !status.seed_only_guard && !status.contradiction_guard,
            "S30_OBSERVED_VERIFIED_TARGET",
        )?;
        need(
            locks.is_empty() && status.active_ordinary == 0 && status.active_recovery == 0,
            "S30_OBSERVED_TERMINAL",
        )?;
        let mut available = 0u64;
        let mut outputs = Vec::new();
        for note in notes {
            if check(owner.view.spend(&note.nullifier), "S30_OBSERVED_SPEND")?.is_none() {
                check(
                    owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                    "S30_OBSERVED_ELIGIBLE",
                )?;
                available = available.checked_add(note.value).ok_or("S30_SUM")?;
                outputs.push(json!({"origin":hex::encode(note.origin),"nullifier":hex::encode(note.nullifier),
                    "commitment":hex::encode(note.commitment),"value":note.value,"internal":note.internal}));
            }
        }
        if n == 2 && !self.root.join("effect-2.json").exists() {
            let first = read_json(&self.root.join("effect-1.json"))?;
            need(
                outputs.len() == 1
                    && outputs[0]["origin"] == first["transaction"]
                    && outputs[0]["value"] == self.amount(1)?
                    && outputs[0]["internal"] == false,
                "S30_EXACT_RECOVERED_INCOMING_NOTE",
            )?;
            save(&self.root.join("received-2.json"), &outputs[0])?;
        }
        save(
            &self
                .root
                .join(format!("owner-{n}-observation-{target}.json")),
            &json!({"owner":n,"available":available,
            "outputs":outputs,"locks":0,"active_ordinary":0,"active_recovery":0,"height":owner.view.height(),
            "ordinary_effects":owner.view.payment_count(),"selected_head":hex::encode(owner.view.selection_hash())}),
        )
    }
    fn s30_accounting(&self, target: u64) -> Check {
        let baseline = read_json(&self.root.join("baseline.json"))?;
        let first = read_json(&self.root.join("effect-1.json"))?;
        let second = read_json(&self.root.join("effect-2.json"))?;
        let received = read_json(&self.root.join("received-2.json"))?;
        let donor = read_json(&self.root.join("sender-final-capture.json"))?;
        need(
            first["transaction"] != second["transaction"]
                && second["input"] == received["nullifier"],
            "S30_DISTINCT_LINKED_EFFECTS",
        )?;
        let txs = [
            hash(first["transaction"].as_str().ok_or("S30_TX")?)?,
            hash(second["transaction"].as_str().ok_or("S30_TX")?)?,
        ];
        let fee = self.a.f.genesis.ledger().descriptor().fee();
        let mut total = donor["available"].as_u64().ok_or("S30_DONOR_CAPTURE")?;
        let mut rows = vec![donor.clone()];
        for n in [2, 3] {
            let config = self.s30_config(n, target)?;
            let mut owner = self.s30_open(&config)?;
            check(
                self.services(&config)?.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    self.observation_deadline(1200)?,
                ),
                "S30_FINAL_HISTORY",
            )?;
            need(
                owner.view.payment_count()
                    == baseline["ordinary_effects"]
                        .as_u64()
                        .ok_or("S30_BASELINE")?
                        + 2,
                "S30_EXACT_TWO_EFFECTS",
            )?;
            for tx in txs {
                need(
                    check(owner.view.applied(&tx), "S30_INCLUDED")?.is_some(),
                    "S30_BOTH_INCLUDED",
                )?;
            }
            need(
                check(
                    owner
                        .view
                        .spend(&hash(first["input"].as_str().ok_or("S30_INPUT")?)?),
                    "S30_ORIGINAL_INPUT",
                )? == Some(txs[0])
                    && check(
                        owner
                            .view
                            .spend(&hash(second["input"].as_str().ok_or("S30_INPUT")?)?),
                        "S30_RECOVERED_INPUT",
                    )? == Some(txs[1]),
                "S30_EXACT_INPUT_EFFECTS",
            )?;
            for output in donor["outputs"].as_array().ok_or("S30_DONOR_OUTPUTS")? {
                need(
                    output["origin"] == first["transaction"]
                        && output["internal"] == true
                        && check(
                            owner
                                .view
                                .spend(&hash(output["nullifier"].as_str().ok_or("S30_DONOR_NF")?)?),
                            "S30_DONOR_CHANGE_UNSPENT",
                        )?
                        .is_none(),
                    "S30_ORIGINAL_SENDER_CHANGE",
                )?;
            }
            let (notes, locks) = check(
                owner.wallet.store.inspection_notes_and_locks(),
                "S30_FINAL_NOTES",
            )?;
            let (status, _, _) = check(owner.wallet.runtime_status(), "S30_FINAL_COUNTERS")?;
            need(
                locks.is_empty() && status.active_ordinary == 0 && status.active_recovery == 0,
                "S30_FINAL_LOCKS_COUNTERS",
            )?;
            let mut value = 0u64;
            let mut eligible = 0;
            for note in notes {
                if check(owner.view.spend(&note.nullifier), "S30_FINAL_SPENT")?.is_none() {
                    check(
                        owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                        "S30_FINAL_ELIGIBLE",
                    )?;
                    need(
                        note.origin == txs[1] && note.internal == (n == 2),
                        "S30_EXACT_SUCCESSOR_OUTPUT",
                    )?;
                    value = value.checked_add(note.value).ok_or("S30_SUM")?;
                    eligible += 1;
                }
            }
            let expected = if n == 2 {
                self.amount(1)?
                    .checked_sub(self.amount(2)?)
                    .and_then(|v| v.checked_sub(fee))
                    .ok_or("S30_CHANGE")?
            } else {
                self.amount(2)?
            };
            need(value == expected && eligible == 1, "S30_FINAL_VALUES")?;
            total = total.checked_add(value).ok_or("S30_SUM")?;
            rows.push(json!({"owner":n,"available":value,"eligible":eligible,"locks":0,"active_ordinary":0,"active_recovery":0,"height":owner.view.height()}));
        }
        need(
            donor["available"]
                == self
                    .amount(0)?
                    .checked_sub(self.amount(1)?)
                    .and_then(|v| v.checked_sub(fee))
                    .ok_or("S30_DONOR_CHANGE")?
                && donor["outputs"].as_array().is_some_and(|v| v.len() == 1)
                && donor["locks"] == 0
                && donor["active_ordinary"] == 0
                && donor["active_recovery"] == 0
                && total.checked_add(fee * 2) == Some(self.amount(0)?),
            "S30_CONSERVATION",
        )?;
        save(
            &self.root.join("private-accounting.json"),
            &json!({"schema":"cec-pndr-s30-accounting-v1","ordinary_effect_delta":2,
            "real_inputs":2,"prescribed_fees":fee*2,"issued":self.amount(0)?,"available":total,"rows":rows,
            "received_note_actually_spent":true,"donor_capture_before_loss":true}),
        )
    }
    fn s30_final_obligations(&self, target: u64) -> Check {
        use crate::pndr_owner_services::ProtectionJob;
        let deadline = self.observation_deadline(6900)?;
        let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let accounting = read_json(&self.root.join("private-accounting.json"))?;
        need(
            accounting["ordinary_effect_delta"] == 2
                && accounting["received_note_actually_spent"] == true,
            "S30_FINAL_ACCOUNTING_REQUIRED",
        )?;
        let second = read_json(&self.root.join("effect-2.json"))?;
        let mut rows = Vec::new();
        for n in [2, 3] {
            let config = self.s30_config(n, target)?;
            let services = self.services(&config)?;
            let mut owner = self.s30_open(&config)?;
            need(owner.view.height() == target, "S30_FINAL_SELECTED_HEIGHT")?;
            let selection = owner.view.selection_hash();
            let generation = owner.wallet.store.generation();
            check(
                check(services.connect(), "S30_FINAL_AUTHORITY")?.verify_existing(selection),
                "S30_FINAL_NATIVE_ARCHIVE",
            )?;
            if n == 2 {
                let command = hash(
                    second["native_command"]
                        .as_str()
                        .ok_or("S30_FINAL_COMMAND")?,
                )?;
                let refresh = match check(
                    services.prepare_protection(&mut owner.wallet, command),
                    "S30_FINAL_PROTECTION_PREPARE",
                )? {
                    ProtectionJob::Upload {
                        snapshot,
                        protected,
                        ..
                    }
                    | ProtectionJob::Refresh {
                        snapshot,
                        protected,
                    } => ProtectionJob::Refresh {
                        snapshot,
                        protected,
                    },
                    _ => return Err("S30_FINAL_REFRESH_ONLY"),
                };
                let result = check(refresh.run(), "S30_FINAL_TWO_COPY_OBLIGATION")?;
                check(
                    services.check_protection_result(&mut owner.wallet, &result),
                    "S30_FINAL_PROTECTION_BINDING",
                )?;
            }
            check(
                owner.wallet.store.check_joint_selection(selection),
                "S30_FINAL_SELECTION",
            )?;
            need(
                owner.wallet.store.generation() == generation,
                "S30_FINAL_READ_ONLY_GENERATION",
            )?;
            rows.push(
                json!({"owner":n,"current_archive_readback":true,"selection_unchanged":true}),
            );
        }
        let response = check(
            protection::coordinator_request_for_capacity(
                &self.root.join("recovery/q/c.sock"),
                43,
                &[],
                cec_core::pndr_publication::Capacity::S28LocalV1,
            ),
            "S30_ALL_SELECTED_SCOPE_READBACK",
        )?;
        need(
            response == b"PNDRS30ALLCOPIES\x01",
            "S30_ALL_SELECTED_SCOPE_COMPLETE",
        )?;
        need(Instant::now() < deadline, "S30_FINAL_OBLIGATIONS_DEADLINE")?;
        save(
            &self.root.join("final-obligations.json"),
            &json!({"status":"PASS","verified_height":target,
            "ordinary_effects":2,"original_donor_unavailable":true,"all_five_selected_namespaces_freshly_read":true,
            "second_payment_exact_obligation_graph_challenged":true,"upload_performed":false,"rows":rows}),
        )
    }
}

fn restore_path(name: &str) -> Check<PathBuf> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S30_RESTORE_ENV")?;
    need(path.is_absolute(), "S30_RESTORE_PATH")?;
    Ok(path)
}
fn restore_worker(name: &str) -> Check<ArchiveWorkerPin> {
    let path = restore_path(name)?;
    let digest = std::env::var(format!("{name}_SHA256")).map_err(|_| "S30_RESTORE_PIN")?;
    Ok(ArchiveWorkerPin {
        path,
        sha256: hash(&digest)?,
    })
}

#[test]
#[ignore = "authenticate and materialize only the original saved S30 kit; grants no usable recovery"]
fn original_materialize_phase() {
    let result = (|| -> Check {
        let destination = restore_path("CEC_PNDR_S30_DESTINATION")?;
        check(
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::materialize(
                &crate::pndr_recovery_kit::KitImportRequest {
                    check: KitCheckRequest {
                        trust: read_card(&restore_path("CEC_PNDR_S30_CARD")?)?,
                        factor: RecoveryFactor::SoftwareRecoveryKitV1,
                        kit: restore_path("CEC_PNDR_S30_KIT")?,
                        worker: restore_worker("CEC_PNDR_S30_ARCHIVE")?,
                        workspace: restore_path("CEC_PNDR_S30_KIT_CHECK")?,
                    },
                    destination,
                },
            ),
            "S30_ORIGINAL_MATERIALIZE",
        )?;
        Ok(())
    })();
    if let Err(class) = result {
        eprintln!("S30_MATERIALIZE FAIL {class}");
    }
    assert!(result.is_ok(), "S30_MATERIALIZE_FAILED");
    println!("S30_MATERIALIZE PASS");
}

/// This entry never loads the controller runtime, expected financial answers,
/// lost wallets, or native validator signing directories.
#[test]
#[ignore = "original S30 saved kit and independent card only; isolated service/history interfaces required"]
fn original_restore_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S30_RESTORE FAIL PANIC")));
    let result = (|| -> Check {
        let destination = restore_path("CEC_PNDR_S30_DESTINATION")?;
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: KitCheckRequest {
                trust: read_card(&restore_path("CEC_PNDR_S30_CARD")?)?,
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: restore_path("CEC_PNDR_S30_KIT")?,
                worker: restore_worker("CEC_PNDR_S30_ARCHIVE")?,
                workspace: restore_path("CEC_PNDR_S30_KIT_CHECK")?,
            },
            destination: destination.clone(),
            coordinator: restore_path("CEC_PNDR_S30_COORDINATOR")?,
            archive_verifier: restore_worker("CEC_PNDR_S30_VERIFIER")?,
            envelope_worker: restore_worker("CEC_PNDR_S30_ENVELOPE")?,
            provider_worker: restore_worker("CEC_PNDR_S30_PROVIDER")?,
            history_helper: restore_worker("CEC_PNDR_S30_HELPER")?,
            engine_genesis: restore_path("CEC_PNDR_S30_ENGINE_GENESIS")?,
            clock: restore_path("CEC_PNDR_S30_CLOCK")?,
            archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1,
            timeout_seconds: 6900,
        };
        let resumed = std::env::var("CEC_PNDR_S30_RESUME_RESTORE").is_ok_and(|v| v == "1");
        let report = check(
            if resumed {
                crate::pndr_owner_restore::resume(request)
            } else {
                crate::pndr_owner_restore::restore(request)
            }
            .inspect_err(|error| eprintln!("S30_ORIGINAL_RESTORE_ERROR class={error}")),
            "S30_ORIGINAL_KIT_RESTORE",
        )?;
        need(report.disk_reopened, "S30_RESTORE_DISK_REOPEN")?;
        save(
            &destination.join("s30-restore-report.json"),
            &json!({"verified_height":report.verified_height,
            "writer_generation":report.writer_generation,"available_received":report.available_received,
            "disk_reopened":report.disk_reopened,"history_policy":report.history_policy,
            "original_inputs":report.original_inputs,"indexed_wallet":report.indexed_wallet,"keyring":report.keyring,
            "writer_context":report.writer_context,"public_pages":report.public_pages,"history_cache":report.history_cache}),
        )
    })();
    if let Err(class) = result {
        eprintln!("S30_RESTORE FAIL {class}");
    }
    assert!(result.is_ok(), "S30_RESTORE_FAILED");
    println!("S30_RESTORE PASS");
}

#[test]
#[ignore = "authorized isolated S30 native state and pinned service setup required"]
fn native_recovery_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S30_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let run = load()?;
        let height = std::env::var("CEC_PNDR_S30_HEIGHT")
            .unwrap_or_else(|_| "0".into())
            .parse()
            .map_err(|_| "S30_HEIGHT")?;
        match std::env::var("CEC_PNDR_S30_PHASE")
            .map_err(|_| "S30_PHASE")?
            .as_str()
        {
            "enroll" => run.s30_enroll(),
            "protect-initial" => run.s30_protect(false),
            "protect-and-kit" => run.s30_protect(true),
            "bind-history-source" => run.s30_bind_history_source(),
            "audit-signed-1" => {
                let name = signed_audit_leaf()?;
                let (audit, _) = run.s30_signed_audit()?;
                save(&run.root.join(name), &audit)
            }
            "postescape-audit-1" => {
                let name = signed_audit_leaf()?;
                save(&run.root.join(name), &run.s30_postescape_audit()?)
            }
            "send-1" => run.s30_send(1, height),
            "send-2" => run.s30_send(2, height),
            "handoff-held" => run.s30_current_handoff(),
            "reconcile-second-publication" => {
                need(height == 117, "S30_SECOND_PUBLICATION_HEIGHT")?;
                run.s30_reconcile_second_publication()
            }
            "observe-1" => run.s30_observe(1, height),
            "observe-2" => run.s30_observe(2, height),
            "observe-3" => run.s30_observe(3, height),
            "accounting" => run.s30_accounting(height),
            "final-obligations" => run.s30_final_obligations(height),
            "dry-preflight-1" => run.s30_dry_preflight(1, &run.s30_config(1, height)?),
            "configure-recovered" => run.s30_configure_recovered(),
            "configure-current-discovery" => run.s30_configure_current_discovery(),
            "current-directory-readiness" => {
                need(height == 117, "S30_CURRENT_DIRECTORY_READINESS_HEIGHT")?;
                run.s30_current_directory_readiness()
            }
            _ => Err("S30_PHASE"),
        }
    })();
    if let Err(class) = result {
        eprintln!("S30_PHASE FAIL {class}");
    }
    assert!(result.is_ok(), "S30_PHASE_FAILED");
    println!("S30_PHASE PASS");
}
