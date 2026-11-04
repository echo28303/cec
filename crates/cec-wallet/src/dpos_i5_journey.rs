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
    runtime_client::{ClientError, RetainedCommand, RuntimeClient},
};
use cec_abci::genesis::ApplicationGenesis;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const ROOT: &str = crate::dpos_owner::RUN_ROOT;
const OWNERS: [&str; 3] = ["p", "q", "r"];
const RETAINED_HEIGHT: u64 = 3010;
const RETAINED_TRANSACTION: &str =
    "c4ba2fd8fdef47d676dcd26d90e3a99803fa5c713125ccf932affbf647859455";
const RETAINED_CANDIDATE: &str = "f4e1e20a7a7b3b3b206c2dfc8a2ae205c9bc4ae37d73167dc0790018902a5a80";
// Error labels are static; diagnostics never format an underlying input error.
type Check<T> = Result<T, &'static str>;
fn ck<T, E>(value: Result<T, E>, code: &'static str) -> Check<T> {
    value.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check<()> {
    if value { Ok(()) } else { Err(code) }
}
fn exact_redeemed_funding(snapshot: &Value, nf: [u8; 32]) -> Check<()> {
    let eligible = snapshot["notes"]
        .as_array()
        .ok_or("I5_NOTES")?
        .iter()
        .filter(|note| {
            note["asset"] == hex::encode(cec_nam::note::NATIVE)
                && note["eligible"] == true
                && note["spent"] == false
        })
        .collect::<Vec<_>>();
    let exact = eligible.len() == 1 && eligible[0]["nullifier"] == hex::encode(nf);
    eprintln!(
        "DPOS_I5_FUNDING eligible_native_notes={} exact_redeemed_note={exact}",
        eligible.len()
    );
    need(exact, "I5_EXACT_REDEEMED_FUNDING")
}
const FUNDING_METADATA_FIELDS: [&str; 9] = [
    "active_ordinary",
    "seed_only_guard",
    "contradiction_guard",
    "sender_own_workflow_contact",
    "sender_own_history",
    "sender_change_workflow_contact",
    "sender_change_history",
    "recipient_q_workflow_contact",
    "recipient_q_history",
];
fn funding_probe_report(height: u64, metadata: &Value) -> Check<Value> {
    let mut report = json!({"status":"ONWARD_FUNDING_CHECKED","height":height,
        "eligible_native_notes":1,"exact_redeemed_note":true,"actor_started":false,
        "financial_steps":0});
    for key in FUNDING_METADATA_FIELDS {
        report[key] = metadata[key].as_bool().ok_or("I5_FUNDING_METADATA")?.into();
    }
    Ok(report)
}
fn retained_confirm_binding(
    command: &str,
    quote: &crate::pndr_api::Quote,
    request_sha256: &str,
) -> Check<()> {
    need(
        crate::pndr_api::hex_id(command, 32) && quote.valid(),
        "I5_PREPARATION_CONFIRM",
    )?;
    let request = crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: Command::Confirm {
                command_id: command.into(),
                quote: quote.clone(),
            },
        },
    };
    // RuntimeClient hashes this same maintained typed request using serde_json.
    // This comparison observes the earlier approval; it never delivers Confirm.
    let bytes = ck(serde_json::to_vec(&request), "I5_PREPARATION_CONFIRM")?;
    need(
        hex::encode(Sha256::digest(&bytes)) == request_sha256,
        "I5_PREPARATION_CONFIRM_BINDING",
    )
}
// Only the maintained pndr_outbox reader supplies the checked command/tx pair.
// This diagnostic predicate grants no retry, signing or release authority.
fn preparation_active_lock_matches(
    native: [u8; 32],
    state: &crate::wallet_store::IntentState,
    outbox: Option<([u8; 32], [u8; 32])>,
    lock: Option<&crate::wallet_store::LockData>,
) -> bool {
    use crate::wallet_store::IntentState;
    let expected = match (state, outbox) {
        (IntentState::Prepared, None) => native,
        (IntentState::Proved { tx }, Some((command, candidate)))
            if command == native && candidate == *tx =>
        {
            *tx
        }
        _ => return false,
    };
    lock.is_some_and(|lock| lock.original == expected && lock.current_child.is_none())
}

fn preparation_probe_report(
    height: u64,
    private_generation: u64,
    input_count: usize,
    metadata: &Value,
) -> Check<Value> {
    let mut report = json!({"status":"ONWARD_PREPARATION_CHECKED","height":height,
        "private_generation":private_generation,"input_count":input_count,
        "actor_started":false,"financial_steps":0});
    for key in [
        "original_request_bound",
        "workflow_present",
        "send_request_present",
        "intent_present",
        "intent_prepared",
        "intent_proved",
        "exact_redeemed_input",
        "input_lock_matches_original",
        "proof_dispatch_record",
        "signed_outbox_present",
        "complete_delivery_frames",
        "initial_protection",
        "attempted_receipt_present",
        "active_ordinary",
        "seed_only_guard",
        "contradiction_guard",
    ] {
        report[key] = metadata[key]
            .as_bool()
            .ok_or("I5_PREPARATION_METADATA")?
            .into();
    }
    Ok(report)
}
fn capacity_probe_guard(preparation: &Value) -> Check<()> {
    need(
        preparation["status"] == "ONWARD_PREPARATION_CHECKED"
            && preparation["height"] == 1452
            && preparation["private_generation"] == 38
            && preparation["input_count"] == 1
            && preparation["financial_steps"] == 0,
        "I5_CAPACITY_PREPARATION_CONTEXT",
    )?;
    for (keys, expected) in [
        (
            &[
                "original_request_bound",
                "workflow_present",
                "send_request_present",
                "intent_present",
                "intent_prepared",
                "exact_redeemed_input",
                "input_lock_matches_original",
                "attempted_receipt_present",
                "active_ordinary",
            ][..],
            true,
        ),
        (
            &[
                "intent_proved",
                "proof_dispatch_record",
                "signed_outbox_present",
                "complete_delivery_frames",
                "initial_protection",
                "seed_only_guard",
                "contradiction_guard",
                "actor_started",
            ][..],
            false,
        ),
    ] {
        for key in keys {
            need(
                preparation[*key].as_bool() == Some(expected),
                "I5_CAPACITY_PREPARATION_GUARDED",
            )?;
        }
    }
    Ok(())
}
fn capacity_error_class(error: &crate::WalletError) -> &'static str {
    use crate::WalletError;
    match error {
        WalletError::Address => "address",
        WalletError::Network => "network",
        WalletError::Artifact => "artifact",
        WalletError::NotSynchronized => "not_synchronized",
        WalletError::History => "history",
        WalletError::Receipt => "receipt",
        WalletError::Request => "request",
        WalletError::Crypto => "crypto",
        WalletError::Note => "note",
        WalletError::Insufficient => "insufficient",
        WalletError::Consolidation => "consolidation",
        WalletError::Arithmetic => "arithmetic",
        WalletError::Limit => "limit",
        WalletError::Io => "io",
        WalletError::Permissions => "permissions",
        WalletError::Busy => "busy",
        WalletError::Encryption => "encryption",
        WalletError::JournalRollback => "journal_rollback",
        WalletError::PersistenceUncertain => "persistence_uncertain",
        WalletError::Entropy => "entropy",
        WalletError::UnknownOperation => "unknown_operation",
        WalletError::RecoveryGuarded => "recovery_guarded",
        WalletError::TerminalOperation => "terminal_operation",
    }
}
fn capacity_probe_report(
    result: &crate::Result<crate::pndr_owner_services::WorkflowCapacityPreflight>,
    selected: [u8; 32],
    before: [u8; 32],
    after: [u8; 32],
) -> Check<Value> {
    need(before == after, "I5_CAPACITY_JOURNAL_CHANGED")?;
    let service_covered = result.as_ref().is_ok_and(|capacity| {
        capacity
            .service_prepaid
            .iter()
            .zip(&capacity.service_charge_upper)
            .all(|(prepaid, charge)| *prepaid > 0 && charge <= prepaid)
    });
    if let Ok(capacity) = result {
        need(
            capacity.service_credit_authorization_verified
                && service_covered
                && capacity.admitted_head == Some(selected)
                && capacity.admission_commitment.is_some(),
            "I5_CAPACITY_ADMISSION_BINDING",
        )?;
    }
    let mut report = json!({"status":"ONWARD_CAPACITY_CHECKED","height":1452,
        "private_generation":38,"journal_unchanged":true,"capacity_calls":1,
        "capacity_pass":result.is_ok(),"capacity_error_class":"none",
        "service_credit_authorization_verified":false,"all_service_credit_covered":service_covered,
        "actor_started":false,"financial_steps":0});
    match result {
        Ok(capacity) => {
            report["service_credit_authorization_verified"] =
                capacity.service_credit_authorization_verified.into();
            report["native_publications_observed"] = capacity.native_publications_observed.into();
            report["native_publications_planned"] = capacity.native_publications_planned.into();
            report["sender_members_upper"] = capacity.sender_members_upper.into();
            report["sender_sets_upper"] = capacity.sender_sets_upper.into();
            report["sender_bytes_upper"] = capacity.sender_bytes_upper.into();
            report["recipient_members"] = capacity.recipient_members.into();
            report["recipient_bytes"] = capacity.recipient_bytes.into();
            report["completion_reserve"] = capacity.completion_reserve.into();
        }
        Err(error) => report["capacity_error_class"] = capacity_error_class(error).into(),
    }
    Ok(report)
}
fn preparation_fingerprint(
    owner: &mut crate::CurrentWallet,
    native: [u8; 32],
    payout: [u8; 32],
) -> Check<[u8; 32]> {
    let head = ck(owner.wallet.store.joint_head(), "I5_CAPACITY_HEAD")?;
    let selected = ck(head.selected_head_bytes(), "I5_CAPACITY_HEAD")?;
    let request = ck(
        owner.wallet.store.pndr_send_request(&native),
        "I5_CAPACITY_REQUEST",
    )?;
    let state = ck(
        owner.wallet.store.intent_state(&native),
        "I5_CAPACITY_INTENT",
    )?;
    let intent = if state.is_some() {
        Some(ck(
            owner.wallet.store.intent_data(&native),
            "I5_CAPACITY_INTENT",
        )?)
    } else {
        None
    };
    let lock = ck(owner.wallet.store.lock_data(&payout), "I5_CAPACITY_LOCK")?;
    let dispatch = ck(
        owner.wallet.pndr_owner_proof_dispatched(native),
        "I5_CAPACITY_DISPATCH",
    )?;
    let outbox = ck(
        owner.wallet.store.pndr_outbox(&native),
        "I5_CAPACITY_OUTBOX",
    )?;
    let frames = ck(
        owner.wallet.store.pndr_frames(&native),
        "I5_CAPACITY_FRAMES",
    )?;
    let protection = ck(
        owner.wallet.store.pndr_workflow_initial_protection(&native),
        "I5_CAPACITY_PROTECTION",
    )?;
    let (status, wallet, generation) = ck(owner.wallet.runtime_status(), "I5_CAPACITY_STATUS")?;
    let context = owner.view.context();
    let bytes = zeroize::Zeroizing::new(ck(
        serde_json::to_vec(&(
            selected,
            generation,
            (
                context.network,
                context.config,
                context.profile,
                owner.view.genesis_hash(),
                owner.view.height(),
                owner.view.state_hash(),
                owner.view.selection_hash(),
            ),
            (
                request, state, intent, lock, dispatch, outbox, frames, protection,
            ),
            (
                wallet,
                status.network,
                status.profile,
                status.fee,
                status.observed_floor,
                status.private_floor,
                status.seed_only_guard,
                status.contradiction_guard,
                status.active_ordinary,
                status.active_recovery,
                status.operation_count,
                status.receipt_count,
                status.intent_count,
                status.synchronizing,
            ),
        )),
        "I5_CAPACITY_FINGERPRINT",
    )?);
    Ok(Sha256::digest(bytes.as_slice()).into())
}
fn retained_onward_guard(preparation: &Value) -> Check<()> {
    need(
        preparation["status"] == "ONWARD_PREPARATION_CHECKED"
            && preparation["height"]
                .as_u64()
                .is_some_and(|height| (1452..=RETAINED_HEIGHT).contains(&height))
            && preparation["private_generation"]
                .as_u64()
                .is_some_and(|generation| generation >= 48)
            && preparation["input_count"] == 1
            && preparation["operation_state"] == "pending"
            && preparation["transaction"] == RETAINED_TRANSACTION
            && preparation["candidate_sha256"] == RETAINED_CANDIDATE
            && preparation["retained_frame_count"] == 2
            && preparation["expected_frame_count"] == 2
            && preparation["financial_steps"] == 0
            && [
                "original_request_bound",
                "intent_proved",
                "exact_redeemed_input",
                "input_lock_matches_original",
                "proof_dispatch_record",
                "signed_outbox_present",
                "complete_delivery_frames",
                "attempted_receipt_present",
            ]
            .iter()
            .all(|key| preparation[*key] == true)
            && [
                "actor_started",
                "verified_inclusion",
                "seed_only_guard",
                "contradiction_guard",
            ]
            .iter()
            .all(|key| preparation[*key] == false),
        "I5_RETAINED_SIGNED_BINDING",
    )
}
// The SDK/workflow ID and the internal send IPC ID are separate namespaces.
// The latter is durable DATA, never a key for the original approval/receipt.
fn retained_onward_command_binding(
    saved: &Value,
    retained: (&str, Option<&str>, &str),
    workflow: ([u8; 16], [u8; 32]),
    internal: [u8; 16],
    native: [u8; 32],
) -> Check<()> {
    let sdk = hex::encode(workflow.0);
    need(
        saved["command"] == sdk
            && saved["local_request_id"] == sdk
            && retained.0 == sdk
            && retained.1 == Some(sdk.as_str())
            && saved["request_sha256"] == retained.2
            && workflow.1 == native
            && internal != [0; 16],
        "I5_RETAINED_COMMAND_BINDING",
    )
}
fn retained_client_fingerprint(
    client: &RuntimeClient,
    retained: &RetainedCommand,
) -> Check<[u8; 32]> {
    let mut hash = Sha256::new();
    for path in [
        ck(client.request_file(retained), "I5_RETAINED_CLIENT_PATH")?,
        ck(client.receipt_file(retained), "I5_RETAINED_CLIENT_PATH")?,
    ] {
        let bytes = zeroize::Zeroizing::new(ck(
            crate::runtime_client::read_private_file(&path, crate::runtime_ipc::MAX_FRAME),
            "I5_RETAINED_CLIENT_FILE",
        )?);
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes.as_slice());
    }
    Ok(hash.finalize().into())
}
// Exclude only normal history/head progression and the initial-protection marker.
// The original financial rows, lock and ciphertexts must survive both unchanged.
fn retained_onward_fingerprint(
    owner: &mut crate::CurrentWallet,
    native: [u8; 32],
    payout: [u8; 32],
) -> Check<[u8; 32]> {
    let outbox = ck(
        owner.wallet.store.pndr_outbox(&native),
        "I5_RETAINED_OUTBOX",
    )?
    .ok_or("I5_RETAINED_OUTBOX")?;
    let bytes = zeroize::Zeroizing::new(ck(
        serde_json::to_vec(&(
            ck(
                owner.wallet.store.pndr_send_request(&native),
                "I5_RETAINED_REQUEST",
            )?,
            ck(
                owner.wallet.store.intent_state(&native),
                "I5_RETAINED_INTENT",
            )?,
            ck(
                owner.wallet.store.intent_data(&native),
                "I5_RETAINED_INTENT",
            )?,
            ck(owner.wallet.store.lock_data(&payout), "I5_RETAINED_LOCK")?,
            ck(
                owner.wallet.pndr_owner_proof_dispatched(native),
                "I5_RETAINED_DISPATCH",
            )?,
            ck(
                owner.wallet.store.operation(&outbox.tx),
                "I5_RETAINED_OPERATION",
            )?,
            ck(
                owner.wallet.store.state_data(&outbox.tx),
                "I5_RETAINED_STATE",
            )?,
            ck(
                owner.wallet.store.pndr_frames(&native),
                "I5_RETAINED_FRAMES",
            )?,
            outbox,
        )),
        "I5_RETAINED_FINGERPRINT",
    )?);
    Ok(Sha256::digest(bytes.as_slice()).into())
}
fn retained_policy(
    owner: &mut crate::CurrentWallet,
    worker: &crate::pndr_send_contact::PinnedContactWorker,
    root: [u8; 32],
    saved: &crate::wallet_store::pndr_send_store::RecipientData,
    now: u64,
) -> Check<()> {
    let context = ck(
        cec_crypto::pndr_nd1::Context::decode(&saved.context),
        "I5_RETAINED_POLICY_CONTEXT",
    )?;
    let current = ck(
        owner
            .wallet
            .pndr_current_contact(worker, root, &context, now),
        "I5_RETAINED_POLICY",
    )?;
    need(
        current.signed_bundle() == saved.policy
            && current.context() == &context
            && current.delivery_key().as_slice() == saved.key
            && current.recovery_key().as_slice() == saved.recovery_key
            && current.valid_until() == saved.until
            && current.directory_root() == saved.directory
            && current.arrangement_root() == saved.arrangement
            && current.policy_commitment() == saved.receiving_policy
            && current.locator() == saved.recovery_locator,
        "I5_RETAINED_POLICY_BINDING",
    )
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
    #[serde(default)]
    envelope_worker: Option<PinnedFile>,
}
struct Journey {
    root: PathBuf,
    native: PathBuf,
    manifest: Value,
    roles: Value,
    genesis: Arc<ApplicationGenesis>,
}
impl Journey {
    fn load(envelope_worker: &PinnedFile) -> Check<Self> {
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
        // Preserve the historical runtime manifest; current invocation DATA
        // selects the independently pinned ND1 opener only in this copy.
        let mut roles = runtime["roles"].clone();
        need(roles.is_object(), "I5_RUNTIME_ROLES")?;
        roles["envelope"] = ck(serde_json::to_value(envelope_worker), "I5_ENVELOPE_WORKER")?;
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
            return Err("I5_CHANGED_PROVIDER_REPLACEMENT_UNSUPPORTED");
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
                Err(_) => return Err("I5_ORIGINAL_TRUST_METADATA"),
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
        self.actor_with_native_ready(input, None, action)
    }
    fn actor_with_native_ready<T>(
        &self,
        input: &Input,
        handoff: Option<(Instant, runtime::NativeReadyHook)>,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        // Retain the same channel until the actor's terminal diagnostics have
        // been collected. This clone cannot initiate another native handoff.
        let _ready_diagnostic_lifetime = handoff.as_ref().map(|(_, ready)| ready.clone());
        let config: OwnerRuntimeConfig = ck(
            serde_json::from_value(self.config(input)?),
            "I5_OWNER_CONFIG",
        )?;
        let actor = ck(
            match handoff {
                Some((deadline, ready)) => {
                    OwnerRuntimeHandle::start_until_with_native_ready(config, deadline, ready, None)
                }
                None => OwnerRuntimeHandle::start(config),
            },
            "I5_OWNER_START",
        )?;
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
        if let Err(code) = &result {
            eprintln!("DPOS_I5_ACTOR stage=ACTION class={code}");
        }
        let report = ck(actor.stop(), "I5_OWNER_STOP")?;
        if let Some(class) = report.terminal_error {
            eprintln!(
                "DPOS_I5_ACTOR stage=TERMINAL class={class} backend_stage={} wallet_class={} proof_jobs={} network_jobs={}",
                report.terminal_stage.unwrap_or("none"),
                report.terminal_wallet_error.unwrap_or("none"),
                report.proof_jobs_started,
                report.network_jobs_started
            );
        } else {
            eprintln!(
                "DPOS_I5_ACTOR stage=STOP proof_jobs={} network_jobs={}",
                report.proof_jobs_started, report.network_jobs_started
            );
        }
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
    fn restore(&self) -> Check<Value> {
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
                workspace: self.root.join("recovery/kit-check"),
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
        let report = ck(
            crate::pndr_owner_restore::restore(request),
            "I5_ORIGINAL_KIT_RESTORE",
        )?;
        need(report.disk_reopened, "I5_RESTORE_REOPEN")?;
        Ok(
            json!({"status":"ORIGINAL_KIT_RESTORED","verified_height":report.verified_height,"writer_generation":report.writer_generation,
            "indexed_wallet":report.indexed_wallet,"keyring":report.keyring,"public_pages":report.public_pages,"history_cache":report.history_cache,
            "original_inputs":report.original_inputs,"writer_context":report.writer_context,"available_received":report.available_received}),
        )
    }
    fn inspection_config(&self, input: &Input) -> Check<PathBuf> {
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
        Ok(path)
    }
    fn snapshot(&self, input: &Input, inspect_funding: bool) -> Check<Value> {
        let path = self.inspection_config(input)?;
        let mut owner = ck(dpos_i5_native::open(&path), "I5_OPEN_PUBLISHED")?;
        if inspect_funding {
            // A diagnostic observes the already protected view. Refuse rather
            // than downloading or publishing a new authenticated suffix.
            need(
                owner.view.height() == input.height,
                "I5_FUNDING_CURRENT_PROTECTED_HEIGHT",
            )?;
        } else {
            ck(
                owner.dpos_command(crate::dpos_owner::Command::Sync {
                    height: input.height,
                }),
                "I5_SYNC",
            )?;
        }
        let funding_metadata = if inspect_funding {
            let (status, _, _) = ck(owner.wallet.runtime_status(), "I5_FUNDING_RUNTIME_STATUS")?;
            let mut metadata = json!({"active_ordinary":status.active_ordinary != 0,
                "seed_only_guard":status.seed_only_guard,"contradiction_guard":status.contradiction_guard});
            // Presence DATA only. Own/change roots do not require an explicit
            // workflow trust entry; normal current-policy checks are unchanged.
            for (workflow_key, history_key, n, change) in [
                (
                    "sender_own_workflow_contact",
                    "sender_own_history",
                    input.owner,
                    false,
                ),
                (
                    "sender_change_workflow_contact",
                    "sender_change_history",
                    input.owner,
                    true,
                ),
                (
                    "recipient_q_workflow_contact",
                    "recipient_q_history",
                    1,
                    false,
                ),
            ] {
                let root = id(&self.card(n, change)?.0)?;
                metadata[workflow_key] = ck(
                    owner.wallet.store.pndr_workflow_contact(&root),
                    "I5_FUNDING_CONTACT_TRUST",
                )?
                .is_some()
                .into();
                metadata[history_key] = ck(
                    owner.wallet.store.pndr_contact(&root),
                    "I5_FUNDING_CONTACT_HISTORY",
                )?
                .is_some()
                .into();
            }
            Some(metadata)
        } else {
            None
        };
        let mut rows = Vec::new();
        for note in ck(owner.wallet.store.nam_notes(None, 32), "I5_NOTES")? {
            let opening = ck(note.opening(), "I5_OPENING")?;
            let eligibility = owner.wallet.pndr_eligible(&mut owner.view, note.nullifier);
            if input.payout_nullifier.as_deref() == Some(hex::encode(note.nullifier).as_str()) {
                if let Err(error) = &eligibility {
                    eprintln!("DPOS_I5_FUNDING stage=ELIGIBILITY class={error}");
                }
            }
            let eligible = eligibility.is_ok();
            rows.push(json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"origin":hex::encode(note.origin),"position":note.position,
                "asset":hex::encode(opening.asset),"amount":opening.amount,"eligible":eligible,"spent":ck(owner.view.spend(&note.nullifier),"I5_SPEND")?.is_some()}));
        }
        let state = ck(owner.view.staking(), "I5_STAKING")?.ok_or("I5_STAKING")?;
        need(
            state.config().local_profile == cec_core::pndr_s28_capacity::DposI5Local::identity(),
            "I5_STAKING_PROFILE",
        )?;
        let pool_ids = state.pool_ids();
        let [pool_id] = pool_ids.as_slice() else {
            return Err("I5_STAKING_SINGLE_POOL".into());
        };
        let pool = ck(state.pool_for(*pool_id), "I5_STAKING_POOL")?;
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
        let mut snapshot = json!({"height":owner.view.height(),"state_hash":hex::encode(owner.view.state_hash()),"native_seconds":state.seconds(),"native_nanos":state.nanos(),
            "notes":rows,"claims":ck(owner.dpos_command(crate::dpos_owner::Command::Status),"I5_CLAIMS")?,"exit_result":result,
            "staking":{"backing_quanta":d.backing.get(),"reserve_quanta":d.held_reserve.get(),"paid_native_quanta":d.paid_native.to_string(),
                "funded_rewards_quanta":d.funded_rewards.to_string(),"operator_units":d.operator_units.get(),"delegator_units":d.delegator_units.get(),
                "supply_units":pool.supply.get(),"claim_count":d.claim_count,"reserved_slots":d.reserved_slots,"evidence_complete":matches!(d.evidence,cec_ledger::staking::EvidenceStatus::Complete)},
            "native_supply":{"genesis_issued":native.genesis_issued.to_string(),"future_issued":native.future_issued.to_string(),"burned":native.burned.to_string(),"eligible_rewards":native.eligible_rewards.to_string()},
            "payment":payment,"collected_fees_atomic":ck(owner.view.collected_fees(),"I5_FEES")?.to_string()});
        if let Some(metadata) = funding_metadata {
            snapshot["funding_metadata"] = metadata;
        }
        Ok(snapshot)
    }
    fn onward_funding(&self, input: &Input, inspect_funding: bool) -> Check<([u8; 32], Value)> {
        need(
            input.owner == 2 && input.restored,
            "I5_ONWARD_RESTORED_OWNER",
        )?;
        let nf = id(input
            .payout_nullifier
            .as_deref()
            .ok_or("I5_REDEEMED_NOTE_REQUIRED")?)?;
        let before = self.snapshot(input, inspect_funding)?;
        exact_redeemed_funding(&before, nf)?;
        Ok((nf, before))
    }
    fn check_onward_funding(&self, input: &Input) -> Check<Value> {
        // No actor, quote, command or delivery. Published open still checks live
        // PNDR authority; an already selected height avoids a new history turn.
        let (_, before) = self.onward_funding(input, true)?;
        funding_probe_report(
            before["height"].as_u64().ok_or("I5_FUNDING_HEIGHT")?,
            &before["funding_metadata"],
        )
    }
    fn check_onward_quote(&self, input: &Input) -> Check<Value> {
        need(input.height == 1231, "I5_QUOTE_PROBE_HEIGHT")?;
        let (_, before) = self.onward_funding(input, true)?;
        need(
            before["funding_metadata"]["active_ordinary"] == false
                && before["funding_metadata"]["seed_only_guard"] == false
                && before["funding_metadata"]["contradiction_guard"] == false,
            "I5_QUOTE_PROBE_GUARDED_OR_ACTIVE",
        )?;
        self.actor(input, |client, _| {
            let status_observed = match client.status_details() {
                Ok(status) => {
                    eprintln!(
                        "DPOS_I5_QUOTE stage=STATUS observed=true verified_height={} private_scan_height={} pending_commands={} paused={} seed_only_guard={} contradiction_guard={}",
                        status.verified_height, status.private_scan_height, status.pending_commands,
                        status.paused, status.seed_only_guard, status.contradiction_guard
                    );
                    true
                }
                Err(error) => {
                    eprintln!("DPOS_I5_QUOTE stage=STATUS observed=false class={error}");
                    false
                }
            };
            let command = Command::Quote {
                legs: vec![PaymentLeg { root_hex: self.card(1, false)?.0,
                    asset_hex: hex::encode(cec_nam::note::NATIVE), amount: 100 }],
                fee: 7, memo: "I5 exact redeemed native note".into(), request_id: None,
            };
            let response = ck(client.contact_payment(command.clone()).inspect_err(|error| {
                eprintln!("DPOS_I5_QUOTE class={error}");
            }), "I5_ONWARD_QUOTE")?;
            need(response.valid_for(&command), "I5_ONWARD_QUOTE_BINDING")?;
            let Response::Quote { .. } = response else { return Err("I5_ONWARD_QUOTE_KIND") };
            Ok(json!({"status":"ONWARD_QUOTE_CHECKED","height":input.height,
                "status_observed":status_observed,"quote_calls":1,"new_commands":0,
                "retained":false,"delivered":false}))
        })
    }
    fn check_onward_preparation(&self, input: &Input) -> Check<Value> {
        self.open_onward_preparation(input)
            .map(|(_, _, _, _, report)| report)
    }
    fn open_onward_preparation(
        &self,
        input: &Input,
    ) -> Check<(
        crate::CurrentWallet,
        crate::pndr_owner_services::PndrOwnerServices,
        [u8; 32],
        [u8; 32],
        Value,
    )> {
        use crate::wallet_store::{CurrentState, IntentState};
        need(
            input.owner == 2 && input.restored && input.height == 1231,
            "I5_PREPARATION_CONTEXT",
        )?;
        let path = self.root.join("inspect-2-1231-restored.json");
        need(
            read::<Value>(&path)? == self.config(input)?,
            "I5_PREPARATION_CONFIGURATION_CHANGED",
        )?;
        let (mut owner, services) = ck(
            dpos_i5_native::open_with_services(&path),
            "I5_PREPARATION_OPEN",
        )?;
        need(
            owner.view.height() >= input.height,
            "I5_PREPARATION_CURRENT_PROTECTED_HEIGHT",
        )?;
        // The retained input fixes the original context, not the current tip.
        // Opening authenticates the already protected view; this probe never Syncs.
        let protected_height = owner.view.height();
        let saved: Value = read(&self.root.join("onward-intent.json"))?;
        let command = saved["command"].as_str().ok_or("I5_PREPARATION_COMMAND")?;
        need(
            crate::pndr_api::hex_id(command, 32)
                && saved["local_request_id"] == command
                && saved["fee"] == 7
                && saved["recipient_amount"] == 100,
            "I5_PREPARATION_COMMAND",
        )?;
        let command_id: [u8; 16] = ck(
            ck(hex::decode(command), "I5_PREPARATION_COMMAND")?.try_into(),
            "I5_PREPARATION_COMMAND",
        )?;
        let payout = id(input
            .payout_nullifier
            .as_deref()
            .ok_or("I5_REDEEMED_NOTE_REQUIRED")?)?;
        need(
            saved["exact_input_nullifier"] == hex::encode(payout),
            "I5_PREPARATION_PAYOUT_BINDING",
        )?;
        let clientdir = self.root.join("recovery/r/client");
        let socket = self.root.join("owner-2.sock");
        // Requiring the existing context before opening prevents this probe
        // from establishing new client data when the original is unavailable.
        let context = ck(
            setup::read(&clientdir.join("context.json"), 4096),
            "I5_PREPARATION_CLIENT_CONTEXT",
        )?;
        need(
            context.as_slice()
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clientdir),
                    "I5_PREPARATION_CLIENT_CONTEXT",
                )?
                .as_slice(),
            "I5_PREPARATION_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clientdir),
            "I5_PREPARATION_CLIENT",
        )?;
        let retained = ck(client.load(command), "I5_PREPARATION_RETAINED")?;
        need(
            retained.command_id() == Some(command)
                && retained.local_request_id() == command
                && saved["request_sha256"] == retained.request_sha256_hex(),
            "I5_PREPARATION_RETAINED_BINDING",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command_id),
            "I5_PREPARATION_WORKFLOW",
        )?
        .ok_or("I5_PREPARATION_WORKFLOW_MISSING")?;
        let quote = ck(operation.payment_quote(), "I5_PREPARATION_PAYMENT")?;
        retained_confirm_binding(command, quote, retained.request_sha256_hex())?;
        need(
            quote.payments()
                == [PaymentLeg {
                    root_hex: self.card(1, false)?.0,
                    asset_hex: hex::encode(cec_nam::note::NATIVE),
                    amount: 100,
                }]
                && quote.fee == 7
                && quote.memo == "I5 exact redeemed native note"
                && quote.request_id.is_none(),
            "I5_PREPARATION_PAYMENT_BINDING",
        )?;
        let native = operation.native_command;
        let mut expected_native = Sha256::new();
        expected_native.update(b"CEC-PNDR-NAM-NATIVE-COMMAND\x01");
        expected_native.update(owner.view.context().network);
        expected_native.update(owner.view.genesis_hash());
        expected_native.update(id(&self.card(2, false)?.0)?);
        expected_native.update(command_id);
        need(
            native == <[u8; 32]>::from(expected_native.finalize()),
            "I5_PREPARATION_NATIVE_BINDING",
        )?;
        let selected_before = owner.view.selection_hash();
        let fingerprint_before = preparation_fingerprint(&mut owner, native, payout)?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "I5_PREPARATION_SEND_REQUEST",
        )?;
        let state = ck(
            owner.wallet.store.intent_state(&native),
            "I5_PREPARATION_INTENT",
        )?;
        need(
            request.is_some() == state.is_some(),
            "I5_PREPARATION_RESERVATION_BINDING",
        )?;
        // This reader authenticates the exact retained candidate and its private
        // outputs before any phase-dependent projection below uses the row.
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "I5_PREPARATION_OUTBOX",
        )?;
        let outbox_binding = outbox.as_ref().map(|row| (row.command, row.tx));
        let mut input_count = 0;
        let mut lock_matches_original = false;
        let mut operation_state = None;
        let mut verified_inclusion = false;
        let mut transaction = None;
        let mut candidate_sha256 = None;
        if let Some(request) = &request {
            let intent = ck(
                owner.wallet.store.intent_data(&native),
                "I5_PREPARATION_INTENT",
            )?;
            let lock = ck(owner.wallet.store.lock_data(&payout), "I5_PREPARATION_LOCK")?;
            need(
                request.command == native
                    && request.local_command != [0; 16]
                    && request.supply.is_none()
                    && request.fee == quote.fee
                    && request.memo.as_slice() == quote.memo.as_bytes()
                    && request.legs.len() == 1
                    && request.legs[0].asset == cec_nam::note::NATIVE
                    && request.legs[0].amount == 100
                    && ck(
                        request.matches_intent(&intent),
                        "I5_PREPARATION_INTENT_BINDING",
                    )?
                    && intent.original.is_none()
                    && intent.inputs == [payout],
                "I5_PREPARATION_INPUT_BINDING",
            )?;
            input_count = intent.inputs.len();
            let phase = state.as_ref().ok_or("I5_PREPARATION_INTENT")?;
            match phase {
                IntentState::Prepared => {
                    need(
                        preparation_active_lock_matches(
                            native,
                            phase,
                            outbox_binding,
                            lock.as_ref(),
                        ),
                        "I5_PREPARATION_RESERVATION_LOCK",
                    )?;
                    lock_matches_original = true;
                }
                IntentState::Proved { tx } => {
                    let row = outbox.as_ref().ok_or("I5_PREPARATION_OUTBOX_MISSING")?;
                    need(
                        row.command == native && row.tx == *tx,
                        "I5_PREPARATION_OUTBOX_BINDING",
                    )?;
                    let operation =
                        ck(owner.wallet.store.operation(tx), "I5_PREPARATION_OPERATION")?
                            .ok_or("I5_PREPARATION_OPERATION_MISSING")?;
                    let mut operation_bytes = zeroize::Zeroizing::new(Vec::new());
                    ck(
                        owner
                            .wallet
                            .store
                            .stream_blob(&operation.bytes, &mut *operation_bytes),
                        "I5_PREPARATION_OPERATION_BYTES",
                    )?;
                    need(
                        operation.tx == *tx
                            && operation.original.is_none()
                            && operation.owned_real_inputs == intent.inputs
                            && operation_bytes.as_slice() == row.bytes.as_slice(),
                        "I5_PREPARATION_OPERATION_BINDING",
                    )?;
                    let current = ck(owner.wallet.store.state_data(tx), "I5_PREPARATION_STATE")?
                        .ok_or("I5_PREPARATION_STATE_MISSING")?;
                    verified_inclusion =
                        ck(owner.view.applied(tx), "I5_PREPARATION_INCLUSION")?.is_some();
                    let spender = ck(owner.view.spend(&payout), "I5_PREPARATION_SPEND")?;
                    match current.state {
                        CurrentState::ConditionalRetired => {
                            return Err("I5_NOT_A_CONDITIONAL_OPERATION".into());
                        }
                        CurrentState::Checkpointed => {
                            need(
                                verified_inclusion && spender == Some(*tx) && lock.is_none(),
                                "I5_PREPARATION_CHECKPOINTED_BINDING",
                            )?;
                        }
                        CurrentState::Recovered => {
                            let child = ck(
                                owner.wallet.store.recovered_child(tx),
                                "I5_PREPARATION_RECOVERED",
                            )?
                            .ok_or("I5_PREPARATION_RECOVERED_MISSING")?;
                            need(
                                !verified_inclusion
                                    && child.owned_real_inputs == intent.inputs
                                    && ck(
                                        owner.view.applied(&child.tx),
                                        "I5_PREPARATION_RECOVERED_INCLUSION",
                                    )?
                                    .is_some()
                                    && spender == Some(child.tx)
                                    && lock.is_none(),
                                "I5_PREPARATION_RECOVERED_BINDING",
                            )?;
                        }
                        CurrentState::Conflicted if lock.is_none() => {
                            let terminal = ck(
                                owner.wallet.store.terminal_conflict(tx),
                                "I5_PREPARATION_CONFLICT",
                            )?
                            .ok_or("I5_PREPARATION_CONFLICT_MISSING")?;
                            need(
                                terminal.consumed.len() == 1,
                                "I5_PREPARATION_CONFLICT_INPUT",
                            )?;
                            let spent = &terminal.consumed[0];
                            let winner = ck(
                                owner.view.applied(&spent.spending_tx),
                                "I5_PREPARATION_CONFLICT_INCLUSION",
                            )?;
                            need(
                                !verified_inclusion
                                    && spent.nullifier == payout
                                    && spent.spending_tx != *tx
                                    && spender == Some(spent.spending_tx)
                                    && winner.is_some_and(|(height, _)| height == spent.height),
                                "I5_PREPARATION_CONFLICT_BINDING",
                            )?;
                        }
                        CurrentState::Pending
                        | CurrentState::Final
                        | CurrentState::Conflicted
                        | CurrentState::Guarded => {
                            need(
                                preparation_active_lock_matches(
                                    native,
                                    phase,
                                    outbox_binding,
                                    lock.as_ref(),
                                ),
                                "I5_PREPARATION_OPERATION_LOCK",
                            )?;
                            lock_matches_original = true;
                        }
                    }
                    operation_state = Some(current.state);
                    transaction = Some(hex::encode(row.tx));
                    candidate_sha256 = Some(hex::encode(Sha256::digest(&row.bytes)));
                }
            }
        } else {
            need(outbox.is_none(), "I5_PREPARATION_UNRESERVED_OUTBOX")?;
        }
        let dispatched = ck(
            owner.wallet.pndr_owner_proof_dispatched(native),
            "I5_PREPARATION_DISPATCH",
        )?;
        let expected_frame_count = outbox.as_ref().map_or(0, |row| row.outputs.len());
        let mut retained_frame_count = 0;
        for output in 0..expected_frame_count {
            if ck(
                owner.wallet.store.pndr_frame(
                    &native,
                    output,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                ),
                "I5_PREPARATION_FRAME",
            )?
            .is_some()
            {
                retained_frame_count += 1;
            }
        }
        let protected = ck(
            owner.wallet.store.pndr_workflow_initial_protection(&native),
            "I5_PREPARATION_PROTECTION",
        )?;
        let receipt = ck(client.receipt_file(&retained), "I5_PREPARATION_RECEIPT")?;
        let receipt_present = match std::fs::symlink_metadata(receipt) {
            Ok(metadata) => {
                need(
                    metadata.is_file()
                        && metadata.uid() == unsafe { libc::geteuid() }
                        && metadata.mode() & 0o777 == 0o600,
                    "I5_PREPARATION_RECEIPT",
                )?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err("I5_PREPARATION_RECEIPT"),
        };
        let (status, _, generation) = ck(owner.wallet.runtime_status(), "I5_PREPARATION_STATUS")?;
        let mut report = preparation_probe_report(
            protected_height,
            generation,
            input_count,
            &json!({
                "original_request_bound":true,"workflow_present":true,
                "send_request_present":request.is_some(),"intent_present":state.is_some(),
                "intent_prepared":matches!(state.as_ref(), Some(crate::wallet_store::IntentState::Prepared)),
                "intent_proved":matches!(state.as_ref(), Some(crate::wallet_store::IntentState::Proved { .. })),
                "exact_redeemed_input":input_count == 1,"input_lock_matches_original":lock_matches_original,
                "proof_dispatch_record":dispatched,"signed_outbox_present":outbox.is_some(),
                "complete_delivery_frames":outbox.is_some() && retained_frame_count == expected_frame_count,"initial_protection":protected,
                "attempted_receipt_present":receipt_present,"active_ordinary":status.active_ordinary != 0,
                "seed_only_guard":status.seed_only_guard,"contradiction_guard":status.contradiction_guard,
            }),
        )?;
        let fingerprint_after = preparation_fingerprint(&mut owner, native, payout)?;
        need(
            fingerprint_before == fingerprint_after,
            "I5_PREPARATION_JOURNAL_CHANGED",
        )?;
        ck(
            owner.wallet.store.check_joint_selection(selected_before),
            "I5_PREPARATION_SELECTION_CHANGED",
        )?;
        report["operation_state"] = match operation_state {
            None => "none",
            Some(CurrentState::Pending) => "pending",
            Some(CurrentState::Final) => "final",
            Some(CurrentState::Conflicted) => "conflicted",
            Some(CurrentState::Guarded) => "guarded",
            Some(CurrentState::Checkpointed) => "checkpointed",
            Some(CurrentState::Recovered) => "recovered",
            Some(CurrentState::ConditionalRetired) => "conditional_retired",
        }
        .into();
        report["verified_inclusion"] = verified_inclusion.into();
        report["transaction"] = json!(transaction);
        report["candidate_sha256"] = json!(candidate_sha256);
        report["retained_frame_count"] = retained_frame_count.into();
        report["expected_frame_count"] = expected_frame_count.into();
        report["selected_head_unchanged"] = true.into();
        report["preparation_fingerprint_unchanged"] = true.into();
        Ok((owner, services, native, payout, report))
    }
    fn captured_onward_status(&self, input: &Input) -> Check<Value> {
        const SDK: &str = "de9cb6204850aa3d89d281f40dd530f4";
        need(
            input.owner == 2
                && input.restored
                && !input.receive
                && (RETAINED_HEIGHT..=4096).contains(&input.height)
                && input.transaction.as_deref() == Some(RETAINED_TRANSACTION),
            "I5_CAPTURED_STATUS_CONTEXT",
        )?;
        let deadline = Instant::now() + Duration::from_secs(1800);
        let _coordinator_scope = crate::pndr_send_protection::coordinator_request_scope(deadline);
        let original: Input = read(&self.root.join("captures/journey-input-036.json"))?;
        need(
            original.owner == 2
                && original.restored
                && original.height == 1231
                && !original.receive
                && input.payout_nullifier.is_some()
                && input.payout_nullifier == original.payout_nullifier,
            "I5_CAPTURED_STATUS_ORIGINAL_INPUT",
        )?;
        let payout = id(input
            .payout_nullifier
            .as_deref()
            .ok_or("I5_REDEEMED_NOTE_REQUIRED")?)?;
        let saved: Value = read(&self.root.join("onward-intent.json"))?;
        need(
            saved["command"] == SDK
                && saved["local_request_id"] == SDK
                && saved["exact_input_nullifier"] == hex::encode(payout)
                && saved["fee"] == 7
                && saved["recipient_amount"] == 100,
            "I5_CAPTURED_STATUS_ORIGINAL_APPROVAL",
        )?;
        let clientdir = self.root.join("recovery/r/client");
        let socket = self.root.join("owner-2.sock");
        need(
            ck(
                setup::read(&clientdir.join("context.json"), 4096),
                "I5_CAPTURED_STATUS_CLIENT",
            )?
            .as_slice()
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clientdir),
                    "I5_CAPTURED_STATUS_CLIENT",
                )?
                .as_slice(),
            "I5_CAPTURED_STATUS_CLIENT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clientdir),
            "I5_CAPTURED_STATUS_CLIENT",
        )?;
        let retained = ck(client.load(SDK), "I5_CAPTURED_STATUS_APPROVAL")?;
        let approval = ck(
            client.validate_original_contact_attempt(&retained),
            "I5_CAPTURED_STATUS_RECEIPT",
        )?;
        let Command::Confirm { command_id, quote } = &approval else {
            return Err("I5_CAPTURED_STATUS_APPROVAL");
        };
        retained_confirm_binding(SDK, quote, retained.request_sha256_hex())?;
        need(
            command_id == SDK
                && quote.payments()
                    == [PaymentLeg {
                        root_hex: self.card(1, false)?.0,
                        asset_hex: hex::encode(cec_nam::note::NATIVE),
                        amount: 100,
                    }]
                && quote.fee == 7
                && quote.memo == "I5 exact redeemed native note"
                && quote.request_id.is_none(),
            "I5_CAPTURED_STATUS_PAYMENT",
        )?;
        let client_before = retained_client_fingerprint(&client, &retained)?;
        let path = self.inspection_config(input)?;
        // Open this same published restored owner. Do not use pending-stage or
        // unspent-candidate eligibility: successful settlement spends its input.
        let (mut owner, services) = ck(
            dpos_i5_native::open_with_services(&path),
            "I5_CAPTURED_STATUS_OPEN",
        )?;
        let sdk: [u8; 16] = ck(
            ck(hex::decode(SDK), "I5_CAPTURED_STATUS_SDK")?.try_into(),
            "I5_CAPTURED_STATUS_SDK",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&sdk),
            "I5_CAPTURED_STATUS_WORKFLOW",
        )?
        .ok_or("I5_CAPTURED_STATUS_WORKFLOW")?;
        need(
            ck(operation.payment_quote(), "I5_CAPTURED_STATUS_QUOTE")? == quote,
            "I5_CAPTURED_STATUS_QUOTE",
        )?;
        let mut command = Sha256::new();
        command.update(b"CEC-PNDR-NAM-NATIVE-COMMAND\x01");
        command.update(owner.view.context().network);
        command.update(owner.view.genesis_hash());
        command.update(id(&self.card(2, false)?.0)?);
        command.update(sdk);
        let native: [u8; 32] = command.finalize().into();
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "I5_CAPTURED_STATUS_REQUEST",
        )?
        .ok_or("I5_CAPTURED_STATUS_REQUEST")?;
        retained_onward_command_binding(
            &saved,
            (
                retained.local_request_id(),
                approval.command_id(),
                retained.request_sha256_hex(),
            ),
            (operation.command, operation.native_command),
            request.local_command,
            native,
        )?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "I5_CAPTURED_STATUS_INTENT",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "I5_CAPTURED_STATUS_OUTBOX",
        )?
        .ok_or("I5_CAPTURED_STATUS_OUTBOX")?;
        let tx = id(RETAINED_TRANSACTION)?;
        need(
            request.command == native
                && request.supply.is_none()
                && request.fee == 7
                && request.memo.as_slice() == quote.memo.as_bytes()
                && request.legs.len() == 1
                && request.legs[0].asset == cec_nam::note::NATIVE
                && request.legs[0].amount == 100
                && ck(request.matches_intent(&intent), "I5_CAPTURED_STATUS_INTENT")?
                && intent.original.is_none()
                && intent.inputs == [payout]
                && outbox.command == native
                && outbox.tx == tx
                && hex::encode(Sha256::digest(&outbox.bytes)) == RETAINED_CANDIDATE
                && ck(
                    owner.wallet.pndr_owner_proof_dispatched(native),
                    "I5_CAPTURED_STATUS_DISPATCH",
                )?,
            "I5_CAPTURED_STATUS_RETAINED_BINDING",
        )?;
        // The target is DATA. The unchanged service path authenticates the raw
        // signed suffix from its configured cache, selects its coherent effects,
        // then checks inclusion and imports change/retires the original locks.
        // Equal-height already-completed receipt work remains idempotent.
        ck(
            services.advance_history(&mut owner.wallet, &mut owner.view, input.height, deadline),
            "I5_CAPTURED_STATUS_HISTORY",
        )?;
        let (included_height, _) = ck(owner.view.applied(&tx), "I5_CAPTURED_STATUS_INCLUSION")?
            .ok_or("I5_CAPTURED_STATUS_INCLUSION")?;
        need(
            owner.view.height() == input.height
                && included_height < input.height
                && ck(owner.view.spend(&payout), "I5_CAPTURED_STATUS_SPEND")? == Some(tx)
                && ck(
                    owner.wallet.store.state_data(&tx),
                    "I5_CAPTURED_STATUS_STATE",
                )?
                .is_some_and(|state| {
                    state.state == crate::wallet_store::CurrentState::Checkpointed
                })
                && ck(
                    owner.wallet.store.lock_data(&payout),
                    "I5_CAPTURED_STATUS_LOCK",
                )?
                .is_none(),
            "I5_CAPTURED_STATUS_COMPLETION",
        )?;
        ck(
            client.validate_original_contact_attempt(&retained),
            "I5_CAPTURED_STATUS_RECEIPT",
        )?;
        need(
            client_before == retained_client_fingerprint(&client, &retained)?,
            "I5_CAPTURED_STATUS_CLIENT_CHANGED",
        )?;
        // Release the existing writer lease before the ordinary snapshot opens
        // it again. Its authenticated selected height is now exactly the target;
        // the normal Sync loop therefore performs no native download.
        drop(owner);
        drop(services);
        need(Instant::now() < deadline, "I5_CAPTURED_STATUS_DEADLINE")?;
        let snapshot = self.snapshot(input, false)?;
        need(
            snapshot["height"] == input.height && Instant::now() < deadline,
            "I5_CAPTURED_STATUS_DEADLINE",
        )?;
        Ok(snapshot)
    }
    fn retained_onward(&self, input: &Input, protect_paused: bool) -> Check<Value> {
        use crate::pndr_owner_services::ProtectionNext;
        use crate::wallet_store::pndr_send_store::RecipientData;
        // These stages use the original startup bound, independently of the
        // later Continue observer. Replay and selected-tail advancement share
        // this absolute end; no native/financial timer is renewed here.
        let deadline = Instant::now() + Duration::from_secs(1800);
        let _coordinator_scope = crate::pndr_send_protection::coordinator_request_scope(deadline);
        let (mut owner, services, native, payout, preparation) =
            self.open_onward_preparation(input)?;
        retained_onward_guard(&preparation)?;
        let client = ck(
            RuntimeClient::open(
                &self.root.join("owner-2.sock"),
                &self.root.join("recovery/r/client"),
            ),
            "I5_RETAINED_CLIENT",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "I5_RETAINED_REQUEST",
        )?
        .ok_or("I5_RETAINED_REQUEST")?;
        let saved: Value = read(&self.root.join("onward-intent.json"))?;
        let command = saved["command"].as_str().ok_or("I5_RETAINED_COMMAND")?;
        let sdk: [u8; 16] = ck(
            ck(hex::decode(command), "I5_RETAINED_COMMAND")?.try_into(),
            "I5_RETAINED_COMMAND",
        )?;
        let retained = ck(client.load(command), "I5_RETAINED_APPROVAL")?;
        let approval = ck(
            client.validate_original_contact_attempt(&retained),
            "I5_RETAINED_RECEIPT",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&sdk),
            "I5_RETAINED_WORKFLOW",
        )?
        .ok_or("I5_RETAINED_WORKFLOW")?;
        retained_onward_command_binding(
            &saved,
            (
                retained.local_request_id(),
                approval.command_id(),
                retained.request_sha256_hex(),
            ),
            (operation.command, operation.native_command),
            request.local_command,
            native,
        )?;
        let client_before = retained_client_fingerprint(&client, &retained)?;
        let before = preparation_fingerprint(&mut owner, native, payout)?;
        let financial_before = retained_onward_fingerprint(&mut owner, native, payout)?;
        let selected_before = owner.view.selection_hash();
        let helper = self.role("helper")?;
        let engine_genesis = self.native.join("engine-genesis.json");
        let blocks = self.root.join("comet-history-inspection-02/history");
        // Only the maintained full signed replay can construct this capability.
        // Its app-height convention requires no fabricated header at H+1.
        let replay = ck(
            cec_abci::observer::VerifiedReplay::replay_until(
                &self.genesis,
                &helper.path,
                &engine_genesis,
                &blocks,
                RETAINED_HEIGHT,
                deadline,
            ),
            "I5_RETAINED_SIGNED_REPLAY",
        )?;
        let ledger = replay.ledger();
        need(
            ledger.height() == RETAINED_HEIGHT
                && ledger.state_hash()
                    == id("bd5a36f692c848e8d7387044c41dfd46ebf01ab197c920f6b504318b9ea462b6")?
                && ledger.root()
                    == id("79093737932503b42f450b7b0cb010eb77423383111abb117f4dc8a014a8c829")?
                && ledger.tree_size() == 9,
            "I5_RETAINED_COMMITTED_STATE",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "I5_RETAINED_OUTBOX",
        )?
        .ok_or("I5_RETAINED_OUTBOX")?;
        let checked = ck(
            ledger.validate_retained_payment(&self.genesis.crypto(), &outbox.bytes),
            "I5_RETAINED_CANDIDATE",
        )?;
        // The outbox reader already binds the candidate fee to this exact
        // retained request; raw eligibility grants no checkpoint receipt.
        need(
            checked == outbox.tx && request.fee == 7,
            "I5_RETAINED_CANDIDATE_BINDING",
        )?;
        let contact = self.role("contact")?;
        let worker = ck(
            crate::pndr_send_contact::PinnedContactWorker::pin(
                &contact.path,
                id(&contact.sha256_hex)?,
            ),
            "I5_RETAINED_CONTACT_WORKER",
        )?;
        let now = ck(services.trusted_now(), "I5_RETAINED_CLOCK")?;
        retained_policy(
            &mut owner,
            &worker,
            id(&self.card(1, false)?.0)?,
            &request.legs[0].recipient,
            now,
        )?;
        retained_policy(
            &mut owner,
            &worker,
            id(&self.card(2, true)?.0)?,
            &RecipientData {
                policy: request.sender_policy.clone(),
                context: request.change_context.clone(),
                key: request.sender_key.clone(),
                recovery_key: request.sender_recovery_key.clone(),
                until: request.sender_until,
                directory: request.sender_directory,
                arrangement: request.sender_arrangement,
                receiving_policy: request.sender_receiving_policy,
                recovery_locator: request.sender_recovery_locator,
            },
            now,
        )?;
        need(
            before == preparation_fingerprint(&mut owner, native, payout)?,
            "I5_RETAINED_ELIGIBILITY_CHANGED",
        )?;
        ck(
            owner.wallet.store.check_joint_selection(selected_before),
            "I5_RETAINED_ELIGIBILITY_HEAD",
        )?;
        let mut report = json!({"status":"ONWARD_RETAINED_ELIGIBILITY_CHECKED",
            "authenticated_height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),
            "root":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),
            "transaction":hex::encode(outbox.tx),"candidate_sha256":RETAINED_CANDIDATE,
            "candidate_valid_at_authenticated_height":true,"current_receiving_policies":true,
            "policy_checked_at":now,
            "original_attempted_receipt_bound":true,"selected_head_unchanged":true,
            "capacity_and_reserve":"NOT_RUN","fresh_protection":"NOT_RUN",
            "actor_started":false,"native_started":false,"financial_steps":0,
            "financial_proof_jobs_started":0,"financial_signing_jobs_started":0,
            "release_performed":false,"financial_continuation_authorized":false,
            "native_paused_is_controller_precondition":true});
        if protect_paused {
            let config: OwnerRuntimeConfig = ck(
                serde_json::from_value(self.config(input)?),
                "I5_RETAINED_CONFIG",
            )?;
            // Use the existing restored pages and selected protected prefix.
            // The copied public suffix supplements it without rewriting it.
            if owner.view.height() < RETAINED_HEIGHT {
                owner.view = ck(
                    crate::pndr_import_history::advance_until(
                        &mut owner.wallet,
                        &self.genesis,
                        &crate::pndr_import_history::HistoryPaths {
                            helper: &helper.path,
                            engine_genesis: &engine_genesis,
                            blocks: &blocks,
                            pages: &config.public_pages,
                        },
                        RETAINED_HEIGHT,
                        deadline,
                    ),
                    "I5_RETAINED_HISTORY_ADVANCE",
                )?;
            }
            need(
                owner.view.height() == ledger.height()
                    && owner.view.state_hash() == ledger.state_hash(),
                "I5_RETAINED_SELECTED_HISTORY",
            )?;
            need(
                financial_before == retained_onward_fingerprint(&mut owner, native, payout)?,
                "I5_RETAINED_HISTORY_CHANGED_PAYMENT",
            )?;
            let (_authority, job, initial) = ck(
                services.prepare_retained_protection(
                    &mut owner.wallet,
                    &mut owner.view,
                    &operation,
                ),
                "I5_RETAINED_PROTECTION_PREPARE",
            )?;
            let preflight = |owner: &mut crate::CurrentWallet| {
                ck(
                    services.preflight_retained_pending_protected(
                        &mut owner.wallet,
                        &mut owner.view,
                        &operation,
                    ),
                    "I5_RETAINED_CAPACITY",
                )
            };
            let result = ck(job.run(), "I5_RETAINED_FRESH_PROTECTION")?;
            let mut capacity = preflight(&mut owner)?;
            let next = ck(
                services.observe_protection(&mut owner.wallet, &mut owner.view, result, !initial),
                "I5_RETAINED_PROTECTION_OBSERVE",
            )?;
            let release_refresh = match next {
                ProtectionNext::ReleaseRefresh(job) => job,
                ProtectionNext::Reprotect(job) => {
                    need(!initial, "I5_RETAINED_UNEXPECTED_REPROTECTION")?;
                    // Recording the one initial marker changed the head. This
                    // is its mandatory fresh challenge, not a retry on error.
                    let result = ck(job.run(), "I5_RETAINED_FRESH_REPROTECTION")?;
                    capacity = preflight(&mut owner)?;
                    match ck(
                        services.observe_protection(
                            &mut owner.wallet,
                            &mut owner.view,
                            result,
                            false,
                        ),
                        "I5_RETAINED_REPROTECTION_OBSERVE",
                    )? {
                        ProtectionNext::ReleaseRefresh(job) => job,
                        ProtectionNext::Reprotect(_) => {
                            return Err("I5_RETAINED_UNEXPECTED_REPROTECTION");
                        }
                    }
                }
            };
            // Never run this release-time refresh or invoke ESCAPE/submit. A
            // later explicit Continue must obtain its own current protection.
            drop(release_refresh);
            need(
                capacity.admitted_head == Some(owner.view.selection_hash())
                    && capacity.admission_commitment.is_some()
                    && capacity.service_credit_authorization_verified
                    && capacity.completion_reserve == request.completion_reserve
                    && capacity
                        .service_prepaid
                        .iter()
                        .zip(&capacity.service_charge_upper)
                        .all(|(prepaid, charge)| *prepaid > 0 && charge <= prepaid),
                "I5_RETAINED_CAPACITY_BINDING",
            )?;
            need(
                ck(
                    owner.wallet.store.pndr_workflow_initial_protection(&native),
                    "I5_RETAINED_MARKER",
                )?,
                "I5_RETAINED_MARKER",
            )?;
            report["status"] = "ONWARD_RETAINED_PROTECTION_CHECKED".into();
            report["selected_head_unchanged"] =
                (selected_before == owner.view.selection_hash()).into();
            report["capacity_and_reserve"] = "PASS".into();
            report["fresh_protection"] = "PASS".into();
            report["initial_protection"] = true.into();
            report["release_refresh_dropped"] = true.into();
            report["native_publications_observed"] = capacity.native_publications_observed.into();
            report["native_publications_planned"] = capacity.native_publications_planned.into();
            report["completion_reserve"] = capacity.completion_reserve.into();
            report["admission_commitment"] = json!(capacity.admission_commitment.map(hex::encode));
        }
        need(
            financial_before == retained_onward_fingerprint(&mut owner, native, payout)?,
            "I5_RETAINED_PAYMENT_CHANGED",
        )?;
        ck(
            client.validate_original_contact_attempt(&retained),
            "I5_RETAINED_RECEIPT",
        )?;
        need(
            client_before == retained_client_fingerprint(&client, &retained)?,
            "I5_RETAINED_CLIENT_CHANGED",
        )?;
        need(Instant::now() < deadline, "I5_RETAINED_DEADLINE")?;
        report["original_financial_rows_unchanged"] = true.into();
        report["client_request_and_receipt_unchanged"] = true.into();
        report["protected_height"] = owner.view.height().into();
        report["private_generation"] = owner.wallet.store.generation().into();
        Ok(report)
    }
    fn check_onward_capacity(&self, input: &Input) -> Check<Value> {
        let (mut owner, services, native, payout, preparation) =
            self.open_onward_preparation(input)?;
        capacity_probe_guard(&preparation)?;
        let (status, _, _) = ck(owner.wallet.runtime_status(), "I5_CAPACITY_STATUS")?;
        need(!status.synchronizing, "I5_CAPACITY_SYNCHRONIZING")?;
        let selected = ck(
            ck(owner.wallet.store.joint_head(), "I5_CAPACITY_HEAD")?.selection_hash(),
            "I5_CAPACITY_HEAD",
        )?;
        let before = preparation_fingerprint(&mut owner, native, payout)?;
        // The single existing preflight reads/projections may refuse. Neither
        // success nor refusal queues any financial work or reserves new credit.
        let result = services.preflight_full_workflow(
            &mut owner.wallet,
            native,
            services.send_publication_bound(),
        );
        let after = preparation_fingerprint(&mut owner, native, payout)?;
        capacity_probe_report(&result, selected, before, after)
    }
    fn send(&self, input: &Input) -> Check<Value> {
        let (nf, _) = self.onward_funding(input, false)?;
        self.actor(input,|client,actor| {
            let legs=vec![PaymentLeg {root_hex:self.card(1,false)?.0,asset_hex:hex::encode(cec_nam::note::NATIVE),amount:100}];
            let command=Command::Quote {legs:legs.clone(),fee:7,memo:"I5 exact redeemed native note".into(),request_id:None};
            let response=ck(client.contact_payment(command.clone()).inspect_err(|error| {
                eprintln!("DPOS_I5_QUOTE class={error}");
            }),"I5_ONWARD_QUOTE")?;need(response.valid_for(&command),"I5_ONWARD_QUOTE_BINDING")?;
            let Response::Quote {quote}=response else {return Err("I5_ONWARD_QUOTE_KIND")};
            let command_id=ck(client.new_contact_command_id(),"I5_ONWARD_COMMAND")?;
            let retained=ck(client.retain_contact_confirmation(command_id.clone(),quote),"I5_ONWARD_INTENT")?;
            save(&self.root.join("onward-intent.json"),&json!({"command":command_id,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"exact_input_nullifier":hex::encode(nf),"fee":7,"recipient_amount":100}))?;
            ck(client.deliver_once(&retained),"I5_ONWARD_RELEASE")?;
            let end=Instant::now()+Duration::from_secs(1800);
            self.observe_onward(client,actor,&retained,nf,&legs,end,false)
        })
    }
    fn observe_onward(
        &self,
        client: &RuntimeClient,
        actor: &OwnerRuntimeHandle,
        retained: &RetainedCommand,
        nf: [u8; 32],
        legs: &[PaymentLeg],
        end: Instant,
        stop_on_invalid_binding: bool,
    ) -> Check<Value> {
        let command_id = retained.command_id().ok_or("I5_ONWARD_COMMAND")?;
        loop {
            need(
                !actor.is_finished() && Instant::now() < end,
                "I5_ONWARD_OBSERVATION_DEADLINE",
            )?;
            let reply = match client.query_original(retained) {
                Ok(reply) => Some(reply),
                Err(
                    ClientError::Context
                    | ClientError::Invalid
                    | ClientError::PrivatePath
                    | ClientError::PrivateFile
                    | ClientError::Io,
                ) if stop_on_invalid_binding => return Err("I5_ONWARD_ORIGINAL_BINDING"),
                Err(_) => None,
            };
            if let Some(reply) = reply {
                if let Some(Response::Operation { operation }) = reply.contact_payment {
                    need(
                        operation.legs.as_slice() == legs && operation.fee == Some(7),
                        "I5_ONWARD_OPERATION_BINDING",
                    )?;
                    if let Some(tx) = operation.transaction_id_hex {
                        let address = ck(
                            self.manifest["validators"][0]["api_address"]
                                .as_str()
                                .ok_or("I5_API")?
                                .parse(),
                            "I5_API",
                        )?;
                        // A retained candidate already has a transaction ID. Keep
                        // its actor alive through protection and actual dispatch.
                        // This node response is a wake-up hint; the following
                        // signed replay establishes financial inclusion.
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
                                return Ok(
                                    json!({"transaction":tx,"command":command_id,"exact_input_nullifier":hex::encode(nf),"scope":"node_hint_authenticated_receipt_follows"}),
                                );
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    fn continue_onward(
        &self,
        input: &Input,
        handoff: (Instant, runtime::NativeReadyHook),
    ) -> Check<Value> {
        need(
            input.owner == 2 && input.restored && (1452..=4096).contains(&input.height),
            "I5_ONWARD_CONTINUE_CONTEXT",
        )?;
        let original: Input = read(&self.root.join("captures/journey-input-036.json"))?;
        need(
            original.height == 1231
                && original.owner == input.owner
                && original.restored == input.restored
                && original.payout_nullifier == input.payout_nullifier
                && original.request == input.request
                && original.transaction == input.transaction
                && original.receive == input.receive,
            "I5_ONWARD_ORIGINAL_CONTEXT",
        )?;
        let nf = id(original
            .payout_nullifier
            .as_deref()
            .ok_or("I5_REDEEMED_NOTE_REQUIRED")?)?;
        let saved: Value = read(&self.root.join("onward-intent.json"))?;
        let command = saved["command"]
            .as_str()
            .ok_or("I5_ONWARD_ORIGINAL_COMMAND")?;
        let request_sha = saved["request_sha256"]
            .as_str()
            .ok_or("I5_ONWARD_ORIGINAL_REQUEST")?;
        need(
            crate::pndr_api::hex_id(command, 32)
                && saved["local_request_id"] == command
                && saved["exact_input_nullifier"] == hex::encode(nf)
                && saved["fee"] == 7
                && saved["recipient_amount"] == 100,
            "I5_ONWARD_ORIGINAL_INTENT",
        )?;
        let clientdir = self.root.join("recovery/r/client");
        let socket = self.root.join("owner-2.sock");
        let context = ck(
            setup::read(&clientdir.join("context.json"), 4096),
            "I5_ONWARD_ORIGINAL_CLIENT",
        )?;
        need(
            context.as_slice()
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clientdir),
                    "I5_ONWARD_ORIGINAL_CLIENT",
                )?
                .as_slice(),
            "I5_ONWARD_ORIGINAL_CLIENT",
        )?;
        // Reconnect metadata is not signing authority. The existing actor and
        // ordinary Continue own current journal, lock, policy and dispatch checks.
        // In particular, do not reopen/snapshot or Sync the stale original height.
        let end = handoff.0;
        self.actor_with_native_ready(input, Some(handoff), |client, actor| {
            let retained = ck(client.load(command), "I5_ONWARD_ORIGINAL_RETAINED")?;
            need(
                retained.command_id() == Some(command)
                    && retained.local_request_id() == command
                    && retained.request_sha256_hex() == request_sha,
                "I5_ONWARD_ORIGINAL_REQUEST",
            )?;
            let legs = vec![PaymentLeg {
                root_hex: self.card(1, false)?.0,
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 100,
            }];
            // One absolute observation end includes the one Continue. Its API
            // validates the original attempted receipt before any IPC; neither
            // this call nor subsequent queries replace the request or receipt.
            // The required handoff's same prospective parent already includes
            // startup, replay, protection and native readiness; never renew it.
            need(Instant::now() < end, "I5_ONWARD_OBSERVATION_DEADLINE")?;
            match client.continue_original_contact_payment(&retained) {
                Ok(_)
                | Err(
                    ClientError::UnknownQueryOriginal
                    | ClientError::Deferred
                    | ClientError::RuntimeRefused,
                ) => {}
                Err(error) => {
                    eprintln!("DPOS_I5_CONTINUE class={error}");
                    return Err("I5_ONWARD_CONTINUE_BINDING");
                }
            }
            // A missing/deferred/refused reply can follow admission. Keep the
            // actor alive and query only this original ID; never Continue again.
            self.observe_onward(client, actor, &retained, nf, &legs, end, true)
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
                if let Some(new_payments) = poll_recipient_discovery(client)? {
                    return Ok(json!({"new_payments":new_payments}));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })?;
        self.snapshot(input, false)
    }
}

fn poll_recipient_discovery(client: &RuntimeClient) -> Check<Option<u16>> {
    use crate::runtime_ipc::ResponseStatus;

    // Discovery admits background work; only Observed carries its completed
    // counts. The generic contact API rejects Discover before sending IPC.
    match client.discover_contact_payments(crate::pndr_api::MAX_ACTIVITY) {
        Ok(reply) => match reply.status {
            ResponseStatus::Observed => match reply.contact_payment {
                Some(Response::Discovery { new_payments, .. }) => {
                    Ok((new_payments > 0).then_some(new_payments))
                }
                _ => Err("I5_RECIPIENT_DISCOVERY_REPLY"),
            },
            ResponseStatus::Refused => {
                eprintln!(
                    "DPOS_I5_RECIPIENT_DISCOVERY status=REFUSED code={}",
                    json!(reply.error_code)
                );
                Err("I5_RECIPIENT_DISCOVERY_REFUSED")
            }
            ResponseStatus::Stopped => Err("I5_RECIPIENT_DISCOVERY_STOPPED"),
            ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown => {
                Ok(None)
            }
        },
        Err(
            ClientError::UnknownQueryOriginal
            | ClientError::Deferred
            | ClientError::Io
            | ClientError::Busy,
        ) => Ok(None),
        Err(_) => Err("I5_RECIPIENT_DISCOVERY_CLIENT"),
    }
}

// Scheduling metadata only. No serialized readiness or financial permit is
// accepted: the actual local release path invokes this one-use owned channel
// only after ESCAPE and its initial guard, and rechecks every subsequent write.
fn native_ready_handoff(stage: &str) -> Check<Option<(Instant, runtime::NativeReadyHook)>> {
    let fd = std::env::var_os("CEC_DPOS_NATIVE_READY_FD");
    let end = std::env::var_os("CEC_DPOS_NATIVE_READY_DEADLINE_NS");
    if fd.is_none() && end.is_none() {
        need(stage != "continue-onward", "I5_NATIVE_READY_REQUIRED")?;
        return Ok(None);
    }
    need(stage == "continue-onward", "I5_NATIVE_READY_STAGE")?;
    let fd: i32 = ck(
        fd.as_ref()
            .and_then(|value| value.to_str())
            .ok_or("I5_NATIVE_READY_FD")?
            .parse(),
        "I5_NATIVE_READY_FD",
    )?;
    let end: u128 = ck(
        end.as_ref()
            .and_then(|value| value.to_str())
            .ok_or("I5_NATIVE_READY_PARENT")?
            .parse(),
        "I5_NATIVE_READY_PARENT",
    )?;
    need(fd >= 3, "I5_NATIVE_READY_FD")?;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "I5_NATIVE_READY_NO_WORKER_INHERITANCE",
    )?;
    let mut kind: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut peer_size = std::mem::size_of_val(&peer) as libc::socklen_t;
    need(
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut libc::c_int).cast(),
                &mut size,
            )
        } == 0
            && size as usize == std::mem::size_of_val(&kind)
            && kind == libc::SOCK_STREAM
            && unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut peer_size,
                )
            } == 0
            && peer_size as usize == std::mem::size_of_val(&peer)
            && peer.uid == unsafe { libc::geteuid() }
            && peer.pid == unsafe { libc::getppid() },
        "I5_NATIVE_READY_OWNED_SOCKETPAIR",
    )?;
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let start = Instant::now();
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && (0..1_000_000_000).contains(&clock.tv_nsec),
        "I5_NATIVE_READY_MONOTONIC_PARENT",
    )?;
    let now = (clock.tv_sec as u128) * 1_000_000_000 + clock.tv_nsec as u128;
    let remaining = end
        .checked_sub(now)
        .filter(|left| *left > 0 && *left <= 1_800_000_000_000)
        .ok_or("I5_NATIVE_READY_PARENT_EXPIRED")?;
    let deadline =
        start + Duration::from_nanos(ck(u64::try_from(remaining), "I5_NATIVE_READY_PARENT")?);
    let channel = Arc::new(Mutex::new((stream, false)));
    let ready: runtime::NativeReadyHook = Arc::new(move || {
        let mut state = channel.lock().map_err(|_| cec_api::Code::Unavailable)?;
        let (stream, used) = &mut *state;
        if *used {
            return Err(cec_api::Code::Unavailable);
        }
        *used = true;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(cec_api::Code::Unavailable)?;
        stream
            .set_write_timeout(Some(left))
            .map_err(|_| cec_api::Code::Unavailable)?;
        stream
            .write_all(b"R")
            .map_err(|_| cec_api::Code::Unavailable)?;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(cec_api::Code::Unavailable)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| cec_api::Code::Unavailable)?;
        let mut go = [0; 1];
        stream
            .read_exact(&mut go)
            .map_err(|_| cec_api::Code::Unavailable)?;
        if go != *b"G" || Instant::now() >= deadline {
            return Err(cec_api::Code::Unavailable);
        }
        Ok(())
    });
    Ok(Some((deadline, ready)))
}

pub fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    (|| {
        need(
            input.is_absolute() && output.is_absolute() && output.starts_with(ROOT),
            "I5_PHASE_PATH",
        )?;
        let input: Input = read(input)?;
        need(
            input.owner < 3 && input.height > 0 && input.height <= 4096,
            "I5_PHASE_CONTEXT",
        )?;
        // Old inputs remain parseable historical DATA, never a runtime fallback
        // to the transport-owner ABI retained in their original role manifest.
        let envelope_worker = input
            .envelope_worker
            .as_ref()
            .ok_or("I5_ENVELOPE_WORKER_REQUIRED")?;
        ck(envelope_worker.worker(), "I5_ENVELOPE_WORKER_PIN")?;
        // Set CLOEXEC before loading genesis or starting any worker child.
        let handoff = native_ready_handoff(stage)?;
        let run = Journey::load(envelope_worker)?;
        let result = match stage {
            "create" => run.create(),
            "protect" => run.protect(),
            "inventory" => run.dependency_inventory(input.owner, "before-loss"),
            "config" => run.config(&input),
            "contacts" => run.contacts(&input),
            "restore" => run.restore(),
            "status" => run.snapshot(&input, false),
            "status-captured-onward" => run.captured_onward_status(&input),
            "check-onward-funding" => run.check_onward_funding(&input),
            "check-onward-quote" => run.check_onward_quote(&input),
            "check-onward-preparation" => run.check_onward_preparation(&input),
            "check-onward-capacity" => run.check_onward_capacity(&input),
            "check-onward-retained-eligibility" => run.retained_onward(&input, false),
            "protect-onward-retained-paused" => run.retained_onward(&input, true),
            "send" => run.send(&input),
            "continue-onward" => {
                run.continue_onward(&input, handoff.ok_or("I5_NATIVE_READY_REQUIRED")?)
            }
            "receive" => run.receive(&input),
            _ => Err("I5_PHASE_STAGE"),
        }?;
        save(output, &result)?;
        Ok(result)
    })()
    .inspect_err(|code| eprintln!("DPOS_I5_FAILURE stage={code}"))
}

#[cfg(test)]
#[test]
fn recipient_discovery_uses_async_sdk_and_refuses_bad_replies() {
    use crate::runtime_ipc::{
        ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer,
        bounded_actor_channels,
    };
    use std::os::unix::fs::DirBuilderExt;

    let directory = std::env::temp_dir().join(format!(
        "cec-i5-recipient-discovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let state = directory.join("client");
    dir(&state).unwrap();
    let socket = directory.join("owner.sock");
    let (channels, inbox) = bounded_actor_channels();
    let server = UnixServer::bind(&socket, channels).unwrap();
    let client = RuntimeClient::open(&socket, &state).unwrap();
    let peer = std::thread::spawn(move || {
        let mut empty = RuntimeResponse::new(ResponseStatus::Observed);
        empty.contact_payment = Some(Response::Discovery {
            new_requests: 0,
            new_payments: 0,
        });
        let mut completed = RuntimeResponse::new(ResponseStatus::Observed);
        completed.contact_payment = Some(Response::Discovery {
            new_requests: 0,
            new_payments: 1,
        });
        for response in [
            RuntimeResponse::new(ResponseStatus::Accepted),
            empty,
            completed,
            RuntimeResponse::refused(ResponseCode::RuntimeRefused),
            RuntimeResponse::new(ResponseStatus::Observed),
        ] {
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                message.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Discover {
                        limit: crate::pndr_api::MAX_ACTIVITY
                    }
                }
            ));
            assert!(message.reply.try_send(response).is_ok());
        }
    });
    assert_eq!(poll_recipient_discovery(&client), Ok(None));
    assert_eq!(poll_recipient_discovery(&client), Ok(None));
    assert_eq!(poll_recipient_discovery(&client), Ok(Some(1)));
    assert_eq!(
        poll_recipient_discovery(&client),
        Err("I5_RECIPIENT_DISCOVERY_REFUSED")
    );
    assert_eq!(
        poll_recipient_discovery(&client),
        Err("I5_RECIPIENT_DISCOVERY_REPLY")
    );
    peer.join().unwrap();
    drop(server);
    drop(client);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(test)]
#[test]
fn retained_client_fingerprint_reads_real_private_files_and_refuses_public_permissions() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let directory = std::env::temp_dir().join(format!(
        "cec-i5-retained-client-fingerprint-{}",
        std::process::id()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.join("client"))
        .unwrap();
    let client =
        RuntimeClient::open(&directory.join("absent.sock"), &directory.join("client")).unwrap();
    // The absent runtime retains an actual attempted/Unknown receipt. This
    // tests private file reading only; no actor, wallet or recovery runs.
    let retained = client
        .retain(crate::runtime_ipc::TypedRuntimeCommand::Recover {
            command_id: "51".repeat(16),
            original_tx_id_hex: "52".repeat(32),
        })
        .unwrap();
    let response = client.deliver_once(&retained).unwrap();
    assert!(matches!(
        response.status,
        crate::runtime_ipc::ResponseStatus::Unknown
    ));
    let request = client.request_file(&retained).unwrap();
    let receipt = client.receipt_file(&retained).unwrap();
    let request_before = std::fs::read(&request).unwrap();
    let receipt_before = std::fs::read(&receipt).unwrap();
    let before = retained_client_fingerprint(&client, &retained).unwrap();
    assert_eq!(
        before,
        retained_client_fingerprint(&client, &retained).unwrap()
    );
    assert_eq!(std::fs::read(&request).unwrap(), request_before);
    assert_eq!(std::fs::read(&receipt).unwrap(), receipt_before);
    let mut changed = receipt_before.clone();
    changed.push(b'\n');
    std::fs::write(&receipt, changed).unwrap();
    assert_ne!(
        before,
        retained_client_fingerprint(&client, &retained).unwrap()
    );
    std::fs::write(&receipt, receipt_before).unwrap();
    std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        retained_client_fingerprint(&client, &retained),
        Err("I5_RETAINED_CLIENT_FILE")
    );
    std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        before,
        retained_client_fingerprint(&client, &retained).unwrap()
    );
    drop(client);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(test)]
#[test]
fn retained_onward_binds_sdk_receipt_and_native_without_equating_internal_ipc_id() {
    let sdk = [0x11; 16];
    let internal = [0x22; 16];
    let native = [0x33; 32];
    let command = hex::encode(sdk);
    let request_sha = hex::encode([0x44; 32]);
    let saved = json!({"command":command,"local_request_id":command,"request_sha256":request_sha});
    let retained = (
        command.as_str(),
        Some(command.as_str()),
        request_sha.as_str(),
    );
    assert_eq!(
        retained_onward_command_binding(&saved, retained, (sdk, native), internal, native),
        Ok(())
    );
    let other = hex::encode(internal);
    for changed in [
        (other.as_str(), retained.1, retained.2),
        (retained.0, Some(other.as_str()), retained.2),
        (retained.0, retained.1, other.as_str()),
    ] {
        assert_eq!(
            retained_onward_command_binding(&saved, changed, (sdk, native), internal, native),
            Err("I5_RETAINED_COMMAND_BINDING")
        );
    }
    for workflow in [(internal, native), (sdk, [0x55; 32])] {
        assert_eq!(
            retained_onward_command_binding(&saved, retained, workflow, internal, native),
            Err("I5_RETAINED_COMMAND_BINDING")
        );
    }
    let mut changed = saved.clone();
    changed["local_request_id"] = other.into();
    assert_eq!(
        retained_onward_command_binding(&changed, retained, (sdk, native), internal, native),
        Err("I5_RETAINED_COMMAND_BINDING")
    );
    assert_eq!(
        retained_onward_command_binding(&saved, retained, (sdk, native), [0; 16], native),
        Err("I5_RETAINED_COMMAND_BINDING")
    );
}

#[cfg(test)]
#[test]
fn retained_onward_requires_original_signed_state_and_allows_normal_head_progression() {
    let mut preparation = json!({"status":"ONWARD_PREPARATION_CHECKED","height":1452,
        "private_generation":48,"input_count":1,"operation_state":"pending",
        "transaction":RETAINED_TRANSACTION,"candidate_sha256":RETAINED_CANDIDATE,
        "retained_frame_count":2,"expected_frame_count":2,"financial_steps":0,
        "original_request_bound":true,"intent_proved":true,"exact_redeemed_input":true,
        "input_lock_matches_original":true,"proof_dispatch_record":true,
        "signed_outbox_present":true,"complete_delivery_frames":true,
        "attempted_receipt_present":true,"actor_started":false,"verified_inclusion":false,
        "seed_only_guard":false,"contradiction_guard":false,"initial_protection":false});
    assert_eq!(retained_onward_guard(&preparation), Ok(()));
    preparation["height"] = RETAINED_HEIGHT.into();
    preparation["private_generation"] = 50.into();
    preparation["initial_protection"] = true.into();
    assert_eq!(retained_onward_guard(&preparation), Ok(()));
    for (key, value) in [
        ("height", json!(RETAINED_HEIGHT + 1)),
        ("private_generation", json!(38)),
        ("operation_state", json!("checkpointed")),
        ("transaction", json!("changed")),
        ("candidate_sha256", json!("changed")),
        ("intent_proved", json!(false)),
        ("input_lock_matches_original", json!(false)),
        ("proof_dispatch_record", json!(false)),
        ("retained_frame_count", json!(1)),
        ("attempted_receipt_present", json!(false)),
        ("verified_inclusion", json!(true)),
        ("contradiction_guard", json!(true)),
    ] {
        let mut changed = preparation.clone();
        changed[key] = value;
        assert_eq!(
            retained_onward_guard(&changed),
            Err("I5_RETAINED_SIGNED_BINDING")
        );
    }
}

#[cfg(test)]
#[test]
fn onward_capacity_probe_refuses_changed_preparation_and_dispatch() {
    let preparation = json!({"status":"ONWARD_PREPARATION_CHECKED","height":1452,
        "private_generation":38,"input_count":1,"financial_steps":0,
        "original_request_bound":true,"workflow_present":true,"send_request_present":true,
        "intent_present":true,"intent_prepared":true,"exact_redeemed_input":true,
        "input_lock_matches_original":true,"attempted_receipt_present":true,"active_ordinary":true,
        "intent_proved":false,"proof_dispatch_record":false,"signed_outbox_present":false,
        "complete_delivery_frames":false,"initial_protection":false,"seed_only_guard":false,
        "contradiction_guard":false,"actor_started":false});
    assert_eq!(capacity_probe_guard(&preparation), Ok(()));
    for (key, value) in [
        ("height", json!(1453)),
        ("private_generation", json!(39)),
        ("input_count", json!(2)),
        ("intent_prepared", json!(false)),
        ("input_lock_matches_original", json!(false)),
        ("proof_dispatch_record", json!(true)),
        ("signed_outbox_present", json!(true)),
        ("seed_only_guard", json!(true)),
        ("actor_started", json!(true)),
    ] {
        let mut changed = preparation.clone();
        changed[key] = value;
        assert!(capacity_probe_guard(&changed).is_err());
    }
}

#[cfg(test)]
#[test]
fn onward_capacity_probe_reports_refusal_only_after_unchanged_journal() {
    let selected = [0xa5; 32];
    let fingerprint = [0x11; 32];
    let refusal = Err(crate::WalletError::Limit);
    let report = capacity_probe_report(&refusal, selected, fingerprint, fingerprint).unwrap();
    assert_eq!(report["status"], "ONWARD_CAPACITY_CHECKED");
    assert_eq!(report["capacity_pass"], false);
    assert_eq!(report["capacity_error_class"], "limit");
    assert_eq!(report["service_credit_authorization_verified"], false);
    assert_eq!(report["all_service_credit_covered"], false);
    assert_eq!(report["actor_started"], false);
    assert_eq!(report["financial_steps"], 0);
    assert_eq!(report.as_object().unwrap().len(), 11);
    assert_eq!(
        capacity_probe_report(&refusal, selected, fingerprint, [0x22; 32]),
        Err("I5_CAPACITY_JOURNAL_CHANGED")
    );
    let mut capacity = Ok(crate::pndr_owner_services::WorkflowCapacityPreflight {
        admitted_head: Some(selected),
        admission_commitment: Some([0xbb; 32]),
        native_publications_observed: 10,
        native_publications_planned: 42,
        sender_members_upper: 676,
        sender_sets_upper: 128,
        sender_bytes_upper: 100000,
        recipient_members: 2,
        recipient_bytes: 4096,
        completion_reserve: 32768,
        service_credit_authorization_verified: true,
        service_prepaid: [987654321; 4],
        service_charge_upper: [123456789; 4],
    });
    let report = capacity_probe_report(&capacity, selected, fingerprint, fingerprint).unwrap();
    assert_eq!(report["capacity_pass"], true);
    assert_eq!(report["all_service_credit_covered"], true);
    assert_eq!(report["native_publications_planned"], 42);
    assert_eq!(report.as_object().unwrap().len(), 19);
    let encoded = serde_json::to_string(&report).unwrap();
    for forbidden in [
        "admitted_head",
        "admission_commitment",
        "a5a5",
        "bbbb",
        "nullifier",
        "witness",
        "service_prepaid",
        "service_charge_upper",
        "987654321",
        "123456789",
    ] {
        assert!(!encoded.contains(forbidden));
    }
    capacity.as_mut().unwrap().admitted_head = Some([0xa6; 32]);
    assert_eq!(
        capacity_probe_report(&capacity, selected, fingerprint, fingerprint),
        Err("I5_CAPACITY_ADMISSION_BINDING")
    );
}

#[cfg(test)]
#[test]
fn onward_preparation_probe_binds_original_confirm_and_refuses_substitutions() {
    let command = "12".repeat(16);
    let quote = crate::pndr_api::Quote {
        quote_id: "11".repeat(32),
        legs: vec![crate::pndr_api::QuoteLeg {
            payment: PaymentLeg {
                root_hex: "22".repeat(32),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 100,
            },
            bundle_id_hex: "33".repeat(32),
            policy_commitment_hex: "44".repeat(32),
            bundle_generation: 1,
        }],
        sender_bundle_id_hex: "55".repeat(32),
        sender_policy_commitment_hex: "66".repeat(32),
        sender_bundle_generation: 1,
        network_hex: "77".repeat(32),
        config_hex: "88".repeat(32),
        profile_hex: "99".repeat(32),
        genesis_hex: "aa".repeat(32),
        fee: 7,
        memo: "PRIVATE_MEMO_SENTINEL".into(),
        request_id: None,
        valid_until: 200,
        service_allowance: crate::pndr_api::ServiceAllowance::Covered,
    };
    // Exact RuntimeClient::retain/load representation; no client, wallet or IPC.
    let request = crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: Command::Confirm {
                command_id: command.clone(),
                quote: quote.clone(),
            },
        },
    };
    let sha = hex::encode(Sha256::digest(serde_json::to_vec(&request).unwrap()));
    assert_eq!(retained_confirm_binding(&command, &quote, &sha), Ok(()));
    let mut changed = quote.clone();
    changed.legs[0].payment.amount += 1;
    for (id, approval, digest) in [
        ("34".repeat(16), &quote, sha.clone()),
        (command.clone(), &changed, sha.clone()),
        (command.clone(), &quote, "00".repeat(32)),
    ] {
        assert_eq!(
            retained_confirm_binding(&id, approval, &digest),
            Err("I5_PREPARATION_CONFIRM_BINDING")
        );
    }
    assert_eq!(
        retained_confirm_binding("invalid", &quote, &sha),
        Err("I5_PREPARATION_CONFIRM")
    );
}

#[cfg(test)]
#[test]
fn onward_preparation_phase_lock_binding_refuses_missing_or_changed_outbox() {
    use crate::wallet_store::{IntentState, LockData};
    // Synthetic DTO projections test only this diagnostic predicate. Production
    // obtains the outbox pair from the maintained authenticated row reader.
    let native = [1; 32];
    let tx = [2; 32];
    let reserved = LockData {
        original: native,
        current_child: None,
    };
    let retained = LockData {
        original: tx,
        current_child: None,
    };
    assert!(preparation_active_lock_matches(
        native,
        &IntentState::Prepared,
        None,
        Some(&reserved)
    ));
    assert!(!preparation_active_lock_matches(
        native,
        &IntentState::Prepared,
        Some((native, tx)),
        Some(&reserved)
    ));
    let proved = IntentState::Proved { tx };
    assert!(preparation_active_lock_matches(
        native,
        &proved,
        Some((native, tx)),
        Some(&retained)
    ));
    assert!(!preparation_active_lock_matches(
        native,
        &proved,
        Some((native, tx)),
        Some(&reserved)
    ));
    for outbox in [None, Some(([3; 32], tx)), Some((native, [4; 32]))] {
        assert!(!preparation_active_lock_matches(
            native,
            &proved,
            outbox,
            Some(&retained)
        ));
    }
    assert!(!preparation_active_lock_matches(
        native,
        &proved,
        Some((native, tx)),
        None
    ));
    let child = LockData {
        original: tx,
        current_child: Some([5; 32]),
    };
    assert!(!preparation_active_lock_matches(
        native,
        &proved,
        Some((native, tx)),
        Some(&child)
    ));
}

#[cfg(test)]
#[test]
fn onward_preparation_probe_redacts_metadata_and_refuses_non_boolean_fields() {
    let metadata = json!({"original_request_bound":true,"workflow_present":true,
        "send_request_present":true,"intent_present":true,"intent_prepared":true,
        "intent_proved":false,"exact_redeemed_input":true,"input_lock_matches_original":true,
        "proof_dispatch_record":true,"signed_outbox_present":false,
        "complete_delivery_frames":false,"initial_protection":false,
        "attempted_receipt_present":true,"active_ordinary":true,
        "seed_only_guard":false,"contradiction_guard":false,
        "nullifier":"PRIVATE_NF_SENTINEL","quote":"PRIVATE_QUOTE_SENTINEL",
        "witness":"PRIVATE_WITNESS_SENTINEL"});
    let report = preparation_probe_report(1231, 42, 1, &metadata).unwrap();
    assert_eq!(report.as_object().unwrap().len(), 22);
    assert_eq!(report["proof_dispatch_record"], true);
    assert_eq!(report["signed_outbox_present"], false);
    assert_eq!(report["actor_started"], false);
    assert_eq!(report["financial_steps"], 0);
    assert_eq!(report["input_count"], 1);
    let encoded = serde_json::to_string(&report).unwrap();
    for forbidden in ["PRIVATE_", "nullifier", "quote", "witness"] {
        assert!(!encoded.contains(forbidden));
    }
    let mut invalid = metadata;
    invalid["proof_dispatch_record"] = "PRIVATE_ERROR_SENTINEL".into();
    assert_eq!(
        preparation_probe_report(1231, 42, 1, &invalid),
        Err("I5_PREPARATION_METADATA")
    );
}

#[cfg(test)]
#[test]
fn onward_funding_probe_projects_only_closed_booleans_and_counts() {
    let mut metadata = json!({});
    for key in FUNDING_METADATA_FIELDS {
        metadata[key] = false.into();
    }
    metadata["nullifier"] = "PRIVATE_NOTE_SENTINEL".into();
    metadata["notes"] = json!([{"opening":"PRIVATE_OPENING_SENTINEL"}]);
    let report = funding_probe_report(1231, &metadata).unwrap();
    assert_eq!(
        report.as_object().unwrap().len(),
        FUNDING_METADATA_FIELDS.len() + 6
    );
    assert_eq!(report["height"], 1231);
    assert_eq!(report["actor_started"], false);
    assert_eq!(report["financial_steps"], 0);
    for key in FUNDING_METADATA_FIELDS {
        assert_eq!(report[key], false);
    }
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("PRIVATE_"));
    assert!(!encoded.contains("nullifier"));
    assert!(!encoded.contains("opening"));
    metadata["sender_own_history"] = "PRIVATE_ERROR_SENTINEL".into();
    assert_eq!(
        funding_probe_report(1231, &metadata),
        Err("I5_FUNDING_METADATA")
    );
}

#[cfg(test)]
#[test]
fn onward_funding_probe_keeps_exact_unspent_single_note_guard() {
    // DATA-only guard coverage; no note, witness or spend authority is minted.
    let target = [0xa5; 32];
    let note = json!({"asset":hex::encode(cec_nam::note::NATIVE),
        "nullifier":hex::encode(target),"eligible":true,"spent":false});
    let before = json!({"notes":[note]});
    assert_eq!(exact_redeemed_funding(&before, target), Ok(()));
    for change in 0..4 {
        let mut altered = before.clone();
        match change {
            0 => altered["notes"][0]["nullifier"] = hex::encode([0x5a; 32]).into(),
            1 => altered["notes"][0]["spent"] = true.into(),
            2 => altered["notes"][0]["eligible"] = false.into(),
            3 => {
                let mut other = altered["notes"][0].clone();
                other["nullifier"] = hex::encode([0x5a; 32]).into();
                altered["notes"].as_array_mut().unwrap().push(other);
            }
            _ => unreachable!(),
        }
        assert_eq!(
            exact_redeemed_funding(&altered, target),
            Err("I5_EXACT_REDEEMED_FUNDING")
        );
    }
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
