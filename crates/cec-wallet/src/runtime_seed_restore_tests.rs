//! Source-only genuine seed-restore guard regression. Root wires this file as
//! a child of runtime_integration_tests so its exact owner600 signed plan and
//! native helpers are reused. Run this ignored test BEFORE the original-wallet
//! migration driver, with --test-threads=1. No writable wallet/signing state is
//! cloned; failed restored state and fault evidence remain in a fresh sibling.
use super::*;
use crate::{
    Wallet, WalletError,
    runtime_daemon::{PublicCacheState, RuntimeError},
    runtime_ipc::SyncPhase,
};
use zeroize::Zeroizing;

fn copied_pin(pin: &PinnedFile) -> PinnedFile {
    PinnedFile {
        path: pin.path.clone(),
        sha256: pin.sha256.clone(),
    }
}

fn restored_plan(original: &Plan, evidence: &Path, public: &Path) -> Plan {
    let wallet = evidence.join("guarded-wallet");
    let keyring = evidence.join("guarded-keyring");
    let mut config: Value = checked(
        serde_json::from_slice(&read600(&original.recipient_config.path, 65536)),
        "SEED_RESTORE_CONFIG_CODEC",
    );
    config["wallet_dir"] = json!(wallet);
    config["keyring_dir"] = json!(keyring);
    config["public_pages_v2"] = json!(public);
    let raw = checked(serde_json::to_vec(&config), "SEED_RESTORE_CONFIG_CODEC");
    let path = evidence.join("guarded.config.json");
    write600(&path, &raw);
    let plan = Plan {
        schema: original.schema.clone(),
        fixture_directory: original.fixture_directory.clone(),
        recipient_config: PinnedFile {
            path,
            sha256: hex::encode(Sha256::digest(&raw)),
        },
        native_observer: copied_pin(&original.native_observer),
        engine_genesis: copied_pin(&original.engine_genesis),
        crypto_profile: copied_pin(&original.crypto_profile),
        crypto_lock: copied_pin(&original.crypto_lock),
        verification_key: copied_pin(&original.verification_key),
        cargo_lock: copied_pin(&original.cargo_lock),
        schedule: copied_pin(&original.schedule),
        manifest: copied_pin(&original.manifest),
        recipient_wallet: wallet,
        recipient_keyring: keyring,
        history_cache: original.history_cache.clone(),
        evidence_directory: evidence.to_path_buf(),
        heights: original.heights,
        receipt_heights: original.receipt_heights,
        recipient_amount_per_payment: original.recipient_amount_per_payment,
    };
    plan.check_config(&checked(
        Config::read(&plan.recipient_config.path),
        "SEED_RESTORE_CONFIG_CODEC",
    ));
    plan
}

fn guarded_daemon(
    environment: &RuntimeEnvironment,
    plan: &Plan,
    config: &Path,
    migrate: bool,
    height: u64,
    label: &str,
) {
    // Unix sockets have a short finite pathname bound. The established fixture
    // helper creates an independently owned short directory; private wallet
    // state stays in the retained evidence tree.
    let sockets = socket_directory();
    write600(&sockets.join("fixture-label"), label.as_bytes());
    let state = sockets.join("client");
    make_directory(&state);
    let socket = sockets.join("runtime.sock");
    let runtime = checked(
        environment.start_until(
            config,
            &socket,
            RuntimeOpenOptions {
                migrate_legacy: migrate,
                offline_height: migrate.then_some(height),
            },
            deadline(),
        ),
        "GENUINE_GUARDED_RUNTIME_ADMISSION_FAILED",
    );
    let client = checked(
        RuntimeClient::open(&socket, &state),
        "GUARDED_CLIENT_OPEN_FAILED",
    );
    let status = checked(client.status_details(), "GUARDED_RUNTIME_STATUS_FAILED");
    need(
        status.verified_height == height
            && status.private_scan_height == height
            && status.seed_only_guard
            && !status.contradiction_guard
            && status.sync_phase == SyncPhase::Guarded
            && !status.policy_enabled,
        "SEED_GUARD_NOT_PRESERVED_BY_PRODUCTION_RUNTIME",
    );
    // Guarded public observation must not manufacture a spendability DTO.
    if height == HEIGHT {
        let full = oracle(plan, &plan.genesis(), height);
        for payment in full.ledger().committed_payments() {
            need(
                client
                    .received_spendability(&hex::encode(payment.payment().tx_id()))
                    .is_err(),
                "GUARDED_RUNTIME_EXPOSED_SPENDABILITY",
            );
        }
    }
    checked(runtime.shutdown(), "GUARDED_RUNTIME_STOP_FAILED");
    let mut control_name = socket.as_os_str().to_owned();
    control_name.push(".control");
    need(
        !socket.exists() && !PathBuf::from(control_name).exists(),
        "GUARDED_RUNTIME_SOCKET_CLEANUP_FAILED",
    );
}

/// Warm admission may create an empty/partial replacement cache before refusing
/// restoration. Preserve that replacement too, then restore the original even
/// on a panic; never delete either tree or overwrite retained fault evidence.
struct PublicFault {
    original: PathBuf,
    retained: PathBuf,
    replacement: PathBuf,
    active: bool,
}
impl PublicFault {
    fn new(original: &Path, evidence: &Path) -> Self {
        let retained = evidence.join("retained-public-cache");
        let replacement = evidence.join("failed-replacement-public-cache");
        need(
            !retained.exists() && !replacement.exists(),
            "PUBLIC_FAULT_EVIDENCE_EXISTS",
        );
        checked(fs::rename(original, &retained), "PUBLIC_FAULT_RENAME");
        Self {
            original: original.to_path_buf(),
            retained,
            replacement,
            active: true,
        }
    }
    fn restore_inner(&mut self) -> std::io::Result<()> {
        match fs::symlink_metadata(&self.original) {
            Ok(_) => {
                if self.replacement.exists() {
                    return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
                }
                fs::rename(&self.original, &self.replacement)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(&self.retained, &self.original)?;
        self.active = false;
        Ok(())
    }
    fn restore(mut self) {
        checked(
            self.restore_inner(),
            "PUBLIC_FAULT_AUTOMATIC_RESTORE_FAILED",
        );
    }
}
impl Drop for PublicFault {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore_inner();
        }
    }
}

fn exact_guarded_notes(
    plan: &Plan,
    genesis: &ApplicationGenesis,
    public: &Path,
    full: &VerifiedReplay,
) {
    let before = plan.selected_bytes();
    let (mut wallet, mut view) = plan.wallet(genesis, public);
    let ledger = full.ledger();
    need(
        view.height() == ledger.height()
            && view.state_hash() == ledger.state_hash()
            && view.root() == ledger.root()
            && view.tree_size() == ledger.tree_size(),
        "SEED_RESTORE_NATIVE_STATE_MISMATCH",
    );
    let metadata = checked(wallet.store.metadata(), "GUARDED_PRIVATE_METADATA").clone();
    need(
        metadata.seed_only_guard
            && !metadata.contradiction_guard
            && metadata.operation_count == 0
            && metadata.receipt_count == 0
            && metadata.intent_count == 0
            && metadata.active_ordinary == 0
            && metadata.active_recovery == 0
            && metadata.completion.ordinary_open == 0
            && metadata.completion.recovery_open == 0
            && metadata.observed_floor == metadata.private_floor
            && metadata.private_floor.as_ref().is_some_and(|floor| {
                floor.height == view.height() && floor.state_hash == view.state_hash()
            })
            && metadata.public_scan_count == ledger.committed_payments().len() as u64,
        "PUBLIC_CHAIN_RECONSTRUCTED_PRIVATE_RESERVATIONS_OR_CLEARED_GUARD",
    );
    let seed = checked(wallet.store.seed_copy(), "GUARDED_PRIVATE_SEED_READ");
    let key = checked(
        SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO),
        "GUARDED_FVK_DERIVATION",
    );
    let fvk = FullViewingKey::from(&key);
    let mut positive = 0u64;
    for committed in ledger.committed_payments() {
        let payment = committed.payment();
        need(
            matches!(
                wallet.received_spendability(&mut view, &genesis.crypto(), *payment.tx_id()),
                Err(WalletError::RecoveryGuarded)
            ),
            "SEED_ONLY_WITNESS_QUERY_AUTHORIZATION_ALLOWED",
        );
        need(
            checked(
                wallet.store.operation(payment.tx_id()),
                "GUARDED_OPERATION_POINT",
            )
            .is_none(),
            "PUBLIC_PAYMENT_BECAME_PRIVATE_OPERATION",
        );
        for scope in [Scope::External, Scope::Internal] {
            for owned in payment
                .legacy()
                .expect("LEGACY_FIXTURE_REQUIRED")
                .trial_decrypt(&fvk.to_ivk(scope))
            {
                if owned.note.value().inner() == 0 {
                    continue;
                }
                positive += 1;
                let nf = owned.note.nullifier(&fvk).to_bytes();
                let saved = checked(
                    checked(wallet.store.note_data(&nf), "GUARDED_NOTE_POINT").ok_or(()),
                    "GENUINE_PUBLIC_OWNED_NOTE_NOT_RETAINED",
                );
                let position = committed.first_position() + owned.action_index as u64;
                need(
                    saved.origin == *payment.tx_id()
                        && saved.nullifier == nf
                        && saved.value == plan.recipient_amount_per_payment
                        && saved.position == Some(position)
                        && saved.commitment == payment.commitments()[owned.action_index]
                        && checked(view.commitment(position), "GUARDED_COMMITMENT_POINT")
                            == saved.commitment
                        && checked(view.spend(&nf), "GUARDED_NATIVE_SPEND_POINT")
                            == ledger.spends().get(&nf).copied()
                        && checked(wallet.store.lock_data(&nf), "GUARDED_PRIVATE_LOCK_POINT")
                            .is_none(),
                    "GUARDED_OWNED_NOTE_OR_UNKNOWN_RESERVATION_MISMATCH",
                );
                let witness = checked(view.witness(position), "GUARDED_PUBLIC_WITNESS");
                let reference = checked(ledger.tree().witness(position), "GUARDED_ORACLE_WITNESS");
                need(
                    witness.auth_path() == reference.auth_path()
                        && witness.position() == reference.position(),
                    "GUARDED_NATIVE_WITNESS_MISMATCH",
                );
            }
        }
    }
    need(
        positive == ledger.committed_payments().len() as u64,
        "GUARDED_RECIPIENT_POPULATION_MISMATCH",
    );
    let address = checked(
        crate::address::encode_address(
            &ledger.context().network,
            &fvk.address_at(zip32::DiversifierIndex::from(0u32), Scope::External),
        ),
        "GUARDED_ADDRESS_CODEC",
    );
    let request = checked(
        PaymentRequest::from_address(&address, &ledger.context().network, 1),
        "GUARDED_PAYMENT_REQUEST_CODEC",
    );
    need(
        matches!(
            wallet.select_payment(&mut view, [0x91; 32], &request),
            Err(WalletError::RecoveryGuarded)
        ),
        "SEED_ONLY_PAYMENT_AUTHORIZATION_ALLOWED",
    );
    if let Some(first) = ledger.committed_payments().get(0) {
        need(
            matches!(
                wallet.select_recovery(
                    &genesis.crypto(),
                    &mut view,
                    [0x92; 32],
                    *first.payment().tx_id()
                ),
                Err(WalletError::RecoveryGuarded)
            ),
            "SEED_ONLY_RECOVERY_AUTHORIZATION_ALLOWED",
        );
    }
    drop(view);
    drop(wallet);
    need(
        plan.selected_bytes() == before,
        "GUARDED_QUERY_OR_REFUSAL_CHANGED_SELECTED_HEAD",
    );
}

fn failed_private_admission(
    environment: &RuntimeEnvironment,
    _plan: &Plan,
    config: &Path,
    label: &str,
) {
    let sockets = socket_directory();
    write600(&sockets.join("fixture-label"), label.as_bytes());
    let socket = sockets.join("runtime.sock");
    match environment.start_until(config, &socket, RuntimeOpenOptions::default(), deadline()) {
        Err(RuntimeError::PrivateState) => {}
        Err(_) => panic!("MISSING_PRIVATE_HISTORY_WRONG_FAILURE_CLASS"),
        Ok(runtime) => {
            let _ = runtime.shutdown();
            panic!("PUBLIC_REPLAY_RECREATED_MISSING_PRIVATE_AUTHORITY");
        }
    }
    need(!socket.exists(), "FAILED_PRIVATE_ADMISSION_LEFT_SOCKET");
}

#[test]
#[ignore = "requires exact owner600 CEC_LLWR_SIGNED_FIXTURE_PLAN600 BEFORE original migration; actual native 8192-chain; root-only after G0"]
fn genuine_seed_only_restore_stays_guarded_through_runtime_migration_suffix_and_repair() {
    let original = Plan::load();
    let original_head = original.selected_bytes();
    need(
        original_head.starts_with(b"CEC-WALLET-HEAD-v1\n"),
        "SEED_EXPORT_MUST_PRECEDE_ORIGINAL_RUNTIME_MIGRATION",
    );
    // A corrected seed-only experiment retains every failed guarded restore.
    // This never replaces or rewinds the original complete wallet, nor imports
    // its private reservation history into the fresh guarded restore.
    let attempt =
        std::env::var("CEC_LLWR_SEED_RESTORE_ATTEMPT").unwrap_or_else(|_| "01".to_owned());
    need(
        matches!(attempt.as_str(), "01" | "02" | "03" | "04"),
        "FINITE_SEED_RESTORE_ATTEMPT_REQUIRED",
    );
    let evidence = original.fixture_directory.join(if attempt == "01" {
        "seed-restore-evidence".to_owned()
    } else {
        format!("seed-restore-evidence-{attempt}")
    });
    make_directory(&evidence);
    let archive = evidence.join("original-seed.age");
    {
        let legacy = checked(
            Wallet::open(&original.recipient_wallet, &original.recipient_keyring),
            "ORIGINAL_SEED_EXPORT_WALLET_OPEN",
        );
        need(
            !legacy.disk.seed_only_guard,
            "ORIGINAL_SEED_EXPORT_ALREADY_GUARDED",
        );
        checked(legacy.export_seed(&archive), "ACTUAL_ENCRYPTED_SEED_EXPORT");
    }
    read600(&archive, 65536); // ciphertext only; archive is retained owner600.
    let public = evidence.join("guarded-public");
    let restored = restored_plan(&original, &evidence, &public);
    {
        let guarded = checked(
            Wallet::restore_seed(
                &restored.recipient_wallet,
                &restored.recipient_keyring,
                &original.recipient_keyring,
                &archive,
            ),
            "ACTUAL_FRESH_GUARDED_SEED_RESTORE",
        );
        need(
            guarded.disk.seed_only_guard
                && guarded.disk.observed.is_none()
                && guarded.disk.operations.is_empty()
                && guarded.disk.receipts.is_empty(),
            "SEED_RESTORE_IMPORTED_UNKNOWN_HISTORY",
        );
    }
    let original_identity = Zeroizing::new(read600(
        &original.recipient_keyring.join("identity.txt"),
        256,
    ));
    let new_identity = Zeroizing::new(read600(
        &restored.recipient_keyring.join("identity.txt"),
        256,
    ));
    need(
        original_identity.as_slice() != new_identity.as_slice(),
        "SEED_RESTORE_REUSED_WRAPPING_IDENTITY",
    );
    drop(original_identity);
    drop(new_identity);
    let environment = checked(
        RuntimeEnvironment::load_until(&restored.recipient_config.path, deadline()),
        "ACTUAL_SEED_RUNTIME_ENVIRONMENT",
    );
    guarded_daemon(
        &environment,
        &restored,
        &restored.recipient_config.path,
        true,
        PREFIX,
        "migration-sockets",
    );
    let genesis = restored.genesis();
    exact_guarded_notes(
        &restored,
        &genesis,
        &public,
        &oracle(&restored, &genesis, PREFIX),
    );
    // Genuine native suffixes, each <=2048 heights, followed by bounded actual
    // private scan and one protected joint selection; guard is never waived.
    for target in [6144, HEIGHT] {
        apply_suffix(&restored, &genesis, &public, target);
        exact_guarded_notes(
            &restored,
            &genesis,
            &public,
            &oracle(&restored, &genesis, target),
        );
    }
    guarded_daemon(
        &environment,
        &restored,
        &restored.recipient_config.path,
        false,
        HEIGHT,
        "warm-sockets",
    );
    let selected = restored.selected_bytes();
    {
        let (mut wallet, view) = restored.wallet(&genesis, &public);
        drop(view);
        let start = checked(
            wallet.begin_runtime_suffix(&genesis, &public),
            "GUARDED_SUFFIX_START",
        );
        need(
            start
                .replay_with_cancel(
                    &genesis,
                    &public,
                    &restored.native_observer.path,
                    &restored.engine_genesis.path,
                    &restored.history_cache,
                    HEIGHT - 1,
                    cancelled(),
                    deadline(),
                )
                .is_err(),
            "GUARDED_NATIVE_HEIGHT_REWIND_ACCEPTED",
        );
    }
    need(
        restored.selected_bytes() == selected,
        "REJECTED_NATIVE_REWIND_CHANGED_HEAD",
    );
    let manifest = {
        let store = restored.store(&genesis);
        let private = checked(
            checked(store.joint_head(), "GUARDED_REAL_HEAD").private_selection(),
            "GUARDED_PRIVATE_SELECTION",
        );
        restored
            .root()
            .join("objects")
            .join(hex::encode(private.manifest_cipher_sha))
    };
    for (source, label) in [
        (
            restored.recipient_keyring.join("current-head"),
            "absent-head",
        ),
        (
            restored.recipient_keyring.join("identity.txt"),
            "absent-wrapping-identity",
        ),
        (manifest, "absent-private-manifest"),
    ] {
        let retained = evidence.join(format!("{label}.retained"));
        let hidden = RetainedRename::new(&source, &retained);
        failed_private_admission(
            &environment,
            &restored,
            &restored.recipient_config.path,
            label,
        );
        need(
            environment
                .repair_cache(
                    &restored.recipient_config.path,
                    &evidence.join(format!("{label}-repair")),
                    deadline(),
                )
                .is_err(),
            "DERIVED_CACHE_REPAIR_RECREATED_PRIVATE_HISTORY",
        );
        hidden.restore();
        need(
            restored.selected_bytes() == selected,
            "PRIVATE_HISTORY_FAULT_CHANGED_HEAD",
        );
    }
    let hidden_public = PublicFault::new(&public, &evidence);
    let socket = socket_directory().join("runtime.sock");
    match environment.start_until(
        &restored.recipient_config.path,
        &socket,
        RuntimeOpenOptions::default(),
        deadline(),
    ) {
        Err(RuntimeError::PublicCacheRepairRequired) => {}
        Err(_) => panic!("MISSING_DERIVED_CACHE_WRONG_FAILURE_CLASS"),
        Ok(runtime) => {
            let _ = runtime.shutdown();
            panic!("MISSING_DERIVED_CACHE_ACCEPTED");
        }
    }
    let repaired = evidence.join("repaired-public-cache");
    let report = checked(
        environment.repair_cache(&restored.recipient_config.path, &repaired, deadline()),
        "GENUINE_GUARDED_PUBLIC_CACHE_REPAIR",
    );
    need(
        report.verified_height == HEIGHT
            && matches!(report.public_cache, PublicCacheState::Verified)
            && restored.selected_bytes() == selected,
        "PUBLIC_CACHE_REPAIR_CHANGED_GUARDED_PRIVATE_AUTHORITY",
    );
    hidden_public.restore();
    let repaired_config = restored.config_variant("guarded-repaired", &repaired);
    exact_guarded_notes(
        &restored,
        &genesis,
        &repaired,
        &oracle(&restored, &genesis, HEIGHT),
    );
    guarded_daemon(
        &environment,
        &restored,
        &repaired_config,
        false,
        HEIGHT,
        "repaired-sockets",
    );
    need(
        original.selected_bytes() == original_head,
        "SEED_TEST_CHANGED_ORIGINAL_PRIVATE_HISTORY",
    );
    write600(
        &evidence.join("result.json"),
        &checked(
            serde_json::to_vec(&json!({
                "schema":"cec-llwr-seed-restore-component-v1", "status":"PASS", "signed_heights":HEIGHT,
                "public_payment_count":4, "owned_positive_note_count":4, "seed_only_guard_preserved":true,
                "private_reservations_reconstructed":false, "native_height_rewind_refused":true,
                "private_history_loss_refused":true, "derived_public_cache_repair_verified":true,
                "validator_signing_history_loss":"NOT_COVERED_BY_WALLET_SEED_FIXTURE"
            })),
            "SEED_COMPONENT_RESULT_CODEC",
        ),
    );
}

// PRIVATE candidate only: appended to this existing cfg(test) child module.
// No old wallet/keyring is opened; no native network or monetary proof is created.
mod warm_work_qualification {
    use super::*;
    use cec_abci::incremental::CompletedReplay;
    use std::collections::{BTreeMap, BTreeSet};
    const FILTER: &str = "runtime_integration_tests::seed_restore_tests::warm_work_qualification::genuine_paired_warm_work_and_retained_v2_global_digest";
    const COMPONENT: &str = "SOURCE20-G3-05-OFFLINE-01";
    const PLAN: &str = "CEC_LLWR_WARM_WORK_PLAN600";
    const EXPECTED_COMPILED_PATHS: &[&str] = &[
        ".cargo/config.toml",
        "Cargo.lock",
        "Cargo.toml",
        "crates/cec-abci/Cargo.toml",
        "crates/cec-abci/src/application.rs",
        "crates/cec-abci/src/application/recovery_v2_tests.rs",
        "crates/cec-abci/src/audit.rs",
        "crates/cec-abci/src/bin/node.rs",
        "crates/cec-abci/src/bin/probe.rs",
        "crates/cec-abci/src/callback_metrics.rs",
        "crates/cec-abci/src/candidate_cache.rs",
        "crates/cec-abci/src/candidate_cache_genuine_tests.rs",
        "crates/cec-abci/src/cli.rs",
        "crates/cec-abci/src/generation.rs",
        "crates/cec-abci/src/genesis.rs",
        "crates/cec-abci/src/incremental.rs",
        "crates/cec-abci/src/joint_head.rs",
        "crates/cec-abci/src/lib.rs",
        "crates/cec-abci/src/native.rs",
        "crates/cec-abci/src/observer.rs",
        "crates/cec-abci/src/p1_tests.rs",
        "crates/cec-abci/src/probe.rs",
        "crates/cec-abci/src/transport.rs",
        "crates/cec-abci/src/transport_dispatch_tests.rs",
        "crates/cec-abci/src/transport_fifo_tests.rs",
        "crates/cec-api/Cargo.toml",
        "crates/cec-api/src/http.rs",
        "crates/cec-api/src/http_bench.rs",
        "crates/cec-api/src/lib.rs",
        "crates/cec-core/Cargo.toml",
        "crates/cec-core/src/certificate.rs",
        "crates/cec-core/src/certificate_cache.rs",
        "crates/cec-core/src/certificate_cache_tests.rs",
        "crates/cec-core/src/cj.rs",
        "crates/cec-core/src/lib.rs",
        "crates/cec-core/src/protocol.rs",
        "crates/cec-core/src/recovery.rs",
        "crates/cec-core/src/recovery_v2.rs",
        "crates/cec-core/src/wire.rs",
        "crates/cec-crypto/Cargo.toml",
        "crates/cec-crypto/src/anchor_hint.rs",
        "crates/cec-crypto/src/lib.rs",
        "crates/cec-crypto/src/tests.rs",
        "crates/cec-crypto/src/timings.rs",
        "crates/cec-crypto/src/tree.rs",
        "crates/cec-crypto/src/tree_pages.rs",
        "crates/cec-crypto/src/tree_tests.rs",
        "crates/cec-crypto/src/verification.rs",
        "crates/cec-crypto/src/verification_tests.rs",
        "crates/cec-ledger/Cargo.toml",
        "crates/cec-ledger/src/descriptor.rs",
        "crates/cec-ledger/src/lib.rs",
        "crates/cec-ledger/src/optimization_tests.rs",
        "crates/cec-ledger/src/page_store.rs",
        "crates/cec-ledger/src/paged_state.rs",
        "crates/cec-ledger/src/recovery_v2.rs",
        "crates/cec-ledger/src/recovery_v2_tests.rs",
        "crates/cec-ledger/src/state_view.rs",
        "crates/cec-store/Cargo.toml",
        "crates/cec-store/src/backlog_tests.rs",
        "crates/cec-store/src/codec.rs",
        "crates/cec-store/src/events.rs",
        "crates/cec-store/src/forensic_tests.rs",
        "crates/cec-store/src/guard.rs",
        "crates/cec-store/src/identity.rs",
        "crates/cec-store/src/lib.rs",
        "crates/cec-store/src/nsr_backlog_tests.rs",
        "crates/cec-store/src/performance.rs",
        "crates/cec-store/src/recovery_tests.rs",
        "crates/cec-store/src/recovery_v2_tests.rs",
        "crates/cec-store/src/startup_identity_tests.rs",
        "crates/cec-store/src/storage_metrics.rs",
        "crates/cec-store/src/storage_metrics_tests.rs",
        "crates/cec-store/src/tests.rs",
        "crates/cec-store/src/validation.rs",
        "crates/cec-store/src/validation_tests.rs",
        "crates/cec-store/src/writer.rs",
        "crates/cec-wallet/Cargo.toml",
        "crates/cec-wallet/examples/llwr_fixture_support/trust_inputs.rs",
        "crates/cec-wallet/examples/llwr_runtime_recovery.rs",
        "crates/cec-wallet/src/address.rs",
        "crates/cec-wallet/src/backlog_workload_value_tests.rs",
        "crates/cec-wallet/src/bench_events.rs",
        "crates/cec-wallet/src/bin/wallet.rs",
        "crates/cec-wallet/src/cli.rs",
        "crates/cec-wallet/src/dependent_workload_value_tests.rs",
        "crates/cec-wallet/src/indexed_store.rs",
        "crates/cec-wallet/src/lib.rs",
        "crates/cec-wallet/src/migration_negative_tests.rs",
        "crates/cec-wallet/src/migration_v2.rs",
        "crates/cec-wallet/src/note_shapes.rs",
        "crates/cec-wallet/src/populated_migration_tests.rs",
        "crates/cec-wallet/src/privacy_scan_collector_loss_namespace.rs",
        "crates/cec-wallet/src/privacy_scan_formed_withholding_namespace.rs",
        "crates/cec-wallet/src/privacy_scan_publication.rs",
        "crates/cec-wallet/src/privacy_scan_publication_namespace.rs",
        "crates/cec-wallet/src/privacy_scan_tests.rs",
        "crates/cec-wallet/src/private_output_tests.rs",
        "crates/cec-wallet/src/profile_boundary_tests.rs",
        "crates/cec-wallet/src/proof_pool_tests.rs",
        "crates/cec-wallet/src/recovery_tests.rs",
        "crates/cec-wallet/src/runtime_actor.rs",
        "crates/cec-wallet/src/runtime_backend.rs",
        "crates/cec-wallet/src/runtime_backend_fairness_tests.rs",
        "crates/cec-wallet/src/runtime_child_persistence_tests.rs",
        "crates/cec-wallet/src/runtime_client.rs",
        "crates/cec-wallet/src/runtime_competing_tip_tests.rs",
        "crates/cec-wallet/src/runtime_contract.rs",
        "crates/cec-wallet/src/runtime_daemon.rs",
        "crates/cec-wallet/src/runtime_history.rs",
        "crates/cec-wallet/src/runtime_integration_tests.rs",
        "crates/cec-wallet/src/runtime_ipc.rs",
        "crates/cec-wallet/src/runtime_privacy_tests.rs",
        "crates/cec-wallet/src/runtime_seed_restore_tests.rs",
        "crates/cec-wallet/src/runtime_v2_additional_tests.rs",
        "crates/cec-wallet/src/runtime_v2_disposition_tests.rs",
        "crates/cec-wallet/src/secret_store.rs",
        "crates/cec-wallet/src/shape_workload_value_tests.rs",
        "crates/cec-wallet/src/tests.rs",
        "crates/cec-wallet/src/timings.rs",
        "crates/cec-wallet/src/w05_workload_value_tests.rs",
        "crates/cec-wallet/src/wallet_store.rs",
        "crates/cec-wallet/src/wallet_store_codec_tests.rs",
        "crates/cec-wallet/src/wallet_v2.rs",
        "crates/cec-wallet/src/workload_value_tests.rs",
    ];

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Asset {
        path: PathBuf,
        sha256: String,
        bytes: u64,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Corpus {
        schema: String,
        files: Vec<Asset>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        name: String,
        source_config: Asset,
        helper_build: Asset,
        helper_role: String,
        manifest: Asset,
        engine_genesis: Asset,
        native_observer: Asset,
        original_native_observer: Asset,
        crypto_profile: Asset,
        crypto_lock: Asset,
        verification_key: Asset,
        cargo_lock: Asset,
        history: PathBuf,
        closure: Asset,
        max_height: u64,
        network_hex: String,
        config_hex: String,
        genesis_hex: String,
        profile_hex: String,
        terminal_state_hash_hex: String,
        terminal_tip_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WorkPlan {
        schema: String,
        status: String,
        component_id: String,
        exact_filter: String,
        test_image: Asset,
        source_manifest: Asset,
        repository: PathBuf,
        test_build: Asset,
        test_role: String,
        compiled_inventory: Asset,
        source_files: Vec<Asset>,
        evidence_directory: PathBuf,
        whole_seconds: u64,
        command_seconds: u64,
        full_oracle_seconds: u64,
        cleanup_seconds: u64,
        signed: Fixture,
        recovery: Fixture,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RootCharge {
        schema: String,
        status: String,
        component_id: String,
        plan_sha256: String,
        exact_filter: String,
        test_image_sha256: String,
        new_initializations: u64,
        new_continuations: u64,
        kind: String,
    }
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("unique finite JSON")
                }
                fn visit_bool<E: serde::de::Error>(
                    self,
                    v: bool,
                ) -> std::result::Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| Unique(Value::Number(n)))
                        .ok_or_else(|| E::custom("NONFINITE_JSON"))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_string<E: serde::de::Error>(
                    self,
                    v: String,
                ) -> std::result::Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut out = Vec::new();
                    while let Some(Unique(v)) = a.next_element()? {
                        out.push(v);
                    }
                    Ok(Unique(Value::Array(out)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                        if out.insert(k, v).is_some() {
                            return Err(serde::de::Error::custom("DUPLICATE_JSON"));
                        }
                    }
                    Ok(Unique(Value::Object(out)))
                }
            }
            d.deserialize_any(V)
        }
    }
    fn unique(raw: &[u8]) -> Value {
        checked(serde_json::from_slice::<Unique>(raw), "WARM_UNIQUE_JSON").0
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sources {
        schema: String,
        files: BTreeMap<String, String>,
    }
    fn asset_json(a: &Asset, bound: u64, private: bool) -> Value {
        let raw = bounded_read(&a.path, bound, private);
        need(
            raw.len() as u64 == a.bytes && sha(&raw) == a.sha256,
            "WARM_JSON_ASSET_PIN",
        );
        unique(&raw)
    }
    fn source_bindings(p: &WorkPlan, end: Instant) -> BTreeMap<String, String> {
        canonical(&p.repository);
        let source: Sources = checked(
            serde_json::from_value(asset_json(&p.source_manifest, 8 * 1024 * 1024, true)),
            "WARM_SOURCE_CODEC",
        );
        let compiled: Sources = checked(
            serde_json::from_value(asset_json(&p.compiled_inventory, 8 * 1024 * 1024, true)),
            "WARM_COMPILED_CODEC",
        );
        need(
            source.schema == "cec-llwr-source-manifest-v1"
                && source.files.len() == 197
                && compiled.schema == "cec-llwr-compiled-inputs-v1"
                && compiled.files.len() == 125,
            "WARM_SOURCE_CARDINALITY",
        );
        need(
            compiled
                .files
                .iter()
                .all(|(k, v)| source.files.get(k) == Some(v))
                && compiled
                    .files
                    .keys()
                    .map(String::as_str)
                    .eq(EXPECTED_COMPILED_PATHS.iter().copied())
                && compiled
                    .files
                    .contains_key("crates/cec-wallet/src/runtime_seed_restore_tests.rs"),
            "WARM_COMPILED_SOURCE_CLOSURE",
        );
        let mut actual = BTreeMap::new();
        for a in &p.source_files {
            let relative = checked(a.path.strip_prefix(&p.repository), "WARM_SOURCE_SCOPE");
            let name = checked(relative.to_str().ok_or(()), "WARM_SOURCE_SCOPE");
            need(
                actual.insert(name.to_owned(), a.sha256.clone()).is_none(),
                "WARM_SOURCE_DUPLICATE",
            );
        }
        need(actual == source.files, "WARM_EXACT_SOURCE_MANIFEST");
        verify_asset(&p.test_build, 8 * 1024 * 1024, end);
        let build = asset_json(&p.test_build, 8 * 1024 * 1024, false);
        need(
            build["schema"] == "cec-artifact-build-v1"
                && p.test_role == "llwr_wallet_tests"
                && build["roles"][&p.test_role]["sha256"] == p.test_image.sha256
                && build["roles"][&p.test_role]["bytes"] == p.test_image.bytes
                && build["provenance"]["source_before_after_checked"] == true
                && build["provenance"]["source_manifest"] == json!(source.files)
                && build["provenance"]["source_files_sha256"] == json!(source.files),
            "WARM_IMAGE_BUILD_SOURCE_BINDING",
        );
        need(
            checked(fs::symlink_metadata(&p.test_image.path), "WARM_IMAGE_META").mode() & 0o222
                == 0,
            "WARM_IMMUTABLE_IMAGE",
        );
        source.files
    }
    fn helper_binding(
        f: &Fixture,
        source: &BTreeMap<String, String>,
        repository: &Path,
        end: Instant,
    ) {
        verify_asset(&f.helper_build, 8 * 1024 * 1024, end);
        let build = asset_json(&f.helper_build, 8 * 1024 * 1024, false);
        need(
            f.helper_role == "helper"
                && build["schema"] == "cec-artifact-build-v1"
                && build["roles"][&f.helper_role]["sha256"] == f.native_observer.sha256
                && build["roles"][&f.helper_role]["bytes"] == f.native_observer.bytes
                && checked(
                    fs::symlink_metadata(&f.native_observer.path),
                    "WARM_HELPER_META",
                )
                .mode()
                    & 0o222
                    == 0,
            "WARM_PINNED_HELPER_ROLE",
        );
        for name in [
            "tools/engine-observer/main.go",
            "artifacts/abci-observer-lock.json",
        ] {
            need(
                build["provenance"]["source_manifest"][name].as_str()
                    == source.get(name).map(String::as_str)
                    && source.contains_key(name),
                "WARM_HELPER_CURRENT_SOURCE_COMPATIBILITY",
            );
        }
        let lock_raw = bounded_read(
            &repository.join("artifacts/abci-observer-lock.json"),
            65536,
            false,
        );
        need(
            source.get("artifacts/abci-observer-lock.json") == Some(&sha(&lock_raw)),
            "WARM_CURRENT_LOCK_PIN",
        );
        let lock = unique(&lock_raw);
        need(
            lock["binary_sha256"] == f.native_observer.sha256
                && lock["sources_sha256"]["tools/engine-observer/main.go"].as_str()
                    == source
                        .get("tools/engine-observer/main.go")
                        .map(String::as_str)
                && lock["engine_lock_sha256"].as_str()
                    == source
                        .get("artifacts/abci-engine-lock.json")
                        .map(String::as_str),
            "WARM_LOCKED_HELPER_DEPENDENCIES",
        );
    }
    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }
    fn hash_text(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    }
    fn bounded_read(path: &Path, bound: u64, private: bool) -> Vec<u8> {
        bounded_read_modes(path, bound, if private { Some(&[0o600]) } else { None })
    }
    fn source_config_read(path: &Path) -> Vec<u8> {
        bounded_read_modes(path, 65536, Some(&[0o400, 0o600]))
    }
    fn bounded_read_modes(path: &Path, bound: u64, modes: Option<&[u32]>) -> Vec<u8> {
        canonical(path);
        let mut f = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(path),
            "WARM_INPUT_OPEN",
        );
        let a = checked(f.metadata(), "WARM_INPUT_META");
        need(
            a.is_file()
                && a.uid() == unsafe { libc::geteuid() }
                && a.len() <= bound
                && a.mode() & 0o022 == 0
                && modes.map_or(true, |allowed| allowed.contains(&(a.mode() & 0o777))),
            "WARM_INPUT_METADATA",
        );
        let mut raw = Vec::new();
        checked(
            (&mut f).take(a.len() + 1).read_to_end(&mut raw),
            "WARM_INPUT_READ",
        );
        let b = checked(f.metadata(), "WARM_INPUT_META");
        let named = checked(fs::symlink_metadata(path), "WARM_INPUT_META");
        need(
            raw.len() as u64 == a.len() && same(&a, &b) && same(&b, &named),
            "WARM_INPUT_CHANGED",
        );
        raw
    }
    fn verify_asset(a: &Asset, bound: u64, end: Instant) {
        need(
            hash_text(&a.sha256) && a.bytes > 0 && a.bytes <= bound && Instant::now() < end,
            "WARM_ASSET_BOUND",
        );
        canonical(&a.path);
        let mut f = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&a.path),
            "WARM_ASSET_OPEN",
        );
        let m = checked(f.metadata(), "WARM_ASSET_META");
        need(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o022 == 0
                && m.len() == a.bytes,
            "WARM_ASSET_META",
        );
        let mut digest = Sha256::new();
        let mut total = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            need(Instant::now() < end, "WARM_WHOLE_DEADLINE");
            let n = checked(f.read(&mut buffer), "WARM_ASSET_READ");
            if n == 0 {
                break;
            }
            total = checked(total.checked_add(n as u64).ok_or(()), "WARM_ASSET_GROWTH");
            need(total <= a.bytes, "WARM_ASSET_GROWTH");
            digest.update(&buffer[..n]);
        }
        let last = checked(f.metadata(), "WARM_ASSET_META");
        let named = checked(fs::symlink_metadata(&a.path), "WARM_ASSET_META");
        need(
            total == a.bytes
                && same(&m, &last)
                && same(&last, &named)
                && hex::encode(digest.finalize()) == a.sha256,
            "WARM_ASSET_CHANGED",
        );
    }
    fn pins(f: &Fixture) -> [&Asset; 9] {
        [
            &f.source_config,
            &f.manifest,
            &f.engine_genesis,
            &f.native_observer,
            &f.original_native_observer,
            &f.crypto_profile,
            &f.crypto_lock,
            &f.verification_key,
            &f.cargo_lock,
        ]
    }
    fn config(f: &Fixture) -> Config {
        let raw = source_config_read(&f.source_config.path);
        need(sha(&raw) == f.source_config.sha256, "WARM_CONFIG_PIN");
        let c: Config = checked(serde_json::from_slice(&raw), "WARM_CONFIG_CODEC");
        need(
            c.engine_genesis_file == f.engine_genesis.path
                && c.expected_engine_sha256 == f.engine_genesis.sha256
                && c.expected_config_hash == f.config_hex
                && c.native_observer == f.original_native_observer.path
                && c.crypto_profile == f.crypto_profile.path
                && c.crypto_lock == f.crypto_lock.path
                && c.verification_key == f.verification_key.path
                && c.cargo_lock == f.cargo_lock.path,
            "WARM_CONFIG_TRUST_PATHS",
        );
        need(
            f.history != c.wallet_dir
                && f.history != c.keyring_dir
                && !f.history.starts_with(&c.wallet_dir)
                && !f.history.starts_with(&c.keyring_dir),
            "WARM_HISTORY_PRIVATE_SCOPE",
        );
        c
    }
    fn check_fixture(f: &Fixture, end: Instant) {
        owner_directory(&f.history);
        for a in pins(f) {
            verify_asset(
                a,
                if a.path == f.native_observer.path || a.path == f.original_native_observer.path {
                    1024 * 1024 * 1024
                } else {
                    8 * 1024 * 1024
                },
                end,
            );
        }
        verify_asset(&f.closure, 8 * 1024 * 1024, end);
        let closure: Corpus = checked(
            serde_json::from_value(asset_json(&f.closure, 8 * 1024 * 1024, true)),
            "WARM_CORPUS_CODEC",
        );
        need(
            closure.schema == "cec-llwr-warm-public-corpus-v1"
                && closure.files.len() == (2 * f.max_height) as usize,
            "WARM_CORPUS_COUNT",
        );
        let c = config(f);
        let manifest = asset_json(&f.manifest, 8 * 1024 * 1024, false);
        if f.name == "signed8192" {
            need(
                manifest["schema"] == "cec-llwr-signed-history-fixture-v1"
                    && manifest["heights"] == 8192
                    && manifest["validators"] == 4
                    && manifest["signing_keys_persisted"] == false
                    && manifest["engine_genesis_sha256"] == f.engine_genesis.sha256
                    && manifest["config_hash_hex"] == f.config_hex,
                "WARM_ORIGINAL_SIGNED_MANIFEST",
            );
        } else {
            let run = checked(
                f.manifest.path.parent().ok_or(()),
                "WARM_ORIGINAL_RUN_PARENT",
            );
            let helper = &manifest["binaries"]["helper"];
            need(
                helper["sha256"] == f.original_native_observer.sha256
                    && run.join(checked(
                        helper["file"].as_str().ok_or(()),
                        "WARM_ORIGINAL_HELPER_ROLE",
                    )) == f.original_native_observer.path,
                "WARM_ORIGINAL_NATIVE_HELPER_ROLE",
            );
            let roster = checked(
                manifest["validators"].as_array().ok_or(()),
                "WARM_ORIGINAL_ROSTER",
            );
            need(
                roster.len() == 4
                    && roster
                        .iter()
                        .enumerate()
                        .all(|(i, r)| r["operator_id"] == format!("v{i:03}")),
                "WARM_ORIGINAL_ROSTER",
            );
            for a in [
                &f.source_config,
                &f.engine_genesis,
                &f.crypto_profile,
                &f.crypto_lock,
                &f.verification_key,
                &f.cargo_lock,
            ] {
                let relative = checked(a.path.strip_prefix(run), "WARM_ORIGINAL_TRUST_SCOPE");
                let key = checked(relative.to_str().ok_or(()), "WARM_ORIGINAL_TRUST_SCOPE");
                need(
                    manifest["immutable_files_sha256"][key] == a.sha256,
                    "WARM_ORIGINAL_IMMUTABLE_TRUST",
                );
            }
        }
        let mut names = BTreeSet::new();
        for a in &closure.files {
            need(
                !a.path.starts_with(&c.wallet_dir)
                    && !a.path.starts_with(&c.keyring_dir)
                    && names.insert(a.path.clone()),
                "WARM_CORPUS_PRIVATE_OR_DUPLICATE",
            );
            verify_asset(a, 64 * 1024 * 1024, end);
        }
        for h in 1..=f.max_height {
            for kind in ["block", "commit"] {
                need(
                    names.contains(&f.history.join(format!("{kind}-{h}.json"))),
                    "WARM_CORPUS_GAP",
                );
            }
        }
    }
    fn load() -> (WorkPlan, String, Instant) {
        let path = PathBuf::from(checked(std::env::var(PLAN), "WARM_PLAN_REQUIRED"));
        let raw = bounded_read(&path, 65536, true);
        let digest = sha(&raw);
        need(
            digest
                == checked(
                    std::env::var("CEC_LLWR_WARM_WORK_PLAN_SHA256"),
                    "WARM_PLAN_SHA_REQUIRED",
                ),
            "WARM_PLAN_PIN",
        );
        let p: WorkPlan = checked(serde_json::from_slice(&raw), "WARM_PLAN_CODEC");
        need(
            p.schema == "cec-llwr-g3-05-work-plan-v1"
                && p.status == "READY_NOT_RUN"
                && p.component_id == COMPONENT
                && p.exact_filter == FILTER
                && p.whole_seconds == 3600
                && p.command_seconds == 300
                && p.full_oracle_seconds == 1800
                && p.cleanup_seconds == 150
                && p.signed.name == "signed8192"
                && p.signed.max_height == 8192
                && p.recovery.name == "retained-v2-heal"
                && p.recovery.max_height == 5,
            "WARM_PLAN_CONTRACT",
        );
        owner_directory(&p.evidence_directory);
        need(
            !p.evidence_directory.join("once.json").exists(),
            "WARM_ONCE_EXISTS",
        );
        let end = Instant::now() + Duration::from_secs(p.whole_seconds);
        need(
            checked(std::env::current_exe(), "WARM_CURRENT_EXE") == p.test_image.path,
            "WARM_EXACT_IMAGE_PATH",
        );
        verify_asset(&p.test_image, 1024 * 1024 * 1024, end);
        need(
            !p.source_files.is_empty() && p.source_files.len() <= 256,
            "WARM_SOURCE_COUNT",
        );
        let mut seen = BTreeSet::new();
        for a in &p.source_files {
            need(seen.insert(&a.path), "WARM_SOURCE_DUPLICATE");
            verify_asset(a, 8 * 1024 * 1024, end);
        }
        verify_asset(&p.source_manifest, 8 * 1024 * 1024, end);
        verify_asset(&p.compiled_inventory, 8 * 1024 * 1024, end);
        let charge_path = PathBuf::from(checked(
            std::env::var("CEC_LLWR_WARM_WORK_ROOT_CHARGE600"),
            "WARM_ROOT_CHARGE_REQUIRED",
        ));
        let charge: RootCharge = checked(
            serde_json::from_slice(&bounded_read(&charge_path, 65536, true)),
            "WARM_ROOT_CHARGE_CODEC",
        );
        need(
            charge.schema == "cec-llwr-warm-work-root-charge-v1"
                && charge.status == "ROOT_CHARGED"
                && charge.component_id == p.component_id
                && charge.plan_sha256 == digest
                && charge.exact_filter == FILTER
                && charge.test_image_sha256 == p.test_image.sha256
                && charge.kind == "offline_component"
                && charge.new_initializations == 0
                && charge.new_continuations == 0,
            "WARM_ROOT_CHARGE_BINDING",
        );
        for f in [&p.signed, &p.recovery] {
            need(
                [
                    &f.network_hex,
                    &f.config_hex,
                    &f.genesis_hex,
                    &f.profile_hex,
                    &f.terminal_state_hash_hex,
                    &f.terminal_tip_hex,
                ]
                .into_iter()
                .all(|s| hash_text(s)),
                "WARM_CONTEXT_IDS",
            );
            check_fixture(f, end);
        }
        let source = source_bindings(&p, end);
        for f in [&p.signed, &p.recovery] {
            helper_binding(f, &source, &p.repository, end);
        }
        (p, digest, end)
    }
    fn command_end(end: Instant) -> Instant {
        let t = Instant::now() + Duration::from_secs(300);
        need(Instant::now() < end, "WARM_WHOLE_DEADLINE");
        t.min(end)
    }
    macro_rules! numbers { ($s:expr;$($f:ident),+)=>{{let w=$s;json!({$(stringify!($f):w.$f),+})}}; }
    fn private(w: crate::indexed_store::Work) -> Value {
        numbers!(w;objects_read,objects_written,ciphertext_read,ciphertext_written,syncs,index_pages_decoded,records_decoded,manifests_decoded,plaintext_decrypted,plaintext_encrypted,encryption_calls,head_reads,head_bytes_read,job_files_read,job_read_bytes,job_files_written,job_written_bytes,job_file_sync_attempts,job_directory_sync_attempts)
    }
    fn tree(w: cec_crypto::tree_pages::TreePageWork) -> Value {
        numbers!(w;pages_read,bytes_read,pages_written,bytes_written,object_hash_calls,orchard_hash_calls,cache_hits,cache_misses,cache_evictions,synchronous_flushes,directory_flush_attempts,directory_flushes,witnesses)
    }
    fn index(w: cec_ledger::page_store::Work) -> Value {
        json!({"counters":numbers!(w;object_reads,object_writes,temporary_files_created,objects_published,publication_reuses,bytes_read,bytes_written,serialized_bytes,pages_decoded,cache_hits,cache_evictions,syncs),"gauges":numbers!(w;cache_encoded_bytes,maximum_cache_encoded_bytes)})
    }
    fn recovery(w: cec_ledger::paged_state::PagedLedgerWork) -> Value {
        numbers!(w;recovery_rows_loaded,recovery_encoded_bytes_loaded,recovery_digest_bytes,touched_seals_loaded)
    }
    fn crypto(g: &ApplicationGenesis) -> Value {
        numbers!(g.crypto().verification_stats();requests,parses,cold_reparses,input_copies,state_rechecks,proof_checks,authorization_checks,proof_ns,authorization_ns,hits,misses,joins,priority_fallbacks,evictions,queue_waits,queue_wait_ns)
    }
    fn persistent(w: &WalletV2, g: &ApplicationGenesis) -> Value {
        json!({"private":private(w.store.work()),"joint_head":checked(serde_json::to_value(checked(w.store.joint_head(),"WARM_HEAD").work()),"WARM_HEAD_COUNTERS"),"crypto":crypto(g)})
    }
    fn snap(w: &WalletV2, v: &VerifiedIncremental, g: &ApplicationGenesis) -> Value {
        json!({"private":private(w.store.work()),"joint_head":checked(serde_json::to_value(checked(w.store.joint_head(),"WARM_HEAD").work()),"WARM_HEAD_COUNTERS"),"index":v.index_work().into_iter().map(index).collect::<Vec<_>>(),"evidence":index(v.evidence_work()),"selected_tree":tree(checked(v.tree_work(),"WARM_TREE_COUNTERS")),"selected_tree_unknown_attempts":v.selected_tree_work_unknown_attempts(),"crypto":crypto(g)})
    }
    // Numeric deltas only for actual monotone counters. Cache sizes are final
    // gauges, not subtracted or mistaken for peak resident memory.
    fn delta(a: &Value, b: &Value) -> Value {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => Value::Object(
                y.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            if k == "gauges" {
                                v.clone()
                            } else {
                                delta(checked(x.get(k).ok_or(()), "WARM_COUNTER_SHAPE"), v)
                            },
                        )
                    })
                    .collect(),
            ),
            (Value::Array(x), Value::Array(y)) => {
                need(x.len() == y.len(), "WARM_COUNTER_SHAPE");
                Value::Array(x.iter().zip(y).map(|(a, b)| delta(a, b)).collect())
            }
            _ => json!(checked(
                checked(b.as_u64().ok_or(()), "WARM_COUNTER_NUMBER")
                    .checked_sub(checked(a.as_u64().ok_or(()), "WARM_COUNTER_NUMBER"))
                    .ok_or(()),
                "WARM_COUNTER_REWIND"
            )),
        }
    }
    // Persistent scopes contain only monotone counters, never gauges or reset
    // public-view lifetimes. The inclusive interval must partition exactly at
    // the actual immediately-pre-scan counter snapshot.
    fn sum(a: &Value, b: &Value) -> Value {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                need(x.len() == y.len(), "WARM_COUNTER_SHAPE");
                Value::Object(
                    x.iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                sum(v, checked(y.get(k).ok_or(()), "WARM_COUNTER_SHAPE")),
                            )
                        })
                        .collect(),
                )
            }
            _ => json!(checked(
                checked(a.as_u64().ok_or(()), "WARM_COUNTER_NUMBER")
                    .checked_add(checked(b.as_u64().ok_or(()), "WARM_COUNTER_NUMBER"))
                    .ok_or(()),
                "WARM_COUNTER_OVERFLOW"
            )),
        }
    }
    fn completed(c: &CompletedReplay) -> Value {
        let t = c.candidate_tree_work();
        let n = c.work();
        json!({"source_height":c.source_height(),"height":c.height(),"native":numbers!(n;verifier_pin_files,verifier_pin_bytes,verifier_pin_ns,native_files,native_bytes,native_commits,checkpoints,entry_bytes,proof_checks,authorization_checks),"history_counters_complete":n.history_counters_complete,"recovery":recovery(c.ledger_work()),"index":c.index_work().into_iter().map(index).collect::<Vec<_>>(),"evidence":index(c.evidence_work()),"selected_tree":tree(checked(c.tree_work(),"WARM_TREE_COUNTERS")),"selected_tree_unknown_attempts":c.selected_tree_work_unknown_attempts(),"candidate_tree":{"known":tree(t.known),"attempts":t.attempts,"unknown_attempts":t.unknown_attempts}})
    }
    fn row(log: &mut File, phase: &str, started: Instant, value: Value) {
        row_elapsed(log, phase, started.elapsed(), value)
    }
    fn row_elapsed(log: &mut File, phase: &str, elapsed: Duration, value: Value) {
        let value = json!({"schema":"cec-llwr-g3-05-work-row-v1","phase":phase,"elapsed_ns":elapsed.as_nanos().to_string(),"work":value,"unavailable":{"physical_read_bytes":null,"physical_write_bytes":null,"peak_rss_bytes":null,"reason":"logical application counters do not measure physical IO or RSS; outer process resources remain separate","decryption_calls":null,"decryption_calls_reason":"private engine exposes decrypted plaintext bytes, not native decryption call count"}});
        let mut raw = checked(serde_json::to_vec(&value), "WARM_METRIC_CODEC");
        need(raw.len() <= 65536, "WARM_METRIC_BOUND");
        raw.push(b'\n');
        checked(log.write_all(&raw), "WARM_METRIC_WRITE");
        checked(log.sync_all(), "WARM_METRIC_SYNC");
    }
    struct Observer {
        wallet: PathBuf,
        keyring: PathBuf,
        objects: PathBuf,
        pages: PathBuf,
        id: Id,
    }
    impl Observer {
        fn reopen(&self, g: &ApplicationGenesis) -> (WalletV2, VerifiedIncremental) {
            let c = g.ledger().context();
            let context = Context {
                network: c.network,
                config: c.config,
                genesis: g.ledger().genesis_hash(),
                profile: c.profile,
            };
            let head = checked(
                OpenedJointHead::open(
                    &self.keyring,
                    &self.objects.join("objects"),
                    context,
                    self.id,
                ),
                "WARM_REAL_HEAD_OPEN",
            );
            let store = checked(
                WalletStore::open_joint(&self.objects, head),
                "WARM_REAL_PRIVATE_OPEN",
            );
            let v = checked(
                VerifiedIncremental::restore(
                    g,
                    checked(store.joint_head(), "WARM_HEAD"),
                    &self.pages,
                ),
                "WARM_ROOTED_RESTORE",
            );
            (WalletV2::from_store(store), v)
        }
        fn create(
            f: &Fixture,
            g: &ApplicationGenesis,
            dir: &Path,
            height: u64,
            end: Instant,
            log: &mut File,
        ) -> Self {
            let started = Instant::now();
            make_directory(dir);
            let wallet = dir.join("wallet");
            let keyring = dir.join("keyring");
            drop(checked(
                Wallet::create(
                    &wallet,
                    &keyring,
                    g.ledger().context().network,
                    g.ledger().context().profile,
                ),
                "WARM_FRESH_UNFUNDED_WALLET",
            ));
            let objects = wallet.join("indexed-objects-v2");
            make_directory(&objects);
            make_directory(&objects.join("objects"));
            let pages = dir.join("public");
            let mut locked = checked(
                crate::migration_v2::LockedLegacySource::open(&wallet, &keyring),
                "WARM_FRESH_LEGACY_OPEN",
            );
            let id = checked(locked.prepare_wallet_identity(), "WARM_FRESH_ID");
            let source = checked(locked.release(), "WARM_LEASE_RELEASE");
            let c = g.ledger().context();
            let context = Context {
                network: c.network,
                config: c.config,
                genesis: g.ledger().genesis_hash(),
                profile: c.profile,
            };
            let head = checked(
                OpenedJointHead::open_for_migration(
                    &keyring,
                    &objects.join("objects"),
                    context,
                    id,
                    source.expected_anchor_sha(),
                ),
                "WARM_REAL_MIGRATION_LEASE",
            );
            let replay = checked(
                incremental::bootstrap_with_cancel(
                    g,
                    &head,
                    &pages,
                    &f.native_observer.path,
                    &f.engine_genesis.path,
                    &f.history,
                    height,
                    cancelled(),
                    command_end(end),
                ),
                "WARM_NATIVE_BOOTSTRAP",
            );
            let setup = completed(&replay);
            let engine = checked(
                IndexedStore::stage_joint_migration(&objects, head, source.original_ciphertext()),
                "WARM_EMPTY_STAGE",
            );
            let (mut w, v) = checked(
                WalletV2::migrate(source, engine, &g.crypto(), g, replay, &pages),
                "WARM_REAL_EMPTY_MIGRATION",
            );
            empty(&mut w, &v);
            row(
                log,
                &format!("{}:setup_bootstrap", f.name),
                started,
                json!({"completed":setup,"selected_lifetimes":snap(&w,&v,g)}),
            );
            drop(v);
            drop(w);
            Self {
                wallet,
                keyring,
                objects,
                pages,
                id,
            }
        }
    }
    fn empty(w: &mut WalletV2, v: &VerifiedIncremental) {
        let m = checked(w.store.metadata(), "WARM_METADATA");
        need(
            m.operation_count == 0
                && m.receipt_count == 0
                && m.intent_count == 0
                && m.active_ordinary == 0
                && m.active_recovery == 0
                && m.private_floor
                    .as_ref()
                    .is_some_and(|x| x.height == v.height() && x.state_hash == v.state_hash()),
            "WARM_FIXED_EMPTY_ACTIVE",
        );
        let p = checked(w.store.note_candidates(None, 1), "WARM_OWNED_NOTE_ABSENCE");
        need(
            p.rows.is_empty() && p.next.is_none(),
            "WARM_OBSERVER_UNEXPECTED_OWNERSHIP",
        );
    }
    fn oracle(
        f: &Fixture,
        g: &ApplicationGenesis,
        h: u64,
        end: Instant,
        log: &mut File,
    ) -> VerifiedReplay {
        need(Instant::now() < end, "WARM_WHOLE_DEADLINE");
        let started = Instant::now();
        // Existing genuine full-oracle API has its own fixed1800s native wait;
        // it has no external cancel argument. Root outer3600+150 supervision is
        // mandatory;300s command_end applies only to controlled genesis/suffix.
        let full = checked(
            VerifiedReplay::replay(
                g,
                &f.native_observer.path,
                &f.engine_genesis.path,
                &f.history,
                h,
            ),
            "WARM_FULL_NATIVE_ORACLE",
        );
        row(
            log,
            &format!("{}:full_oracle:{h}", f.name),
            started,
            json!({"height":h,"work":numbers!(full.work();verifier_pin_files,verifier_pin_bytes,verifier_pin_ns,native_files,native_bytes,native_commits,checkpoints,entry_bytes,proof_checks,authorization_checks),"state_hash_hex":hex::encode(full.ledger().state_hash()),"root_hex":hex::encode(full.ledger().root())}),
        );
        need(Instant::now() < end, "WARM_WHOLE_DEADLINE");
        full
    }
    fn equal(v: &VerifiedIncremental, full: &VerifiedReplay) {
        let l = full.ledger();
        need(
            v.height() == l.height()
                && v.state_hash() == l.state_hash()
                && v.root() == l.root()
                && v.tree_size() == l.tree_size()
                && v.payment_count() == l.committed_payments().len() as u64,
            "WARM_ORACLE_DIFFERENTIAL",
        );
    }
    fn advance(
        o: &Observer,
        f: &Fixture,
        g: &ApplicationGenesis,
        target: u64,
        end: Instant,
        log: &mut File,
        phase: &str,
        empty_suffix: bool,
    ) {
        let reopen_started = Instant::now();
        let crypto_before_reopen = crypto(g);
        let (mut w, v) = o.reopen(g);
        let reopen_elapsed = reopen_started.elapsed();
        let mut reopening = snap(&w, &v, g);
        reopening["crypto"] = delta(&crypto_before_reopen, &crypto(g));
        let source = v.height();
        let hash = v.state_hash();
        let root = v.root();
        let tree_size = v.tree_size();
        let payments = v.payment_count();
        drop(v);
        let inclusive_before = persistent(&w, g);
        let inclusive_started = Instant::now();
        // CompletedReplay public lifetimes start at begin_runtime_suffix, not
        // at reopening the existing selected wallet/view.
        let public_started = Instant::now();
        let start = checked(
            w.begin_runtime_suffix(g, &o.pages),
            "WARM_GENUINE_SUFFIX_START",
        );
        let replay = checked(
            start.replay_with_cancel(
                g,
                &o.pages,
                &f.native_observer.path,
                &f.engine_genesis.path,
                &f.history,
                target,
                cancelled(),
                command_end(end),
            ),
            "WARM_GENUINE_SUFFIX",
        );
        let public_elapsed = public_started.elapsed();
        need(
            replay.source_height() == source
                && replay.work().checkpoints == target - source
                && replay.work().native_commits == 2 * (target - source)
                && replay.work().history_counters_complete,
            "WARM_SUFFIX_NATIVE_COUNTS",
        );
        if g.ledger().descriptor().recovery_v2_enabled() {
            need(
                replay.ledger_work().recovery_digest_bytes > 0,
                "WARM_V2_GLOBAL_WORK_NOT_MEASURED",
            );
        }
        if empty_suffix {
            need(
                target - source == 16
                    && replay.work().native_files == 33
                    && replay.tree_size() == tree_size
                    && replay.root() == root
                    && replay.payment_count() == payments
                    && replay.work().proof_checks == 0
                    && replay.work().authorization_checks == 0,
                "WARM_EMPTY_SUFFIX_POPULATION",
            );
        }
        let metrics = completed(&replay);
        // Snapshot immediately before the actual scan entry point. No selected
        // public lifetime is mixed into persistent private/head/crypto deltas.
        let scan_before = persistent(&w, g);
        let scan_started = Instant::now();
        let pre_scan_elapsed = scan_started.duration_since(inclusive_started);
        let mut scan = checked(w.begin_runtime_scan(replay), "WARM_SCAN_START");
        let mut turns = 0;
        while !checked(
            w.scan_runtime_chunk(&g.crypto(), &mut scan, 1),
            "WARM_SCAN_CHUNK",
        ) {
            turns += 1;
            need(turns <= 64 && Instant::now() < end, "WARM_SCAN_BOUND");
        }
        let new_view = checked(
            w.commit_runtime_replay(scan, g, &o.pages),
            "WARM_JOINT_COMMIT",
        );
        let scan_finished = Instant::now();
        let scan_elapsed = scan_finished.duration_since(scan_started);
        let inclusive_elapsed = scan_finished.duration_since(inclusive_started);
        need(
            pre_scan_elapsed.checked_add(scan_elapsed) == Some(inclusive_elapsed),
            "WARM_TIMER_PARTITION",
        );
        let after = persistent(&w, g);
        let inclusive_delta = delta(&inclusive_before, &after);
        let pre_scan_delta = delta(&inclusive_before, &scan_before);
        let scan_delta = delta(&scan_before, &after);
        need(
            inclusive_delta == sum(&pre_scan_delta, &scan_delta),
            "WARM_INTERVAL_PARTITION",
        );
        let selected = snap(&w, &new_view, g);
        // Postcondition query work is outside all three completed intervals.
        empty(&mut w, &new_view);
        // Emit only after endpoints are captured, so log fsync cost is outside
        // public-only, scan-only, and inclusive suffix elapsed times.
        row_elapsed(
            log,
            &format!("{phase}:suffix_reopen_from_zero"),
            reopen_elapsed,
            reopening,
        );
        row_elapsed(
            log,
            &format!("{phase}:public_replay"),
            public_elapsed,
            json!({"scope":"begin_runtime_suffix -> completed replay return; excludes selected-wallet reopen, scan and commit", "completed_public_from_zero":metrics}),
        );
        // Selected view is newly restored after commit: its counters have a new
        // zero baseline; never subtract its public counters from discarded view.
        row_elapsed(
            log,
            &format!("{phase}:scan_joint_commit"),
            scan_elapsed,
            json!({"scope":"immediate pre-begin_runtime_scan -> commit_runtime_replay return", "persistent_delta":scan_delta,"new_selected_public_from_zero":{"index":selected["index"],"evidence":selected["evidence"],"selected_tree":selected["selected_tree"]},"scan_turns":turns+1,"before_state_hash_hex":hex::encode(hash),"after_state_hash_hex":hex::encode(new_view.state_hash())}),
        );
        row_elapsed(
            log,
            &format!("{phase}:suffix_inclusive"),
            inclusive_elapsed,
            json!({"scope":"pre-begin_runtime_suffix -> commit_runtime_replay return; includes public and scan/commit, excludes reopen/logging/postconditions", "persistent_before":inclusive_before,"persistent_pre_scan":scan_before,"persistent_after":after,"persistent_delta":inclusive_delta,"pre_scan_delta":pre_scan_delta,"scan_delta":scan_delta,"numeric_partition_checked":true,"pre_scan_elapsed_ns":pre_scan_elapsed.as_nanos().to_string(),"scan_elapsed_ns":scan_elapsed.as_nanos().to_string(),"timer_partition_checked":true}),
        );
    }
    fn warm(
        o: &Observer,
        f: &Fixture,
        g: &ApplicationGenesis,
        full: &VerifiedReplay,
        end: Instant,
        log: &mut File,
        phase: &str,
    ) {
        let started = Instant::now();
        let crypto_before = crypto(g);
        let (mut w, mut v) = o.reopen(g);
        let mut opening = snap(&w, &v, g);
        opening["crypto"] = delta(&crypto_before, &crypto(g));
        need(
            opening["private"]["objects_written"] == 0
                && opening["private"]["encryption_calls"] == 0
                && opening["joint_head"]["head_writes"] == 0
                && opening["crypto"]["proof_checks"] == 0
                && opening["crypto"]["authorization_checks"] == 0,
            "WARM_OPEN_REPLAY_OR_REWRITE",
        );
        row(
            log,
            &format!("{phase}:fresh_open_from_zero"),
            started,
            opening,
        );
        empty(&mut w, &v);
        equal(&v, full);
        need(
            v.tree_size() == 8
                && v.payment_count() == 3
                && full.ledger().spends().len() == 8
                && full.ledger().burned() == 3,
            "WARM_MATCHED_PUBLIC_POPULATION",
        );
        let selected = checked(w.store.joint_head(), "WARM_HEAD")
            .selection_hash()
            .unwrap();
        let generation = checked(w.store.metadata(), "WARM_METADATA")
            .private_floor
            .clone();
        let before = snap(&w, &v, g);
        let started = Instant::now();
        let start = checked(w.begin_runtime_suffix(g, &o.pages), "WARM_NOCHANGE_START");
        let absent = o.wallet.join("ABSENT_HELPER_NOT_STARTED");
        need(!absent.exists(), "WARM_ABSENT_HELPER");
        let replay = checked(
            start.replay_with_cancel(
                g,
                &o.pages,
                &absent,
                &f.engine_genesis.path,
                &f.history,
                v.height(),
                cancelled(),
                command_end(end),
            ),
            "WARM_NOCHANGE_NATIVE",
        );
        let n = replay.work();
        need(
            n.native_files == 0
                && n.native_bytes == 0
                && n.native_commits == 0
                && n.checkpoints == 0
                && n.verifier_pin_files == 0
                && n.verifier_pin_bytes == 0
                && n.proof_checks == 0
                && n.authorization_checks == 0
                && n.history_counters_complete
                && replay.candidate_tree_work().attempts == 0,
            "WARM_NOCHANGE_REPLAYED_NATIVE",
        );
        let work = completed(&replay);
        drop(replay);
        let after = snap(&w, &v, g);
        let d = delta(&before, &after);
        need(
            d["private"]["objects_written"] == 0
                && d["private"]["encryption_calls"] == 0
                && d["joint_head"]["head_writes"] == 0
                && checked(w.store.joint_head(), "WARM_HEAD")
                    .selection_hash()
                    .unwrap()
                    == selected,
            "WARM_NOCHANGE_REWRITTEN_PRIVATE",
        );
        row(
            log,
            &format!("{phase}:nochange"),
            started,
            json!({"owned_selected_delta":d,"new_completed_public_from_zero":work,"selection_unchanged":true,"fetch_requests":null,"fetch_scope":"No HTTP counter is exposed; this qualifier invokes no download API and requires Root outer network isolation. Native counters above are measured separately"}),
        );
        let before = snap(&w, &v, g);
        let started = Instant::now();
        let l = full.ledger();
        let cm = checked(v.commitment(0), "WARM_POINT_COMMITMENT");
        need(cm == l.commitments()[0], "WARM_COMMITMENT_DIFFERENTIAL");
        let witness = checked(v.witness(0), "WARM_POINT_WITNESS");
        let expected = checked(l.tree().witness(0), "WARM_ORACLE_WITNESS");
        need(
            witness.auth_path() == expected.auth_path()
                && witness.position() == expected.position(),
            "WARM_WITNESS_DIFFERENTIAL",
        );
        need(
            checked(v.accepted_root(&l.root()), "WARM_POINT_ROOT"),
            "WARM_ROOT_ABSENT",
        );
        need(
            checked(v.state_hash_at(l.height()), "WARM_POINT_STATE") == l.state_hash(),
            "WARM_STATE_DIFFERENTIAL",
        );
        let payment = l.committed_payments().get(0).unwrap().payment();
        need(
            checked(v.applied(payment.tx_id()), "WARM_POINT_APPLIED")
                == l.applied().get(payment.tx_id()).copied(),
            "WARM_APPLIED_DIFFERENTIAL",
        );
        need(
            checked(v.spend(&payment.nullifiers()[0]), "WARM_POINT_SPEND")
                == l.spends().get(&payment.nullifiers()[0]).copied(),
            "WARM_SPEND_DIFFERENTIAL",
        );
        let after = snap(&w, &v, g);
        row(
            log,
            &format!("{phase}:six_fixed_queries"),
            started,
            json!({"delta":delta(&before,&after),"point_queries":5,"witness_queries":1,"position":0}),
        );
        need(
            checked(w.store.joint_head(), "WARM_HEAD")
                .selection_hash()
                .unwrap()
                == selected
                && checked(w.store.metadata(), "WARM_METADATA").private_floor == generation,
            "WARM_QUERY_CHANGED_SELECTION",
        );
    }
    fn run(p: &WorkPlan, plan_sha: &str, end: Instant, log: &mut File) {
        for f in [&p.signed, &p.recovery] {
            let started = Instant::now();
            // Only the explicit current helper changes relative to immutable
            // original config. Original helper role stays separately pinned;
            // genesis/profile/config/roster/history are never substituted.
            let mut controlled_config = config(f);
            controlled_config.native_observer = f.native_observer.path.clone();
            let g = checked(
                controlled_config.bootstrap_with_cancel(cancelled(), command_end(end)),
                "WARM_PINNED_GENESIS",
            );
            let l = g.ledger();
            need(
                hex::encode(l.context().network) == f.network_hex
                    && hex::encode(l.context().config) == f.config_hex
                    && hex::encode(l.genesis_hash()) == f.genesis_hex
                    && hex::encode(l.context().profile) == f.profile_hex,
                "WARM_ACTUAL_GENESIS_CONTEXT",
            );
            row(
                log,
                &format!("{}:genesis_setup", f.name),
                started,
                json!({"crypto":crypto(&g)}),
            );
            // Actual full native+common-CEC oracle establishes the captured
            // terminal source before fresh private state is created.
            let full = oracle(f, &g, f.max_height, end, log);
            need(
                hex::encode(full.ledger().state_hash()) == f.terminal_state_hash_hex
                    && hex::encode(full.blocks().last().unwrap().block_hash) == f.terminal_tip_hex,
                "WARM_CAPTURE_TERMINAL_BINDING",
            );
            if f.name == "signed8192" {
                need(
                    !g.ledger().descriptor().recovery_v2_enabled(),
                    "WARM_SIGNED_FIXTURE_V0",
                );
                let o = Observer::create(
                    f,
                    &g,
                    &p.evidence_directory.join("signed-observer"),
                    4097,
                    end,
                    log,
                );
                let small = oracle(f, &g, 4097, end, log);
                warm(&o, f, &g, &small, end, log, "small4097");
                advance(&o, f, &g, 4113, end, log, "small16", true);
                drop(small);
                advance(&o, f, &g, 6144, end, log, "catchup6144", false);
                advance(&o, f, &g, 8160, end, log, "catchup8160", false);
                let large = oracle(f, &g, 8160, end, log);
                warm(&o, f, &g, &large, end, log, "large8160");
                advance(&o, f, &g, 8176, end, log, "large16", true);
                let target = oracle(f, &g, 8176, end, log);
                let (mut w, v) = o.reopen(&g);
                empty(&mut w, &v);
                equal(&v, &target);
            } else {
                need(
                    g.ledger().descriptor().recovery_v2_enabled()
                        && !full.ledger().recovery_seals().is_empty()
                        && !full.ledger().recovery_controls().is_empty(),
                    "WARM_GENUINE_V2_CONTROLS_REQUIRED",
                );
                let o = Observer::create(
                    f,
                    &g,
                    &p.evidence_directory.join("v2-observer"),
                    1,
                    end,
                    log,
                );
                for h in 2..=5 {
                    advance(&o, f, &g, h, end, log, &format!("v2_checkpoint{h}"), false);
                    let oracle = oracle(f, &g, h, end, log);
                    let (mut w, mut v) = o.reopen(&g);
                    empty(&mut w, &v);
                    equal(&v, &oracle);
                    let started = Instant::now();
                    let before = snap(&w, &v, &g);
                    for (id, seal) in oracle.ledger().recovery_seals() {
                        let actual = checked(v.seal(id), "WARM_V2_SEAL_POINT").unwrap();
                        need(actual.scope == *seal.scope(), "WARM_V2_SEAL_DIFFERENTIAL");
                    }
                    for (id, at) in oracle.ledger().recovery_controls() {
                        need(
                            checked(v.control_position(id), "WARM_V2_CONTROL_POINT") == Some(*at),
                            "WARM_V2_CONTROL_DIFFERENTIAL",
                        );
                    }
                    row(
                        log,
                        &format!("v2_checkpoint{h}:retained_global_population"),
                        started,
                        json!({"sealed_rows":oracle.ledger().sealed_nullifiers().len(),"seal_rows":oracle.ledger().recovery_seals().len(),"control_rows":oracle.ledger().recovery_controls().len(),"canonical_recovery_digest_hex":hex::encode(oracle.ledger().recovery_state_digest()),"query_delta":delta(&before,&snap(&w,&v,&g)),"scope":"Actual genuine small v2 corpus, not large-v2 stress; per-checkpoint canonical global traversal counters are in completed recovery rows"}),
                    );
                }
            }
            check_fixture(f, end);
        }
        for a in &p.source_files {
            verify_asset(a, 8 * 1024 * 1024, end)
        }
        verify_asset(&p.test_image, 1024 * 1024 * 1024, end);
        verify_asset(&p.source_manifest, 8 * 1024 * 1024, end);
        verify_asset(&p.compiled_inventory, 8 * 1024 * 1024, end);
        let source = source_bindings(p, end);
        for f in [&p.signed, &p.recovery] {
            helper_binding(f, &source, &p.repository, end);
        }
        need(hash_text(plan_sha), "WARM_PLAN_DIGEST");
    }
    #[test]
    fn original_source_config_modes_are_narrow_and_controls_stay_600() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "cec-source-config-modes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("source-config.json");
        let raw = b"{\"public_config\":true}";
        fs::write(&path, raw).unwrap();
        for mode in [0o400, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(source_config_read(&path), raw);
            if mode == 0o400 {
                assert!(std::panic::catch_unwind(|| bounded_read(&path, 65536, true)).is_err());
            } else {
                assert_eq!(bounded_read(&path, 65536, true), raw);
            }
        }
        for mode in [0o444, 0o644, 0o660, 0o404] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(std::panic::catch_unwind(|| source_config_read(&path)).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = directory.join("alias.json");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(std::panic::catch_unwind(|| source_config_read(&alias)).is_err());
        assert!(std::panic::catch_unwind(|| bounded_read(&path, 1, true)).is_err());
        let pinned = Asset {
            path: path.clone(),
            sha256: sha(raw),
            bytes: raw.len() as u64,
        };
        fs::write(&path, b"{\"public_config\":false}").unwrap();
        assert!(
            std::panic::catch_unwind(|| verify_asset(
                &pinned,
                65536,
                Instant::now() + Duration::from_secs(10)
            ))
            .is_err()
        );
        fs::remove_file(alias).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn persistent_interval_partition_is_exact_and_refuses_rewinds() {
        let a = json!({"private":{"objects_read":2},"head":{"reads":3}});
        let b = json!({"private":{"objects_read":5},"head":{"reads":7}});
        let c = json!({"private":{"objects_read":9},"head":{"reads":8}});
        assert_eq!(delta(&a, &c), sum(&delta(&a, &b), &delta(&b, &c)));
        assert_eq!(delta(&b, &c)["private"]["objects_read"], 4);
        assert!(std::panic::catch_unwind(|| delta(&b, &a)).is_err());
        assert!(std::panic::catch_unwind(|| sum(&json!(u64::MAX), &json!(1))).is_err());
    }
    #[test]
    #[ignore = "Root-charged offline public-corpus qualifier; strict CEC_LLWR_WARM_WORK_PLAN600/SHA256/ROOT_CHARGE600, one serial test; no native network"]
    fn genuine_paired_warm_work_and_retained_v2_global_digest() {
        let (p, digest, end) = load();
        write600(
            &p.evidence_directory.join("once.json"),
            &checked(
                serde_json::to_vec(
                    &json!({"schema":"cec-llwr-g3-05-work-once-v1","plan_sha256":digest,"component_id":p.component_id}),
                ),
                "WARM_ONCE_CODEC",
            ),
        );
        let mut log = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(p.evidence_directory.join("work.jsonl")),
            "WARM_NEW_WORK_LOG",
        );
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(&p, &digest, end, &mut log)
        }));
        write600(
            &p.evidence_directory.join("result.json"),
            &checked(
                serde_json::to_vec(
                    &json!({"schema":"cec-llwr-g3-05-work-result-v1","status":if result.is_ok(){"COMPONENT_PASS"}else{"FAIL"},"plan_sha256":digest,"test_image_sha256":p.test_image.sha256,"paired_source_heights":[4097,8160],"paired_suffix_heights":16,"fixed_active_ordinary":0,"fixed_active_recovery":0,"genuine_v2_heights":5,"elapsed_ns":started.elapsed().as_nanos().to_string(),"failure_code":if result.is_err(){Some("WARM_QUALIFIER_FAILED_UNKNOWN")}else{None},"native_initializations":0,"monetary_actions_created":0,"scope":"GENUINE_PUBLIC_HEAD_WARM_COST_PLUS_SMALL_V2_GLOBAL_DIGEST; PRIVATE_STRUCTURAL_VOLUME_SEPARATE"}),
                ),
                "WARM_RESULT_CODEC",
            ),
        );
        need(result.is_ok(), "WARM_QUALIFIER_FAILED");
    }
}
