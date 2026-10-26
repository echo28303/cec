//! ENG11 genuine current-wallet recovery over retained signed checkpoints.
//! A pre-B protected archive must retain A and refuse to recreate B's random
//! private operation metadata. Public history authenticates spending only.
use super::recovery_tests::{archive_restore, configuration};
use super::*;
use crate::runtime_daemon::RuntimeEnvironment;

fn unknown_escrow(backend: &mut RuntimeBackend, intent: Id) {
    check(
        must(backend.wallet.swap_outbox(intent), "ENG11_MISSING_OUTBOX").is_none(),
        "ENG11_MISSING_OPERATION_MUST_NOT_BE_RECREATED",
    );
    match backend.wallet.retry_swap_proof(&mut backend.view, intent) {
        Err(error @ WalletError::UnknownOperation) => check(
            error.to_string() == "UNKNOWN_OUTGOING_OPERATION",
            "ENG11_BOUNDED_MISSING_MATERIAL_CLASS",
        ),
        _ => panic!("ENG11_MISSING_OPERATION_MUST_NOT_BE_RECREATED"),
    }
}
fn inventory(root: &Path) -> std::collections::BTreeMap<PathBuf, (String, u32)> {
    let mut pending = vec![root.to_owned()];
    let mut found = std::collections::BTreeMap::new();
    while let Some(directory) = pending.pop() {
        for entry in must(fs::read_dir(directory), "ENG11_INVENTORY_DIRECTORY") {
            let path = must(entry, "ENG11_INVENTORY_ENTRY").path();
            let info = must(fs::symlink_metadata(&path), "ENG11_INVENTORY_METADATA");
            check(!info.file_type().is_symlink(), "ENG11_INVENTORY_NO_LINK");
            if info.is_dir() {
                pending.push(path)
            } else {
                check(
                    info.is_file() && found.len() < 4096,
                    "ENG11_INVENTORY_BOUND",
                );
                let raw = Zeroizing::new(must(
                    crate::secret_store::read_private(&path, 16 * 1024 * 1024),
                    "ENG11_INVENTORY_BYTES",
                ));
                found.insert(
                    path.strip_prefix(root)
                        .expect("ENG11_INVENTORY_SCOPE")
                        .to_owned(),
                    (sha(&raw), info.mode() & 0o777),
                );
            }
        }
    }
    found
}
fn outbox(backend: &mut RuntimeBackend, intent: Id) -> crate::wallet_store::SwapOutboxData {
    must(backend.wallet.swap_outbox(intent), "ENG11_RETAINED_OUTBOX")
        .expect("ENG11_RETAINED_OUTBOX_PRESENT")
}
fn provenance_current(backend: &mut RuntimeBackend, ctx: &NativeSwapContext, tx: Id, spent: bool) {
    let response = command(
        backend,
        SwapNativeCommand::ReceivedSpent {
            context: ctx.clone(),
            branch: NativeBranch::Refund,
            ordinary_txid: tx,
        },
    );
    check(
        response.status == ResponseStatus::Observed,
        "ENG11_SELECTED_REFUND_PROVENANCE",
    );
    let Some(SwapNativeResponse::ReceivedSpent {
        owned_outputs,
        spendable_outputs,
        consumed_by_ordinary_tx,
        ordinary_included,
        release_height,
        checkpoint,
        ..
    }) = response.swap_native
    else {
        panic!("ENG11_PROVENANCE_SHAPE")
    };
    check(
        owned_outputs == 2 && release_height == 5 && checkpoint.height == if spent { 6 } else { 5 },
        "ENG11_ORIGINAL_PRIVATE_REFUND_OUTPUTS",
    );
    check(
        if spent {
            ordinary_included && consumed_by_ordinary_tx == 1 && spendable_outputs == 0
        } else {
            !ordinary_included && consumed_by_ordinary_tx == 0 && spendable_outputs == 2
        },
        "ENG11_REFUND_SPENDABILITY_AND_RESPEND",
    );
}
#[test]
#[ignore = "ENG11 genuine current funding, signed replay, protected archive recovery and ordinary re-spend; immutable plan required"]
fn genuine_older_archive_missing_later_funded_swap_retains_original_refund_and_respend() {
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("eng11-older-wallet-archive");
    let mut f = Fixture::fresh_swap_four_notes(&root, &plan);
    let crypto = f.genesis.crypto();
    let (quote_a, salt_a, _) = agreement(&f);
    let (quote_b, salt_b, _) = agreement_for_claim_with_shift(&f, &f.address, 1000);
    check(
        quote_a.terms.nonce != quote_b.terms.nonce
            && quote_a.terms.hashlock != quote_b.terms.hashlock,
        "ENG11_DISTINCT_RANDOM_ORDERS",
    );
    let intent_a = [91; 32];
    let intent_b = [92; 32];
    let mut original = f.migrate();
    let a = prepare_signed_current(&mut original, intent_a, &quote_a, &salt_a);
    let seal_a = Control::Seal { lock: a.clone() };
    let id_a = must(seal_a.id(), "ENG11_A_SEAL_ID");
    let mut schedule = Schedule::new(&f);
    schedule.append(
        &crypto,
        timestamp(1_700_000_000, 0, 1),
        vec![must(seal_a.encode_entry(), "ENG11_A_SEAL")],
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("ENG11_COMMON_TIME")
        .as_secs();
    let fund_a = must(
        schedule.ledger.build_swap_funding(
            &crypto,
            timestamp(now, 0, 2),
            id_a,
            reports(&f, &schedule.ledger, id_a),
            vec![],
        ),
        "ENG11_GENUINE_A_FUND",
    );
    schedule.append(
        &crypto,
        timestamp(now, 0, 2),
        vec![must(fund_a.encode_entry(), "ENG11_A_FUND_ENTRY")],
    );
    schedule.publish(&mut f, &plan, "eng11-a-funded-prefix");
    scan_to(&f, &mut original, 2);
    check(
        must(original.view.swap_record(&id_a), "ENG11_A_RECORD")
            .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active),
        "ENG11_A_ACTUAL_FUNDING",
    );
    check(
        must(original.wallet.store.metadata(), "ENG11_ARCHIVE_COUNT").swap_count == 1,
        "ENG11_BACKUP_ONLY_CONTAINS_A",
    );
    drop(original);
    let old_root = root.join("before-b-current-archive");
    let mut restored_fixture = archive_restore(&f, &old_root);
    let old_archive = old_root.join("wallet.archive");
    let archive_hash = sha(&read_bounded(&old_archive, 16 * 1024 * 1024));
    let mut original = f.reopen();
    let b = prepare_signed_current(&mut original, intent_b, &quote_b, &salt_b);
    let lock_a = must(
        crypto.verify_swap_lock(
            &a,
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "ENG11_A_REAL_LOCK",
    );
    let lock_b = must(
        crypto.verify_swap_lock(
            &b,
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "ENG11_B_REAL_LOCK",
    );
    check(
        lock_a
            .nullifiers()
            .iter()
            .all(|nf| !lock_b.nullifiers().contains(nf)),
        "ENG11_FOUR_DISTINCT_REAL_INPUTS",
    );
    let seal_b = Control::Seal { lock: b.clone() };
    let id_b = must(seal_b.id(), "ENG11_B_SEAL_ID");
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry - 1, 0, 3),
        vec![must(seal_b.encode_entry(), "ENG11_B_SEAL")],
    );
    let fund_b = must(
        schedule.ledger.build_swap_funding(
            &crypto,
            timestamp(quote_a.terms.cec_expiry, 0, 4),
            id_b,
            reports(&f, &schedule.ledger, id_b),
            vec![],
        ),
        "ENG11_GENUINE_B_FUND",
    );
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry, 0, 4),
        vec![must(fund_b.encode_entry(), "ENG11_B_FUND_ENTRY")],
    );
    schedule.publish(&mut f, &plan, "eng11-b-funded-prefix");
    scan_to(&f, &mut original, 4);
    check(
        must(original.view.swap_record(&id_b), "ENG11_B_RECORD")
            .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active)
            && schedule.ledger.reserved_swap_leaves() == 4
            && schedule.ledger.collected_fees() == 2,
        "ENG11_B_GENUINELY_ACTIVE_NATIVE_FUNDS",
    );
    drop(original);
    let source_wallet_before = inventory(&f.config.wallet_dir);
    let source_keys_before = inventory(&f.config.keyring_dir);
    // The original current head is independent of the old encrypted archive.
    // A stale archive may not select an earlier private state under that head.
    let stale = root.join("refused-stale-current-head");
    private_dir(&stale);
    let stale_wallet = stale.join("wallet");
    private_dir(&stale_wallet);
    let current_config = root.join("config.json");
    configuration(&f, &current_config);
    let mut stale_config: serde_json::Value = must(
        serde_json::from_slice(&read_bounded(&current_config, 65536)),
        "ENG11_STALE_CONFIG",
    );
    stale_config["wallet_dir"] = serde_json::json!(stale_wallet);
    stale_config["public_pages_v2"] = serde_json::json!(stale.join("pages"));
    let stale_path = stale.join("config.json");
    write600(&stale_path, &encoded(&stale_config));
    let env = must(
        RuntimeEnvironment::load(&stale_path),
        "ENG11_STALE_ENVIRONMENT",
    );
    check(
        env.restore_swap_archive(
            &stale_path,
            &old_archive,
            Instant::now() + Duration::from_secs(300),
        )
        .is_err(),
        "ENG11_CURRENT_HEAD_REFUSES_STALE_BACKUP",
    );
    check(
        !stale_wallet.join("indexed-objects-v2").exists(),
        "ENG11_STALE_REFUSAL_NO_PROTECTED_DESTINATION",
    );
    restored_fixture.config.history_cache = f.config.history_cache.clone();
    let mut restored = restored_fixture.reopen();
    scan_to(&restored_fixture, &mut restored, 4);
    let retained = outbox(&mut restored, intent_a);
    check(
        retained.bytes == a
            && retained.lock_id == id_a
            && must(restored.wallet.store.metadata(), "ENG11_RESTORED_COUNT").swap_count == 1,
        "ENG11_EXACT_A_RETAINED_B_NOT_INVENTED",
    );
    for nf in retained.inputs {
        check(
            must(
                restored.wallet.store.lock_data(&nf),
                "ENG11_A_RETAINED_INPUT_LOCK",
            )
            .is_some_and(|lock| lock.original == intent_a)
                && must(restored.view.spend(&nf), "ENG11_A_AUTHENTIC_SPEND") == Some(id_a),
            "ENG11_ORIGINAL_A_RESERVATIONS_RETAINED",
        );
    }
    let generation = restored.wallet.store.generation();
    let head_before = read_bounded(
        &restored_fixture.config.keyring_dir.join("current-head"),
        4096,
    );
    unknown_escrow(&mut restored, intent_b);
    unknown_escrow(&mut restored, intent_b);
    check(
        restored.wallet.store.generation() == generation
            && read_bounded(
                &restored_fixture.config.keyring_dir.join("current-head"),
                4096,
            ) == head_before,
        "ENG11_MISSING_B_REFUSAL_NO_PRIVATE_MUTATION",
    );
    for nf in lock_b.nullifiers() {
        check(
            must(restored.view.spend(nf), "ENG11_B_SPENT") == Some(id_b),
            "ENG11_MISSING_B_INPUTS_NOT_RESURRECTED",
        );
    }
    let ordinary = must(
        PaymentRequest::from_address(&f.address, &quote_a.terms.cec_network, 1),
        "ENG11_NO_RESURRECTION_REQUEST",
    );
    check(
        matches!(
            restored
                .wallet
                .select_payment(&mut restored.view, [95; 32], &ordinary),
            Err(WalletError::Insufficient)
        ) && restored.wallet.store.generation() == generation,
        "ENG11_MISSING_B_FUNDS_CANNOT_BE_SIGNED_AGAIN",
    );
    drop(restored);
    let mut restored = restored_fixture.reopen();
    unknown_escrow(&mut restored, intent_b);
    let ctx = context(&quote_a, &salt_a, &a, Role::CecContributor);
    let signer = cec_swap_core::adapter::SignerRef {
        scheme: cec_swap_core::adapter::SignerScheme::CecNative,
        provider: "native-wallet".into(),
        key_reference: "owned".into(),
    };
    let response = command(
        &mut restored,
        SwapNativeCommand::Prepare {
            context: ctx.clone(),
            action: cec_swap_core::adapter::Action::RefundCec,
            intent: [93; 32],
            signer,
            secret_b64: None,
            funding_valid_until: None,
            disclosure_valid_until: None,
        },
    );
    let Some(SwapNativeResponse::Prepared { effect }) = response.swap_native else {
        panic!("ENG11_RETAINED_A_FIXED_REFUND")
    };
    check(
        effect.payload
            == must(
                Control::Refund { lock_id: id_a }.encode_entry(),
                "ENG11_EXACT_REFUND_CONTROL",
            ),
        "ENG11_NO_REGENERATED_BRANCH_OR_INTENT",
    );
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry, 1, 5),
        vec![effect.payload.clone()],
    );
    schedule.publish(&mut f, &plan, "eng11-a-refunded-prefix");
    restored_fixture.config.history_cache = f.config.history_cache.clone();
    scan_to(&restored_fixture, &mut restored, 5);
    provenance_current(&mut restored, &ctx, [0; 32], false);
    let local = [94; 16];
    check(
        must(
            restored.commands(TypedRuntimeCommand::Prepare {
                command_id: hex::encode(local),
                address: f.address.clone(),
                amount: 150,
            }),
            "ENG11_RESPEND_ADMISSION",
        )
        .status
            == ResponseStatus::Accepted,
        "ENG11_GENUINE_RECIPIENT_RESPEND",
    );
    let tx = publish_held(&mut restored);
    let command_id = must(restored.id(&hex::encode(local)), "ENG11_RESPEND_ID");
    let spend = must(
        restored
            .wallet
            .selected_outbox(&restored.crypto, &mut restored.view, command_id),
        "ENG11_RESPEND_OUTBOX",
    );
    check(*spend.tx_id() == tx, "ENG11_RESPEND_EXACT_TX");
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry, 2, 6),
        vec![ordinary_entry(&f, &schedule.ledger, spend.bytes())],
    );
    schedule.publish(&mut f, &plan, "eng11-a-respent-prefix");
    restored_fixture.config.history_cache = f.config.history_cache.clone();
    scan_to(&restored_fixture, &mut restored, 6);
    provenance_current(&mut restored, &ctx, tx, true);
    unknown_escrow(&mut restored, intent_b);
    check(
        schedule
            .ledger
            .swap_record(&id_a)
            .is_some_and(|r| r.status == cec_ledger::SwapStatus::Refunded)
            && schedule
                .ledger
                .swap_record(&id_b)
                .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active)
            && schedule.ledger.reserved_swap_leaves() == 2
            && schedule.ledger.collected_fees() == 3
            && schedule.ledger.issued() == 404
            && schedule.ledger.tree_size() == 8,
        "ENG11_RETAINED_A_RECOVERED_B_LIABILITY_PRESERVED",
    );
    check(
        sha(&read_bounded(&old_archive, 16 * 1024 * 1024)) == archive_hash
            && inventory(&f.config.wallet_dir) == source_wallet_before
            && inventory(&f.config.keyring_dir) == source_keys_before,
        "ENG11_ARCHIVE_AND_ORIGINAL_CURRENT_SOURCE_PRESERVED",
    );
    must(restored.wallet.store.audit(), "ENG11_FINAL_BACKING_AUDIT");
    drop(restored);
    plan.verify();
    println!(
        "ENG11_COMPONENT_PASS current_native_locks=2 native_funds=2 omitted_later_operation=UnknownOperation retained_refund=true ordinary_respend=true signed_height=6 external_chain=NOT_RUN network=NOT_RUN"
    );
}
