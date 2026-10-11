//! ENG11 genuine native-only recovery component. Reuses the maintained signed
//! checkpoint fixture; no external-chain status or replay authority is invented.
//! The later order has shifted deadlines so the bounded six-checkpoint schedule
//! can authenticate A's refund maturity while genuinely funding B. This tests
//! future authenticated consensus time, not live-clock network liveness.
use super::*;

fn signed_replay(f: &Fixture, height: u64) -> cec_abci::observer::VerifiedReplay {
    must(
        cec_abci::observer::VerifiedReplay::replay(
            &f.genesis,
            &f.config.native_observer,
            &f.config.engine_genesis_file,
            &f.config.history_cache,
            height,
        ),
        "ENG11_AUTHENTIC_SIGNED_REPLAY",
    )
}

fn prepare(
    wallet: &mut Wallet,
    f: &Fixture,
    intent: Id,
    quote: &SignedAgreement,
    salt: &Secret,
) -> crate::swap::EscrowSubmission {
    match must(
        wallet.prepare_signed_escrow(
            &f.genesis.crypto(),
            intent,
            quote,
            salt,
            quote.terms.cec_activation_cutoff,
            quote.terms.cec_minimum_remaining,
        ),
        "ENG11_TWO_REAL_INPUT_PREPARATION",
    ) {
        crate::swap::EscrowPreparation::Ready(out) => out,
        _ => panic!("ENG11_NO_SELF_PREPARATION_SUBSTITUTION"),
    }
}

// Capture this test wallet's complete original legacy keyring while its sole
// writer is held. Destinations are new and private; original state is untouched.
fn capture_keys(source: &Path, destination: &Path) {
    private_dir(destination);
    let entries = must(fs::read_dir(source), "ENG11_KEYRING_READ")
        .take(5)
        .collect::<std::io::Result<Vec<_>>>();
    let entries = must(entries, "ENG11_KEYRING_READ");
    check(entries.len() == 3, "ENG11_EXACT_LEGACY_KEYRING");
    for entry in entries {
        let name = entry.file_name();
        check(
            matches!(
                name.to_str(),
                Some("identity.txt" | "current-head" | "writer.lock")
            ),
            "ENG11_EXACT_KEYRING_MEMBER",
        );
        let bytes = Zeroizing::new(must(
            crate::secret_store::read_private(&entry.path(), 4096),
            "ENG11_KEYRING_PRIVATE_BYTES",
        ));
        write600(&destination.join(name), &bytes);
    }
}

fn unknown_escrow(wallet: &Wallet, intent: Id) {
    match wallet.escrow_outbox(intent) {
        Err(error @ WalletError::UnknownOperation) => check(
            error.to_string() == "UNKNOWN_OUTGOING_OPERATION",
            "ENG11_BOUNDED_MISSING_MATERIAL_CLASS",
        ),
        _ => panic!("ENG11_MISSING_OPERATION_MUST_NOT_BE_RECREATED"),
    }
}

#[test]
#[ignore = "ENG11 genuine native funding, signed replay, private archive recovery and ordinary re-spend; immutable plan required"]
fn genuine_older_archive_missing_later_funded_swap_retains_original_refund_and_respend() {
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("eng11-older-wallet-archive");
    let mut f = Fixture::fresh_swap_four_notes(&root, &plan);
    let crypto = f.genesis.crypto();
    let (quote_a, salt_a, _secret_a) = agreement(&f);
    let (quote_b, salt_b, _secret_b) = agreement_for_claim_with_shift(&f, &f.address, 1000);
    check(
        quote_a.terms.nonce != quote_b.terms.nonce
            && quote_a.terms.hashlock != quote_b.terms.hashlock,
        "ENG11_DISTINCT_RANDOM_ORDERS",
    );
    let intent_a = [91; 32];
    let intent_b = [92; 32];
    let mut original = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "ENG11_ORIGINAL_PRIVATE_WALLET",
    );
    must(
        original.initialize_genesis(
            &crypto,
            f.genesis.ledger(),
            f.genesis.ledger().genesis_hash(),
        ),
        "ENG11_ORIGINAL_GENUINE_GENESIS",
    );
    let a = prepare(&mut original, &f, intent_a, &quote_a, &salt_a);
    let seal_a = Control::Seal {
        lock: a.bytes().to_vec(),
    };
    let seal_a_id = must(seal_a.id(), "ENG11_A_SEAL_ID");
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
            seal_a_id,
            reports(&f, &schedule.ledger, seal_a_id),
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
    must(
        original.scan(&crypto, &signed_replay(&f, 2)),
        "ENG11_A_FUNDED_WALLET_SCAN",
    );
    check(
        original.finalized_escrow(&crypto, a.lock_id()).is_ok(),
        "ENG11_A_ACTUAL_FUNDING",
    );

    let old_archive = root.join("before-b-wallet.age");
    let seed_archive = root.join("before-b-seed.age");
    let old_keys = root.join("before-b-keyring");
    must(
        original.export_journal(&old_archive),
        "ENG11_OLD_ENCRYPTED_JOURNAL",
    );
    must(
        original.export_seed(&seed_archive),
        "ENG11_OLD_ENCRYPTED_SEED",
    );
    capture_keys(&f.config.keyring_dir, &old_keys);
    let old_head = read_bounded(&old_keys.join("current-head"), 4096);
    let old_cipher_hash = sha(&read_bounded(&old_archive, 16 * 1024 * 1024));
    check(
        original.disk.escrows.len() == 1,
        "ENG11_BACKUP_ONLY_CONTAINS_A",
    );

    let b = prepare(&mut original, &f, intent_b, &quote_b, &salt_b);
    let lock_a = must(
        crypto.verify_swap_lock(
            a.bytes(),
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "ENG11_A_REAL_LOCK",
    );
    let lock_b = must(
        crypto.verify_swap_lock(
            b.bytes(),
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
    let seal_b = Control::Seal {
        lock: b.bytes().to_vec(),
    };
    let seal_b_id = must(seal_b.id(), "ENG11_B_SEAL_ID");
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry - 1, 0, 3),
        vec![must(seal_b.encode_entry(), "ENG11_B_SEAL")],
    );
    let fund_b = must(
        schedule.ledger.build_swap_funding(
            &crypto,
            timestamp(quote_a.terms.cec_expiry, 0, 4),
            seal_b_id,
            reports(&f, &schedule.ledger, seal_b_id),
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
    must(
        original.scan(&crypto, &signed_replay(&f, 4)),
        "ENG11_B_FUNDED_WALLET_SCAN",
    );
    check(
        original.finalized_escrow(&crypto, b.lock_id()).is_ok()
            && schedule
                .ledger
                .swap_record(&b.lock_id())
                .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active)
            && schedule.ledger.reserved_swap_leaves() == 4
            && schedule.ledger.burned() == 2,
        "ENG11_B_GENUINELY_ACTIVE_NATIVE_FUNDS",
    );
    check(
        read_bounded(&f.config.keyring_dir.join("current-head"), 4096) != old_head,
        "ENG11_ORIGINAL_PROTECTED_HISTORY_ADVANCED",
    );
    drop(original);

    let stale_destination = root.join("refused-stale-current-head");
    check(
        matches!(
            Wallet::restore_journal(&stale_destination, &f.config.keyring_dir, &old_archive),
            Err(WalletError::JournalRollback)
        ),
        "ENG11_CURRENT_HEAD_REFUSES_STALE_BACKUP",
    );
    check(
        !stale_destination.exists(),
        "ENG11_STALE_REFUSAL_NO_DESTINATION",
    );
    let current_source_hash = sha(&read_bounded(
        &f.config.wallet_dir.join("wallet.age"),
        16 * 1024 * 1024,
    ));
    let current_source_head = read_bounded(&f.config.keyring_dir.join("current-head"), 4096);
    let restored_dir = root.join("restored-old-wallet");
    let restored_keys = root.join("restored-old-keyring");
    capture_keys(&old_keys, &restored_keys);
    let mut restored = must(
        Wallet::restore_journal(&restored_dir, &restored_keys, &old_archive),
        "ENG11_OLD_ARCHIVE_FRESH_RESTORE",
    );
    must(
        restored.mark_imported_swaps_uncertain(),
        "ENG11_RESTORE_UNCERTAINTY",
    );
    must(
        restored.scan(&crypto, &signed_replay(&f, 4)),
        "ENG11_RESTORED_AUTHENTICATED_SCAN",
    );
    let retained = must(restored.escrow_outbox(intent_a), "ENG11_A_RETAINED_OUTBOX");
    check(
        retained.bytes() == a.bytes()
            && retained.lock_id() == a.lock_id()
            && restored.disk.escrows.len() == 1
            && restored.imported_swaps_uncertain(),
        "ENG11_EXACT_A_RETAINED_B_NOT_INVENTED",
    );
    let before = sha(&read_bounded(
        &restored_dir.join("wallet.age"),
        16 * 1024 * 1024,
    ));
    let head_before = read_bounded(&restored_keys.join("current-head"), 4096);
    unknown_escrow(&restored, intent_b);
    unknown_escrow(&restored, intent_b);
    check(
        sha(&read_bounded(
            &restored_dir.join("wallet.age"),
            16 * 1024 * 1024,
        )) == before
            && read_bounded(&restored_keys.join("current-head"), 4096) == head_before,
        "ENG11_MISSING_B_REFUSAL_NO_PRIVATE_MUTATION",
    );
    check(
        restored
            .balances()
            .expect("ENG11_RESTORED_BALANCES")
            .spendable
            == 0,
        "ENG11_MISSING_B_INPUTS_NOT_RESURRECTED",
    );

    let seed_dir = root.join("seed-only-wallet");
    let seed_keys = root.join("seed-only-keyring");
    // The captured backup keyring remains untouched. Exercise durable reopen of
    // the separate restored wallet after standard seed-only recovery inspection.
    drop(restored);
    let mut seed_only = must(
        Wallet::restore_seed(&seed_dir, &seed_keys, &old_keys, &seed_archive),
        "ENG11_STANDARD_SEED_ONLY_RESTORE",
    );
    must(
        seed_only.scan(&crypto, &signed_replay(&f, 4)),
        "ENG11_SEED_AUTHENTICATED_SCAN",
    );
    check(
        seed_only.disk.seed_only_guard && seed_only.disk.escrows.is_empty(),
        "ENG11_SEED_CANNOT_RECREATE_RANDOM_OPERATION_METADATA",
    );
    let seed_before = sha(&read_bounded(
        &seed_dir.join("wallet.age"),
        16 * 1024 * 1024,
    ));
    unknown_escrow(&seed_only, intent_a);
    unknown_escrow(&seed_only, intent_b);
    check(
        sha(&read_bounded(
            &seed_dir.join("wallet.age"),
            16 * 1024 * 1024,
        )) == seed_before,
        "ENG11_SEED_MISSING_METADATA_REFUSAL_NO_MUTATION",
    );
    drop(seed_only);
    let mut restored = must(
        Wallet::open(&restored_dir, &restored_keys),
        "ENG11_ORIGINAL_RESTORED_REOPEN",
    );
    must(
        restored.scan(&crypto, &signed_replay(&f, 4)),
        "ENG11_ORIGINAL_RESTORED_RESCAN",
    );

    let refund = must(
        restored.escrow_refund_entry(&crypto, a.lock_id()),
        "ENG11_RETAINED_A_FIXED_REFUND",
    );
    check(
        refund
            == must(
                (Control::Refund {
                    lock_id: a.lock_id(),
                })
                .encode_entry(),
                "ENG11_EXACT_REFUND_CONTROL",
            ),
        "ENG11_NO_REGENERATED_BRANCH_OR_INTENT",
    );
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry, 1, 5),
        vec![refund],
    );
    schedule.publish(&mut f, &plan, "eng11-a-refunded-prefix");
    must(
        restored.scan(&crypto, &signed_replay(&f, 5)),
        "ENG11_RESTORED_REFUND_AUTHENTICATED_SCAN",
    );
    let request = must(
        PaymentRequest::from_address(&f.address, &quote_a.terms.cec_network, 100),
        "ENG11_ORIGINAL_PRIVATE_REFUND_REQUEST",
    );
    let received = must(
        restored.escrow_received(&crypto, a.lock_id(), &request),
        "ENG11_GENUINE_REFUND_RECIPIENT_SPENDABILITY",
    );
    check(
        received.owned_amount == 100
            && received.spendable_outputs == 1
            && received.checkpoint_height == 5,
        "ENG11_RETAINED_A_PRIVATE_PAYOUT",
    );
    let spend = must(
        restored.prepare_payment(
            &crypto,
            &must(
                PaymentRequest::from_address(&f.address, &quote_a.terms.cec_network, 150),
                "ENG11_ORDINARY_RESPEND_REQUEST",
            ),
        ),
        "ENG11_GENUINE_RECIPIENT_RESPEND",
    );
    let tx = *spend.tx_id();
    schedule.append(
        &crypto,
        timestamp(quote_a.terms.cec_expiry, 2, 6),
        vec![ordinary_entry(&f, &schedule.ledger, spend.bytes())],
    );
    schedule.publish(&mut f, &plan, "eng11-a-respent-prefix");
    must(
        restored.scan(&crypto, &signed_replay(&f, 6)),
        "ENG11_RESPEND_AUTHENTICATED_SCAN",
    );
    check(
        must(
            restored.received_swap_spent_by(&crypto, a.lock_id(), SwapBranch::Refund, &request, tx),
            "ENG11_SELECTED_REFUND_ORDINARY_SPEND_PROVENANCE",
        ),
        "ENG11_A_ACTUAL_RECOVERY_COMPLETED",
    );
    unknown_escrow(&restored, intent_b);
    check(
        schedule
            .ledger
            .swap_record(&a.lock_id())
            .is_some_and(|r| r.status == cec_ledger::SwapStatus::Refunded)
            && schedule
                .ledger
                .swap_record(&b.lock_id())
                .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active)
            && schedule.ledger.reserved_swap_leaves() == 2
            && schedule.ledger.burned() == 3
            && schedule.ledger.issued() == 404
            && schedule.ledger.tree_size() == 8,
        "ENG11_RETAINED_A_RECOVERED_B_LIABILITY_PRESERVED",
    );
    check(
        sha(&read_bounded(&old_archive, 16 * 1024 * 1024)) == old_cipher_hash
            && read_bounded(&old_keys.join("current-head"), 4096) == old_head
            && sha(&read_bounded(
                &f.config.wallet_dir.join("wallet.age"),
                16 * 1024 * 1024,
            )) == current_source_hash
            && read_bounded(&f.config.keyring_dir.join("current-head"), 4096)
                == current_source_head,
        "ENG11_ARCHIVE_AND_ORIGINAL_CURRENT_SOURCE_PRESERVED",
    );
    drop(restored);
    plan.verify();
    println!(
        "ENG11_COMPONENT_PASS native_locks=2 native_funds=2 omitted_later_operation=UnknownOperation retained_refund=true ordinary_respend=true signed_height=6 external_chain=NOT_RUN network=NOT_RUN"
    );
}
