//! Owned genuine compatibility history. Ordinary selected-head scenarios retain
//! one keyring; the historical submodule uses explicitly authorized verifier copies.
use super::*;
use crate::{indexed_store::IndexedStore, runtime_daemon::RuntimeEnvironment};
use cec_ledger::paged_state::PagedStateDescriptor;

#[cfg(feature = "pndr-recovery-candidate")]
#[path = "runtime_phase3_history_tests.rs"]
mod history_tests;

fn descriptor(backend: &RuntimeBackend) -> Vec<u8> {
    backend
        .wallet
        .store
        .joint_head()
        .unwrap()
        .selected_backup_objects()
        .unwrap()
        .into_iter()
        .find_map(|(_, raw)| PagedStateDescriptor::decode(&raw).ok().map(|_| raw))
        .expect("P3_SELECTED_DESCRIPTOR")
}
fn notes(backend: &mut RuntimeBackend) -> Zeroizing<Vec<u8>> {
    let (rows, next) = backend.wallet.store.current_note_page(None, 32).unwrap();
    assert!(next.is_none());
    encoded(&rows)
}

fn legacy_initial(f: &Fixture, height: u64) -> RuntimeBackend {
    let setup = WalletSetup::read_data(&f.config.wallet_dir, &f.config.keyring_dir).unwrap();
    let (_, identity) = crate::pndr_import_history::preflight_native_initial(
        &f.config.wallet_dir,
        &f.config.keyring_dir,
        &f.genesis,
    )
    .unwrap();
    let indexed = f.objects();
    private_dir(&indexed);
    private_dir(&indexed.join("objects"));
    let head = OpenedJointHead::create_fresh(
        &f.config.keyring_dir,
        &indexed.join("objects"),
        f.context(),
        identity,
    )
    .unwrap();
    let completed = cec_abci::incremental::qualification_bootstrap_legacy(
        &f.genesis,
        &head,
        &f.pages(),
        &f.config.native_observer,
        &f.config.engine_genesis_file,
        &f.config.history_cache,
        height,
    )
    .unwrap();
    let engine = IndexedStore::stage_joint_fresh(&indexed, head).unwrap();
    let store =
        WalletStore::stage_fresh(engine, setup.seed, &f.genesis, setup.next_receiver).unwrap();
    let (wallet, view) =
        WalletV2::initialize_current(store, &f.genesis, completed, &f.pages()).unwrap();
    RuntimeBackend::new(wallet, view, f.backend_config(), f.genesis.crypto()).unwrap()
}

// Export exact selected metadata; move only owned public cache DATA. The original
// keyring, private history, selectors and wrapping identity remain in place.
fn export_repair_recover(
    f: &mut Fixture,
    mut backend: RuntimeBackend,
    root: &Path,
    label: &str,
) -> RuntimeBackend {
    let head = backend
        .wallet
        .store
        .joint_head()
        .unwrap()
        .selected_head_bytes()
        .unwrap();
    let desc = descriptor(&backend);
    let metadata = encoded(backend.wallet.store.metadata().unwrap());
    let note_bytes = notes(&mut backend);
    let generation = backend
        .wallet
        .store
        .joint_head()
        .unwrap()
        .generation()
        .unwrap();
    let height = backend.view.height();
    let state = backend.view.state_hash();
    drop(backend);
    let config = root.join("config.json");
    recovery_tests::configuration(f, &config);
    let environment = RuntimeEnvironment::load(&config).unwrap();
    let archive = root.join(format!("{label}.archive"));
    let mut snapshot = environment
        .export_archive_locked(&config, &archive, Instant::now() + Duration::from_secs(120))
        .unwrap();
    assert_eq!(snapshot.report().private_generation, generation);
    assert_eq!(snapshot.report().verified_height, height);
    snapshot.check_current().unwrap();
    drop(snapshot);
    let retained = root.join(format!("{label}-retained-pages"));
    fs::rename(f.pages(), &retained).unwrap();
    let repaired = root.join(format!("{label}-repaired-pages"));
    let report = environment
        .repair_cache(
            &config,
            &repaired,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(report.verified_height, height);
    assert_eq!(report.private_generation, generation);
    f.config.public_pages_v2 = Some(repaired);
    recovery_tests::configuration(f, &config);
    let mut reopened = f.reopen();
    assert!(
        reopened
            .wallet
            .store
            .joint_head()
            .unwrap()
            .selected_head_bytes()
            .unwrap()
            == head
    );
    assert!(descriptor(&reopened) == desc);
    assert!(encoded(reopened.wallet.store.metadata().unwrap()).as_slice() == metadata.as_slice());
    assert!(notes(&mut reopened).as_slice() == note_bytes.as_slice());
    assert_eq!(reopened.view.state_hash(), state);
    let recovered_dir = root.join(format!("{label}-full-recovery-pages"));
    let protected = reopened.wallet.store.joint_head().unwrap();
    cec_abci::incremental::qualification_wrong_layout_refused(
        &f.genesis,
        protected,
        &root.join(format!("{label}-wrong-layout-pages")),
        &f.config.native_observer,
        &f.config.engine_genesis_file,
        &f.config.history_cache,
    )
    .unwrap();
    let recovered = cec_abci::incremental::recover_joint_with_cancel(
        &f.genesis,
        protected,
        &recovered_dir,
        &f.config.native_observer,
        &f.config.engine_genesis_file,
        &f.config.history_cache,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap_or_else(|_| panic!("P3_GENUINE_FULL_RECOVERY"));
    assert_eq!(recovered.height(), height);
    let view = recovered
        .into_view(&f.genesis, protected, &recovered_dir)
        .unwrap();
    assert_eq!(view.state_hash(), state);
    assert_eq!(view.selection_hash(), reopened.view.selection_hash());
    drop(view);
    assert!(protected.selected_head_bytes().unwrap() == head);
    reopened
}

fn exact_prefix(before: &Path, after: &Path, height: u64) {
    for h in 1..=height {
        for kind in ["block", "commit"] {
            let name = format!("{kind}-{h}.json");
            assert!(
                read_bounded(&before.join(&name), 8 * 1024 * 1024)
                    == read_bounded(&after.join(&name), 8 * 1024 * 1024),
                "P3_FIXTURE_PREFIX_BYTES_CHANGED"
            );
        }
    }
}

fn payment_pair(f: &Fixture) -> Vec<Vec<u8>> {
    let setup = WalletSetup::read_data(&f.config.wallet_dir, &f.config.keyring_dir).unwrap();
    let sk =
        cec_crypto::SpendingKey::from_zip32_seed(&setup.seed, 1, zip32::AccountId::ZERO).unwrap();
    let fvk = crate::retained_viewing_key(&sk);
    let ledger = f.genesis.ledger();
    let notes = ledger.genesis_entries()[0].trial_decrypt(&fvk.to_ivk(cec_crypto::Scope::External));
    assert_eq!(notes.len(), 2);
    notes
        .iter()
        .map(|note| {
            f.genesis
                .crypto()
                .build_payment(
                    &ledger.payment_context(),
                    &[cec_crypto::SpendInput {
                        spending_key: cec_crypto::SpendingKey::from_bytes(*sk.to_bytes()).unwrap(),
                        note: note.note.clone(),
                        path: ledger.tree().witness(note.action_index as u64).unwrap(),
                    }],
                    &[cec_crypto::PaymentOutput::new(
                        fvk.address_at(0u32, cec_crypto::Scope::External),
                        100,
                    )],
                    ledger.tree().root(),
                )
                .unwrap()
        })
        .collect()
}

#[test]
#[ignore = "fresh pinned owned wallet plan; genuine proof/native/full recovery"]
fn genuine_legacy_binary_wallet_scan_export_and_target_reconstruction() {
    let plan = Plan::load();
    plan.verify();
    let base = plan.fixture_root.join("phase3-payment-layouts");
    private_dir(&base);
    let mut results = Vec::new();
    for (name, legacy, swaps) in [
        ("legacy-ordinary", true, false),
        ("legacy-swap", true, true),
        ("fresh-binary", false, false),
    ] {
        let root = base.join(name);
        let mut f = if swaps {
            Fixture::fresh_swap(&root, &plan)
        } else {
            Fixture::fresh(&root, &plan)
        };
        let payment = payment_pair(&f);
        let now = 1_700_000_000; // Maintained fresh-wrapper genesis timestamp.
        let mut schedule = Schedule::new(&f);
        let first = ordinary_entry(&f, &schedule.ledger, &payment[0]);
        schedule.append(&f.genesis.crypto(), timestamp(now, 0, 1), vec![first]);
        schedule.publish(&mut f, &plan, "height1");
        let first_cache = f.config.history_cache.clone();
        let mut backend = if legacy {
            legacy_initial(&f, 1)
        } else {
            f.migrate_at_height(1)
        };
        assert_eq!(
            backend.wallet.store.metadata().unwrap().public_scan_count,
            1
        );
        let selected = PagedStateDescriptor::decode(&descriptor(&backend)).unwrap();
        assert_eq!(
            selected.payment_binary_from(),
            if legacy { None } else { Some(0) }
        );
        assert_eq!(backend.view.state_hash(), schedule.ledger.state_hash());
        assert_eq!(backend.view.payment(0).unwrap().payment, payment[0]);
        backend = export_repair_recover(&mut f, backend, &root, "prefix");
        let old_head = backend
            .wallet
            .store
            .joint_head()
            .unwrap()
            .selected_head_bytes()
            .unwrap();
        let old_public = backend
            .wallet
            .store
            .joint_head()
            .unwrap()
            .public_record_hash()
            .unwrap();
        let before_floor = backend
            .wallet
            .store
            .metadata()
            .unwrap()
            .private_floor
            .clone();
        let second = ordinary_entry(&f, &schedule.ledger, &payment[1]);
        schedule.append(&f.genesis.crypto(), timestamp(now, 1, 2), vec![second]);
        schedule.publish(&mut f, &plan, "height2");
        exact_prefix(&first_cache, &f.config.history_cache, 1);
        let second_cache = f.config.history_cache.clone();
        let completed = backend
            .wallet
            .begin_runtime_suffix(&f.genesis, &f.pages())
            .unwrap()
            .replay_with_cancel(
                &f.genesis,
                &f.pages(),
                &f.config.native_observer,
                &f.config.engine_genesis_file,
                &f.config.history_cache,
                2,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
        assert_eq!(completed.source_public_record_hash(), Some(old_public));
        let scan = backend.wallet.begin_runtime_scan(completed).unwrap();
        assert_eq!(scan.test_scan_cursor(), (1, false));
        // Cancellation of the real pending scan leaves the original selection.
        backend.wallet.cancel_runtime_scan(scan).unwrap();
        assert!(
            backend
                .wallet
                .store
                .joint_head()
                .unwrap()
                .selected_head_bytes()
                .unwrap()
                == old_head
        );
        assert_eq!(
            backend.wallet.store.metadata().unwrap().public_scan_count,
            1
        );
        scan_to(&f, &mut backend, 2);
        assert_eq!(
            backend.wallet.store.metadata().unwrap().public_scan_count,
            2
        );
        assert_ne!(
            backend
                .wallet
                .store
                .joint_head()
                .unwrap()
                .public_record_hash()
                .unwrap(),
            old_public
        );
        let cutoff = if legacy { 1 } else { 0 };
        assert_eq!(
            PagedStateDescriptor::decode(&descriptor(&backend))
                .unwrap()
                .payment_binary_from(),
            Some(cutoff)
        );
        for (i, raw) in payment.iter().enumerate() {
            let row = backend.view.payment(i as u64).unwrap();
            assert_eq!(&row.payment, raw);
            assert_eq!(row.tx, cec_crypto::transaction_id(raw));
            assert_eq!((row.height, row.index), (i as u64 + 1, 0));
            assert_eq!(row.first_position, 2 + 2 * i as u64);
        }
        if let Some(floor) = before_floor {
            assert!(
                backend
                    .wallet
                    .store
                    .metadata()
                    .unwrap()
                    .private_floor
                    .as_ref()
                    .unwrap()
                    .height
                    >= floor.height
            );
        }
        schedule.append(&f.genesis.crypto(), timestamp(now, 2, 3), vec![]);
        schedule.publish(&mut f, &plan, "height3");
        exact_prefix(&second_cache, &f.config.history_cache, 2);
        scan_to(&f, &mut backend, 3);
        assert_eq!(
            PagedStateDescriptor::decode(&descriptor(&backend))
                .unwrap()
                .payment_binary_from(),
            Some(cutoff)
        );
        assert_eq!(backend.view.state_hash(), schedule.ledger.state_hash());
        backend = export_repair_recover(&mut f, backend, &root, "suffix");
        let config = crate::cli::Config::read(&root.join("config.json")).unwrap();
        let mut current = crate::current_wallet::CurrentWallet {
            wallet: backend.wallet,
            view: backend.view,
            config,
            genesis: f.genesis.clone(),
        };
        let balances = current.balances().unwrap();
        assert_eq!(balances.spendable, 200);
        assert_eq!(balances.pending, 0);
        assert_eq!(balances.guarded, 0);
        let current_notes = current.current_notes().unwrap();
        assert!(current_notes.iter().all(|n| n.position.is_some()));
        results.push(serde_json::json!({"scenario":name,"status":"PASS","heights":3,"payments":2,"cutoff":cutoff,"nonzero_cursor_preserved":true,"source_binding_checked":true,"pending_scan_cancelled_without_selection":true,"exact_original_head_after_repair_and_full_recovery":true,"keyring_copies":0,"exported_selected_metadata":true}));
        drop(current);
    }
    write600(
        &base.join("results.json"),
        &serde_json::to_vec_pretty(&results).unwrap(),
    );
    println!(
        "P3_PAYMENT_LAYOUT_WALLET_PASS scenarios=3 signed_heights=9 payments=6 repair=6 full_recovery=6 keyring_copies=0"
    );
}
