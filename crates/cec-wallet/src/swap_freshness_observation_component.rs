//! OBS1 reuses the genuine DIAG6 corpus and ordinary protected setup. Only the
//! informational owner refresh changes lanes; financial setup and reference
//! advancement retain full archive publication and both independent audits.
use super::*;
use crate::{swap_freshness_publication_fixture::PublicationFixture, wallet_v2::WalletV2};
use cec_abci::incremental::VerifiedIncremental;
use cec_swap_base::nam::{ComponentClock, NativeFunding};
use cec_swap_btc::nam::LocalNamAdapter;
use serde_json::{Value, json};
use std::path::Path;

fn head_state(wallet: &WalletV2) -> Value {
    let head = wallet.store.joint_head().unwrap();
    json!({
        "selection":hex::encode(head.selection_hash().unwrap()),
        "private_manifest":hex::encode(head.private_manifest_hash().unwrap()),
        "public_record":hex::encode(head.public_record_hash().unwrap()),
        "height":head.replay_height().unwrap(),"generation":head.generation().unwrap()
    })
}

fn state(wallet: &mut WalletV2) -> Value {
    let selected = head_state(wallet);
    json!({"selected":selected,
        "locks":wallet.store.inspection_locks().unwrap(),
        "commands":wallet.store.pndr_send_commands(256).unwrap(),
        "financial_metadata_sha256":hex::encode(Sha256::digest(wallet.store.financial_metadata_bytes().unwrap().as_slice()))})
}

fn work(wallet: &WalletV2, publication: &PublicationFixture) -> Value {
    let head = wallet.store.joint_head().unwrap().work();
    json!({
        "private_archive_builds":crate::indexed_store::observation_archive_build_count(),
        "archive_verifier_pairs":head.archive_verification_calls,
        "archive_audits":head.archive_verification_calls * 2,
        "native_joint_head_selections":head.native_joint_head_selections,
        "provider_publications":publication.stats().unwrap()["publications"],
        "head_writes":head.head_writes
    })
}

fn unchanged_work(before: &Value, after: &Value) {
    assert_eq!(
        before, after,
        "observation performed forbidden archive/selection work"
    );
}

fn observe(
    wallet: &WalletV2,
    native: &NativeFixture,
    paths: &HistoryPaths<'_>,
    target: u64,
    parent: Instant,
) -> crate::Result<cec_abci::incremental::ObservedIncremental> {
    pndr_import_history::observe_with(
        wallet,
        &native.genesis,
        paths,
        parent,
        |from, same_parent| {
            assert_eq!(same_parent, parent);
            assert_eq!(
                from, 3,
                "public observation must preserve H3 protected base"
            );
            Ok(target)
        },
    )
}

fn record_target(target: &cec_abci::incremental::ObservedIncremental, seconds: f64) -> Value {
    let work = target.work();
    let successor = target.successor_work();
    let target_history = target.target_work();
    let target_indexes = target.index_work();
    let successor_indexes = target.successor_index_work();
    let aggregate = |rows: &[cec_ledger::page_store::Work]| {
        json!({
        "object_reads":rows.iter().map(|w| w.object_reads).sum::<u64>(),
        "object_writes":rows.iter().map(|w| w.object_writes).sum::<u64>(),
        "bytes_read":rows.iter().map(|w| w.bytes_read).sum::<u64>(),
        "bytes_written":rows.iter().map(|w| w.bytes_written).sum::<u64>(),
        "syncs":rows.iter().map(|w| w.syncs).sum::<u64>() })
    };
    let target_ledger = target.ledger_work();
    let successor_ledger = target.successor_ledger_work();
    json!({"height":target.height(),"consensus_seconds":target.consensus_time().unwrap().seconds,
    "protected_base_height":target.source_height(),"elapsed_seconds":seconds,
    "native_files":work.native_files,"native_bytes":work.native_bytes,
    "native_commits":work.native_commits,"entry_bytes":work.entry_bytes,"proof_checks":work.proof_checks,
    "authorization_checks":work.authorization_checks,
    "history_counters_complete":work.history_counters_complete,
    "target_history_work":{"native_files":target_history.native_files,
        "native_bytes":target_history.native_bytes,"native_commits":target_history.native_commits,
        "entry_bytes":target_history.entry_bytes,"proof_checks":target_history.proof_checks},
    "signed_successor_height":target.successor_height(),
    "signed_successor_block_hash_hex":hex::encode(target.successor_block_hash()),
    "signed_successor_work":{"native_files":successor.native_files,
        "native_bytes":successor.native_bytes,"native_commits":successor.native_commits,"entry_bytes":successor.entry_bytes,
        "proof_checks":successor.proof_checks,"authorization_checks":successor.authorization_checks,
        "history_counters_complete":successor.history_counters_complete},
    "work_scope":"target replay plus required signed-successor authentication; successor work is nested",
    "public_cow_work":{
        "target_indexes":aggregate(&target_indexes),
        "successor_indexes":aggregate(successor_indexes),
        "target_evidence":aggregate(&[target.evidence_work()]),
        "successor_evidence":aggregate(&[target.successor_evidence_work()]),
        "target_ledger":{"index_rows_loaded":target_ledger.index_rows_loaded,
            "index_encoded_bytes_loaded":target_ledger.index_encoded_bytes_loaded},
        "successor_ledger":{"index_rows_loaded":successor_ledger.index_rows_loaded,
            "index_encoded_bytes_loaded":successor_ledger.index_encoded_bytes_loaded}
    }})
}

/// A fresh retained native reservation, whose note is independently checked
/// against the genuine selected Claim before private DATA is installed. This
/// setup does not claim encrypted PNDR delivery/recovery qualification.
fn pending_obligation(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    native: &NativeFixture,
    trade: Id,
    root: &Path,
) -> (Id, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    use crate::wallet_store::{NamNoteData, pndr_import::ImportAssociation};
    let secret = wallet.nam_secret().unwrap();
    let commitment = native.payout.commitment().unwrap().bytes();
    let mut found = None;
    for index in 0..view.payment_count() {
        let row = view.payment(index).unwrap();
        if row.tx != native.consumption_winner {
            continue;
        }
        let verified = crate::wallet_v2::native_verifier(view.network_descriptor())
            .unwrap()
            .verify(&row.payment)
            .unwrap();
        for (output_index, output) in verified.body().outputs.iter().enumerate() {
            if output.bytes() == commitment {
                assert!(found.is_none());
                found = Some((
                    output_index as u16,
                    row.first_position + output_index as u64,
                ));
            }
        }
    }
    let (output_index, position) = found.expect("selected genuine Claim payout");
    let membership = view.nam_witness(position).unwrap();
    let owned_witness = cec_nam::proof::SpendWitness::new(
        native.payout.clone(),
        secret.field(),
        membership.clone(),
    )
    .unwrap();
    assert_eq!(owned_witness.root().unwrap().bytes(), view.root());
    assert_eq!(view.commitment(position).unwrap(), commitment);
    let nullifier = native.payout.nullifier(secret.field()).unwrap().bytes();
    assert_eq!(view.spend(&nullifier).unwrap(), None);
    let note = NamNoteData {
        origin: native.consumption_winner,
        output_index,
        nullifier,
        commitment,
        opening: native.payout.encode().unwrap().to_vec(),
        internal: false,
        position,
    };
    let context = view.context();
    let association = ImportAssociation {
        request: None,
        network: context.network,
        genesis: view.genesis_hash(),
        profile: context.profile,
        tid: note.origin,
        output_index,
        commitment,
        nullifier,
        position,
        accepted_height: view.height(),
        accepted_state: view.state_hash(),
    };
    let mut batch = wallet.store.batch();
    wallet
        .store
        .nam_append_owned_note(&mut batch, &note, &association)
        .unwrap();
    wallet.store.commit(batch).unwrap();
    wallet.refresh_view(view).unwrap();
    let mut command = [0; 32];
    rand_core::OsRng.fill_bytes(&mut command);
    let intent = IntentData {
        id: command,
        snapshot: CursorData {
            height: view.height(),
            state_hash: view.state_hash(),
        },
        anchor: view.root(),
        inputs: vec![nullifier],
        receiver: wallet.nam_owner().unwrap().bytes().to_vec(),
        sequence: 0,
        witnesses: vec![WitnessData {
            position: membership.position,
            siblings: membership.siblings.iter().map(|f| f.bytes()).collect(),
        }],
        selection_hash: view.selection_hash(),
    };
    wallet
        .store
        .reserve_intent_with_extra(intent, 32768, None)
        .unwrap();
    wallet.refresh_view(view).unwrap();
    assert_eq!(
        wallet
            .store
            .lock_data(&nullifier)
            .unwrap()
            .unwrap()
            .original,
        command
    );
    assert!(matches!(
        wallet.store.intent_state(&command).unwrap(),
        Some(IntentState::Prepared)
    ));
    let (request, receipt, request_bytes, receipt_bytes) = unknown_abort(root, trade);
    (command, request, receipt, request_bytes, receipt_bytes)
}

/// Same informational Abort shape as the retained original, delivered only to
/// an owned fixture listener that drops its reply and never invokes an actor.
fn unknown_abort(root: &Path, trade: Id) -> (PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    use std::{
        io::Read,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let client_root = root.join("unknown-client");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&client_root)
        .unwrap();
    let socket = root.join("unknown.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let received = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(5);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => panic!("fixture-only UNKNOWN listener: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut length = [0; 4];
        stream.read_exact(&mut length).unwrap();
        let length = u32::from_be_bytes(length) as usize;
        assert!((1..4096).contains(&length));
        let mut data = vec![0; length];
        stream.read_exact(&mut data).unwrap();
        let delivered: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(delivered["command"]["command"], "swap");
        assert_eq!(delivered["command"]["operation"]["op"], "external");
        assert_eq!(
            delivered["command"]["operation"]["trade_id_hex"],
            hex::encode(trade)
        );
        assert_eq!(
            delivered["command"]["operation"]["operation"]["operation"],
            "abort"
        );
        let mut eof = [0; 1];
        assert_eq!(stream.read(&mut eof).unwrap(), 0);
        // Drop the reply after an actual delivered request. No financial actor
        // or dispatch is started; the informational Abort stays UNKNOWN.
    });
    let client = crate::runtime_client::RuntimeClient::open(&socket, &client_root).unwrap();
    let retained = client
        .retain_swap(crate::swap_owner::Command::External {
            trade_id_hex: hex::encode(trade),
            operation: crate::swap_owner::ExternalCommand::Abort,
        })
        .unwrap();
    assert!(matches!(
        client.deliver_once(&retained).unwrap().status,
        crate::runtime_ipc::ResponseStatus::Unknown
    ));
    received.join().unwrap();
    fs::remove_file(socket).unwrap();
    let request = client.request_file(&retained).unwrap();
    let receipt = client.receipt_file(&retained).unwrap();
    (
        request.clone(),
        receipt.clone(),
        fs::read(request).unwrap(),
        fs::read(receipt).unwrap(),
    )
}

#[test]
fn retained_fixture_abort_unknown_keeps_exact_request_and_receipt() {
    let root = crate::tests::scratch();
    let mut trade = [0; 32];
    rand_core::OsRng.fill_bytes(&mut trade);
    let (request, receipt, request_bytes, receipt_bytes) = unknown_abort(&root, trade);
    let request_record: Value = serde_json::from_slice(&request_bytes).unwrap();
    let receipt_record: Value = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt_record["response"]["status"], "unknown");
    assert_eq!(receipt_record["phase"], "delivery_attempted_unknown");
    assert_eq!(
        request_record["local_request_id"],
        receipt_record["local_request_id"]
    );
    let id = request_record["local_request_id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    let reopened = crate::runtime_client::RuntimeClient::open(
        &root.join("unknown.sock"),
        &root.join("unknown-client"),
    )
    .unwrap();
    let retained = reopened.load(id).unwrap();
    assert!(matches!(
        reopened.deliver_once(&retained),
        Err(crate::runtime_client::ClientError::AlreadyAttempted)
    ));
    assert_eq!(fs::read(request).unwrap(), request_bytes);
    assert_eq!(fs::read(receipt).unwrap(), receipt_bytes);
    fs::remove_dir_all(root).unwrap();
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    mut wallet: WalletV2,
    mut view: VerifiedIncremental,
    mut native: NativeFixture,
    mut btc: BitcoinFixture,
    publication: PublicationFixture,
    approval: ApprovalData,
    trade: TradeData,
    spare_approval: ApprovalData,
    mut adapter: LocalNamAdapter,
    actual: NativeContext,
    clock: ComponentClock,
    root: PathBuf,
    pages: PathBuf,
    deadline: Instant,
    fixture_setup_seconds: f64,
    owner_setup_seconds: f64,
) {
    let paths = HistoryPaths {
        helper: &native.helper,
        engine_genesis: &native.engine_genesis,
        blocks: &native.history,
        pages: &pages,
    };
    let approved = approval.restore(&actual, approval.owner).unwrap();
    let protected_owner_setup_work = work(&wallet, &publication);
    let setup_started = Instant::now();
    view = pndr_import_history::advance_until(&mut wallet, &native.genesis, &paths, 2, deadline)
        .unwrap();
    let mut claimant = btc
        .create_adapter(
            &native.signed,
            &native.expected_native,
            &actual,
            &root.join("claim-journal"),
            &root.join("claim-keyring"),
        )
        .unwrap();
    claimant.set_component_clock(clock.clone()).unwrap();
    let funding = NativeFunding::verify_component(
        &mut view,
        &approved,
        native.funding_transaction,
        cec_nam::note::FieldBytes::new(trade.escrow).unwrap(),
        cec_nam::note::FieldBytes::new(trade.consumption).unwrap(),
        &clock,
    )
    .unwrap();
    let external_setup = btc
        .fund_and_claim(&mut adapter, &mut claimant, &funding)
        .unwrap();
    drop(funding);
    drop(claimant);
    view = pndr_import_history::advance_until(&mut wallet, &native.genesis, &paths, 3, deadline)
        .unwrap();
    let (pending, unknown_request, unknown_receipt, unknown_request_bytes, unknown_receipt_bytes) =
        pending_obligation(&mut wallet, &mut view, &native, trade.id, &root);
    let pending_intent = serde_json::to_vec(&wallet.store.intent_data(&pending).unwrap()).unwrap();
    let financial_setup_seconds = setup_started.elapsed().as_secs_f64();
    let selected_before = state(&mut wallet);
    assert!(!selected_before["locks"].as_array().unwrap().is_empty());
    let work_before = work(&wallet, &publication);
    let external_checkpoint_before = adapter.journal_checkpoint();
    // Equal bytes/heads do not make two independent replay starts share a seal.
    // A completion can finish only with the exact lease minted by its own start.
    let (start_a, lease_a) = cec_abci::incremental::begin_observation_suffix(
        &native.genesis,
        wallet.store.joint_head().unwrap(),
        &pages,
    )
    .unwrap();
    let (start_b, lease_b) = cec_abci::incremental::begin_observation_suffix(
        &native.genesis,
        wallet.store.joint_head().unwrap(),
        &pages,
    )
    .unwrap();
    drop(start_b);
    let completed_a = start_a
        .replay_with_cancel(
            &native.genesis,
            &pages,
            &native.helper,
            &native.engine_genesis,
            &native.history,
            3,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap();
    assert!(
        completed_a
            .observe_after_successor(
                lease_b,
                &native.genesis,
                &pages,
                &native.helper,
                &native.engine_genesis,
                &native.history,
                Arc::new(AtomicBool::new(false)),
                deadline
            )
            .is_err()
    );
    drop(lease_a);
    unchanged_work(&work_before, &work(&wallet, &publication));
    clock.advance_seconds(414).unwrap();
    let requests = root.join("requests");
    fs::create_dir(&requests).unwrap();
    fs::write(
        requests.join("final-external-bob.json"),
        serde_json::to_vec(&json!({
        "fixture_trade":hex::encode(trade.id)}))
        .unwrap(),
    )
    .unwrap();
    let terms = json!({"timing":{"external_clock_lag":300,"clock_uncertainty":2}});
    fs::write(
        requests.join("terms.json"),
        serde_json::to_vec(&terms).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("trade.json"),
        serde_json::to_vec(&json!({"terms":terms})).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("late-core.json"),
        serde_json::to_vec(&btc.late_schedule_descriptor()).unwrap(),
    )
    .unwrap();
    fs::write(root.join("late-now"), clock.sample().unwrap().0.to_string()).unwrap();
    let fd: i32 = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_FD")
        .unwrap()
        .parse()
        .unwrap();
    let scope = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_SCOPE").unwrap();
    let resample_clock = clock.clone();
    let resample_now = root.join("late-now");
    let scheduled = AbortClock {
        component: Some(clock.clone()),
        after_external: std::cell::RefCell::new(Some(Box::new(move || {
            resample_clock.advance_seconds(295).unwrap();
            fs::write(
                &resample_now,
                resample_clock.sample().unwrap().0.to_string(),
            )
            .unwrap();
        }))),
        late_schedule_fixture: std::cell::RefCell::new(Some(Box::new(move || {
            bitcoin::late_abort_schedule_request(fd, &scope, deadline)
        }))),
        ..Default::default()
    };
    let mut targets = Vec::new();
    let rpc_before = cec_swap_btc::rpc::metrics_snapshot();
    let observation_started = Instant::now();
    let result = bitcoin::observe_bitcoin_abort(
        &mut wallet,
        &trade,
        &approved,
        native.funding_transaction,
        &mut adapter,
        deadline,
        |wallet, parent| {
            assert_eq!(parent, deadline);
            let target = if targets.is_empty() { 38 } else { 63 };
            let target_work_before = work(wallet, &publication);
            let target_head_before = head_state(wallet);
            let started = Instant::now();
            let observed = observe(wallet, &native, &paths, target, parent)?;
            let mut row = record_target(&observed, started.elapsed().as_secs_f64());
            row["work_before"] = target_work_before;
            row["protected_head_before"] = target_head_before;
            targets.push(row);
            Ok(observed)
        },
        &scheduled,
    )
    .unwrap();
    let observation_seconds = observation_started.elapsed().as_secs_f64();
    let observation_rpc = cec_swap_btc::rpc::metrics_snapshot().delta_since(rpc_before);
    assert_eq!(targets.len(), 2);
    assert!(scheduled.late_schedule_sent.get());
    assert!(scheduled.late_schedule_fixture.borrow().is_none());
    assert_eq!(result["decision"], "native_resolved");
    assert_eq!(result["external"]["state"], "Claimed");
    assert_eq!(
        result["native_consumed_by_transaction_id_hex"],
        hex::encode(native.consumption_winner)
    );
    assert_eq!(
        result["native_observation_provenance"]["protected_base_height"],
        3
    );
    assert_eq!(
        result["native_observation_provenance"]["observed_target_height"],
        63
    );
    assert_eq!(
        result["native_observation_provenance"]["selected_into_wallet"],
        false
    );
    assert_eq!(state(&mut wallet), selected_before);
    unchanged_work(&work_before, &work(&wallet, &publication));
    assert_eq!(adapter.attempt_ids(), vec![external_setup.fund_attempt]);
    assert!(
        adapter.journal_checkpoint().0 > external_checkpoint_before.0,
        "actual BTC observation persists its normal external journal"
    );
    let observation_work_after = work(&wallet, &publication);
    for index in 0..targets.len() {
        let after = if index + 1 < targets.len() {
            targets[index + 1]["work_before"].clone()
        } else {
            observation_work_after.clone()
        };
        let head_after = if index + 1 < targets.len() {
            targets[index + 1]["protected_head_before"].clone()
        } else {
            head_state(&wallet)
        };
        unchanged_work(&targets[index]["work_before"], &after);
        assert_eq!(targets[index]["protected_head_before"], head_after);
        targets[index]["work_after"] = after;
        targets[index]["protected_head_after"] = head_after;
    }
    let mut refusals = vec!["cross_start_observation_lease"];

    let mut calls = 0;
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            Instant::now(),
            |_, _| {
                calls += 1;
                Err(crate::WalletError::Network)
            },
            &scheduled
        )
        .is_err()
    );
    assert_eq!(calls, 0);
    refusals.push("expired_parent_before_fetch");
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |_, _| Err(crate::WalletError::Network),
            &scheduled
        )
        .is_err()
    );
    refusals.push("unavailable_source");
    for field in ["trade", "owner", "context", "approval", "C", "N"] {
        let mut bad = trade.clone();
        match field {
            "trade" => bad.id[0] ^= 1,
            "owner" => bad.owner[0] ^= 1,
            "context" => bad.native.engine_genesis[0] ^= 1,
            "approval" => {
                let mut b = cec_api::decode(&bad.agreement, 32768).unwrap();
                let last = b.len() - 1;
                b[last] ^= 1;
                bad.agreement = cec_api::encode(&b);
            }
            "C" => bad.escrow[0] ^= 1,
            "N" => bad.consumption[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(
            bitcoin::observe_bitcoin_abort(
                &mut wallet,
                &bad,
                &approved,
                native.funding_transaction,
                &mut adapter,
                deadline,
                |w, p| observe(w, &native, &paths, 63, p),
                &scheduled
            )
            .is_err(),
            "crossed {field}"
        );
    }
    refusals.push("crossed_trade_owner_context_approval_C_N");
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            [91; 32],
            &mut adapter,
            deadline,
            |w, p| observe(w, &native, &paths, 63, p),
            &scheduled
        )
        .is_err()
    );
    refusals.push("wrong_fund");
    let commit = native.history.join("commit-64.json");
    let original = fs::read(&commit).unwrap();
    fs::remove_file(&commit).unwrap();
    assert!(
        Instant::now() < deadline,
        "successor refusal must start under live original parent"
    );
    assert!(observe(&wallet, &native, &paths, 63, deadline).is_err());
    assert!(
        Instant::now() < deadline,
        "successor refusal must not be deadline expiry"
    );
    fs::write(&commit, &original).unwrap();
    refusals.push("missing_signed_successor");
    let mut changed: Value = serde_json::from_slice(&original).unwrap();
    let header = if changed.get("result").is_some() {
        &mut changed["result"]
    } else {
        &mut changed
    };
    for sig in header["signed_header"]["commit"]["signatures"]
        .as_array_mut()
        .unwrap()
    {
        sig["signature"] = json!(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        );
    }
    fs::write(&commit, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(
        Instant::now() < deadline,
        "successor refusal must start under live original parent"
    );
    assert!(observe(&wallet, &native, &paths, 63, deadline).is_err());
    assert!(
        Instant::now() < deadline,
        "successor refusal must not be deadline expiry"
    );
    fs::write(&commit, &original).unwrap();
    refusals.push("tampered_signed_successor");
    assert_eq!(state(&mut wallet), selected_before);
    unchanged_work(&work_before, &work(&wallet, &publication));
    assert_eq!(fs::read(&unknown_receipt).unwrap(), unknown_receipt_bytes);
    assert_eq!(fs::read(&unknown_request).unwrap(), unknown_request_bytes);
    assert_eq!(
        serde_json::to_vec(&wallet.store.intent_data(&pending).unwrap()).unwrap(),
        pending_intent
    );
    let checkpoint = adapter.journal_checkpoint();
    drop(adapter);
    adapter = btc
        .open_adapter(
            &native.signed,
            &native.expected_external,
            &actual,
            &root.join("external-journal"),
            &root.join("external-keyring"),
        )
        .unwrap();
    adapter.set_component_clock(clock.clone()).unwrap();
    assert_eq!(adapter.journal_checkpoint(), checkpoint);
    assert_eq!(adapter.attempt_ids(), vec![external_setup.fund_attempt]);
    // A legitimate private approval mutation is setup for stale-base refusal,
    // outside the observation zero-work snapshot and without any monetary effect.
    // Restored identical H63/H64 bytes must verify under the same live parent,
    // distinguishing both corrupted/missing-successor refusals from expiry.
    assert!(Instant::now() < deadline);
    let stale = observe(&wallet, &native, &paths, 63, deadline).unwrap();
    assert!(Instant::now() < deadline);
    wallet.store.retain_swap_approval(&spare_approval).unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let changed_state = state(&mut wallet);
    let changed_work = work(&wallet, &publication);
    let mut stale = Some(stale);
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |_, _| Ok(stale.take().unwrap()),
            &scheduled
        )
        .is_err()
    );
    assert_eq!(state(&mut wallet), changed_state);
    unchanged_work(&changed_work, &work(&wallet, &publication));
    refusals.push("changed_private_base_lease");
    // The normal selected reference follows monotonically from the same H3
    // base. It cannot rewind/copy an active signer, and must do archive work.
    let mut stale_public = Some(observe(&wallet, &native, &paths, 63, deadline).unwrap());
    let reference_started = Instant::now();
    let before_reference = work(&wallet, &publication);
    view = pndr_import_history::advance_until(&mut wallet, &native.genesis, &paths, 63, deadline)
        .unwrap();
    let reference = bitcoin::observe_bitcoin_abort_selected(
        &mut view,
        &trade,
        &approved,
        native.funding_transaction,
        &mut adapter,
        deadline,
        &scheduled,
    )
    .unwrap();
    let reference_seconds = reference_started.elapsed().as_secs_f64();
    let after_reference = work(&wallet, &publication);
    for field in [
        "private_archive_builds",
        "archive_verifier_pairs",
        "provider_publications",
        "native_joint_head_selections",
    ] {
        assert!(
            after_reference[field].as_u64().unwrap() > before_reference[field].as_u64().unwrap(),
            "ordinary financial/protected reference must retain {field}"
        );
    }
    for field in [
        "decision",
        "native_funding_transaction_id_hex",
        "native_escrow_commitment_hex",
        "native_consumption_hex",
        "native_verified_height",
        "native_consensus_time",
        "native_consumed_by_transaction_id_hex",
        "financial_effects",
        "external",
    ] {
        assert_eq!(result[field], reference[field], "reference field {field}");
    }
    let reference_state = state(&mut wallet);
    let reference_work = work(&wallet, &publication);
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |_, _| Ok(stale_public.take().unwrap()),
            &scheduled
        )
        .is_err()
    );
    assert_eq!(state(&mut wallet), reference_state);
    unchanged_work(&reference_work, &work(&wallet, &publication));
    refusals.push("changed_public_base_lease");
    // Currentness rejects a real changed Core tip; no stale observation is
    // relabeled as a current one. This fresh fixture suffix is not a new grant.
    let external = adapter.observe_abort().unwrap();
    btc.mine_suffix(clock.sample().unwrap().0).unwrap();
    assert!(adapter.check_abort_observation(&external).is_err());
    refusals.push("changed_bitcoin_tip");
    // Strict observation-lifetime equality is exercised after actual BTC work,
    // under the same sealed clock and already-consumed scheduling decision.
    let equality_clock = clock.clone();
    *scheduled.after_external.borrow_mut() = Some(Box::new(move || {
        equality_clock.advance_seconds(298).unwrap();
    }));
    let mut equality_targets = 0;
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |w, p| {
                equality_targets += 1;
                pndr_import_history::observe_with(w, &native.genesis, &paths, p, |from, _| Ok(from))
            },
            &scheduled
        )
        .is_err()
    );
    assert_eq!(equality_targets, 2);
    refusals.push("strict_lifetime_equality_after_actual_bitcoin");
    clock.advance_seconds(300).unwrap();
    let before_stale = work(&wallet, &publication);
    let before_stale_state = state(&mut wallet);
    let mut no_progress = 0;
    assert!(
        bitcoin::observe_bitcoin_abort(
            &mut wallet,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |w, p| {
                no_progress += 1;
                pndr_import_history::observe_with(w, &native.genesis, &paths, p, |from, _| Ok(from))
            },
            &scheduled
        )
        .is_err()
    );
    assert_eq!(no_progress, 2);
    refusals.push("finite_two_targets_no_progress");
    assert_eq!(state(&mut wallet), before_stale_state);
    unchanged_work(&before_stale, &work(&wallet, &publication));
    assert!(matches!(
        wallet.store.intent_state(&pending).unwrap(),
        Some(IntentState::Prepared)
    ));
    assert_eq!(fs::read(&unknown_receipt).unwrap(), unknown_receipt_bytes);
    assert_eq!(native.work.monetary_proofs, 3);
    assert_eq!(fs::read(&unknown_request).unwrap(), unknown_request_bytes);
    assert_eq!(
        serde_json::to_vec(&wallet.store.intent_data(&pending).unwrap()).unwrap(),
        pending_intent
    );
    let final_state = state(&mut wallet);
    let final_height = view.height();
    let mut evidence = json!({"status":"genuine OBS1 owner composition checked",
        "parent_deadline_monotonic_ns":std::env::var("CEC_NAM_PHASE_DEADLINE_NS").unwrap().parse::<u64>().unwrap(),
        "parent_budget_seconds":180,"parent_scope":"one Python/Rust/Core absolute parent from before fixture setup",
        "fixture_setup_seconds":fixture_setup_seconds,"owner_setup_seconds":owner_setup_seconds,
        "financial_setup_seconds":financial_setup_seconds,"external_setup":external_setup.evidence,
        "protected_owner_setup_work":protected_owner_setup_work,
        "observation_seconds":observation_seconds,"observation_rpc":observation_rpc,
        "targets":targets,"result":result,"reference":reference,
        "reference_seconds":reference_seconds,"reference_work_before":before_reference,
        "reference_work_after":after_reference,"observation_work_before":work_before,
        "observation_work_after":observation_work_after,"refusals":refusals,
        "no_progress_targets":no_progress,"native_work":native.work,
        "observation_monetary_proofs":0,"observation_trade_signatures":0,
        "observation_trade_dispatches":0,"nonempty_prepared_lock_preserved":true,
        "unknown_receipt_preserved":true,"unknown_request_bytes":unknown_request_bytes.len(),
        "unknown_scope":"actual retained informational External Abort for this trade/dropped IPC reply; native pending reservation is separate; no actor dispatch",
        "private_note_setup_scope":"genuine selected payout, ownership and witness; no PNDR delivery qualification",
        "late_schedule_shared_once":scheduled.late_schedule_sent.get(),
        "virtual_delays_seconds":[414,295,298,300],"original_operations":0});
    drop(adapter);
    drop(view);
    drop(wallet);
    let before_reopen_archive_builds = crate::indexed_store::observation_archive_build_count();
    let reopen_started = Instant::now();
    let (mut reopened, reopened_view) = publication
        .reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &native.genesis,
            &pages,
        )
        .unwrap();
    evidence["owner_reopen_seconds"] = json!(reopen_started.elapsed().as_secs_f64());
    evidence["owner_reopen_work"] = json!(reopened.store.joint_head().unwrap().work());
    evidence["before_reopen_archive_builds"] = json!(before_reopen_archive_builds);
    evidence["after_reopen_archive_builds"] =
        json!(crate::indexed_store::observation_archive_build_count());
    assert_eq!(reopened_view.height(), final_height);
    assert_eq!(state(&mut reopened), final_state);
    assert!(matches!(
        reopened.store.intent_state(&pending).unwrap(),
        Some(IntentState::Prepared)
    ));
    assert_eq!(fs::read(unknown_receipt).unwrap(), unknown_receipt_bytes);
    assert_eq!(fs::read(unknown_request).unwrap(), unknown_request_bytes);
    assert_eq!(
        serde_json::to_vec(&reopened.store.intent_data(&pending).unwrap()).unwrap(),
        pending_intent
    );
    fs::write(
        root.join("observation-composition.json"),
        serde_json::to_vec(&evidence).unwrap(),
    )
    .unwrap();
    drop(reopened_view);
    drop(reopened);
    publication.close().unwrap();
    native.finish();
    btc.stop();
    eprintln!(
        "OBS1_COMPONENT PASS targets=2 retained_fund_attempts=1 observation_archive_builds=0 observation_archive_audits=0 observation_provider_publications=0 observation_native_selections=0"
    );
}
