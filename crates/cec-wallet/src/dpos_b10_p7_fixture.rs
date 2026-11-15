//! One finite continuation, one original Transfer and one genuine adopted claim.
//! The retained live claim is explicitly an unresolved terminal-lifetime obligation.
use super::*;
use cec_core::{handover::Capacity, pndr_dpos_b10_p7_binding as p7};

pub(super) fn workload_preflight() {
    p7::WindowSchedule::selected().validate().unwrap();
    integrated::workload_preflight(); // Same production resource and completion capacities.
    let budget = p7::checked_lifetime_budget(32, u64::MAX, 8, 64).unwrap();
    assert_eq!(budget.accepted_operations, 32 * 64);
    assert_eq!(budget.applied_receipts, 32 * 64);
    assert_eq!(budget.nullifiers, 32 * 64 * 3);
    assert_eq!(budget.note_leaves, 64 + 32 * 64 * 7);
    assert_eq!(p7::MAX_FRESH_WORK, 2);
    assert!(2 <= p7::MAX_WRITER_ORIGINALS);
    assert!(cec_ledger::lifetime::BODY_BYTES + 4 <= p7::MAX_FRAME_BYTES);
    // Two complete full stable-slot dependencies; adoption may leave one claim
    // with two retained histories. Its future right remains inside the same
    // aggregate envelope and is not advertised as guaranteed terminal payout.
    let slots = Capacity::DposB03Local.max_slots();
    let certificate =
        41 + cec_core::certificate::AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
    let original = cec_nam::operation::MAX_CANDIDATE + 3 * certificate + 128;
    let future = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    assert!(2 * original + 12 * future <= Capacity::DposB03Local.max_origin_dependency_bytes());
    assert!(2 * original + 48 * future <= Capacity::DposB03Local.global_dependency_bytes());
}
pub(super) fn bounds() -> Value {
    json!({"F":20,"signed_F_plus_1":21,"next_authority":22,"windows":[[1,16],[17,32]],
        "state_cut":14,"transition_entry":15,"selection_anchor":16,"aggregate_fresh_work":2,
        "selected_originals":2,"selected_markers":1,"claim_histories":2,"max_originals":12,
        "max_markers":8,"max_writer_facts":16,"required_cuts_max":5,
        "block_interval_ms":12000,"epoch_blocks":5,"terminal_right":p7::TERMINAL_LIMITATION,
        "chronology":["H1/H5/H10 before owner/proofs","genuine Adopt and target permission H11",
        "one target Reserve vote H11; original D11","fresh otherwise-valid NoExpiration refuses at H12",
        "F14 state cut; selection H15; independent native anchor H16",
        "same custody reopen; original quorum and completion H18","F20 signed21 authenticates authority22"]})
}
pub(super) fn check_selection(ledger: &mut Ledger, authorization: &[u8], root: &Path) {
    let plain = ledger.clone();
    assert!(plain.descriptor().dpos_b10_lifetime_local());
    assert!(!plain.descriptor().dpos_b10_integrated_local());
    assert!(!plain.descriptor().network_admission_allowed());
    ledger
        .authorize_dpos_b10_lifetime_local(authorization, root)
        .unwrap();
    for (field, value) in [
        (
            "schema_version",
            json!(cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA),
        ),
        (
            "local_profile_hex",
            json!(hex::encode(cec_core::pndr_dpos_b10_p6_binding::profile())),
        ),
        (
            "run_root",
            json!(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT),
        ),
        ("claimant_root", json!(root.join("owner"))),
        ("config_hash_hex", json!(hex::encode([0; 32]))),
    ] {
        let mut wrong: Value = serde_json::from_slice(authorization).unwrap();
        wrong[field] = value;
        assert!(
            plain
                .clone()
                .authorize_dpos_b10_lifetime_local(&cec_core::cj::encode(&wrong).unwrap(), root)
                .is_err()
        );
    }
}
fn workers(root: &Path) -> caller::Workers {
    let roles: Value =
        serde_json::from_slice(&fs::read(root.join("worker-roles.json")).unwrap()).unwrap();
    caller::Workers {
        fixture: role(&roles["pndr-nd1-fixture"]),
        contact: role(&roles["pndr-contact-history-worker"]),
        seal: role(&roles["pndr-nd1-seal-worker"]),
        open: role(&roles["pndr-nd1-worker"]),
    }
}
fn command(owner: &mut CurrentWallet, operation: Command) -> Value {
    let gate =
        crate::interactive_authority::InteractiveAuthority::new([91; 32], false, [92; 32]).unwrap();
    let stamp = gate.authentication_stamp().unwrap();
    let session = gate.open_session_if(&stamp).unwrap();
    let typed = TypedRuntimeCommand::Staking {
        operation: operation.clone(),
    };
    let wire = match crate::interactive_authority::classify(&typed) {
        crate::interactive_authority::ActionClass::Read => gate.session_wire(&session).unwrap(),
        crate::interactive_authority::ActionClass::Ordinary => {
            let preview = gate.preview_runtime(&session, &typed).unwrap();
            gate.approve_ordinary(&session, &preview).unwrap()
        }
        _ => panic!("unselected owner action"),
    };
    tokio::task::block_in_place(|| owner.dpos_b10_authorized_command(operation, &gate, &wire))
        .unwrap()
}
/// The same proved owner original is offered again; no new owner intent,
/// replacement proof, quota allocation, reservation or signature is created.
fn aggregate_refusal(
    history: &History,
    original: &[u8],
    target: [u8; 32],
    adopt: [u8; 32],
    declined: [u8; 32],
) {
    let retained = [target, adopt];
    assert_ne!(retained[0], retained[1]);
    for writer in &history.writers {
        let ledger = writer.snapshot().unwrap();
        assert_eq!(ledger.height(), 17);
        assert!(p7::fresh_work_allowed(
            ledger.height(),
            ledger.staking().unwrap().lifetime_selection().is_some()
        ));
        ledger
            .verify_payment_admission(&NativeCrypto::new(), original)
            .unwrap();
        let before = writer.status().unwrap();
        let credit = writer.financial_handover_status().unwrap();
        assert!(credit.ready);
        assert_eq!(credit.lifetime_known_originals, 2);
        let known = retained.map(|id| writer.historical_payment_duties(id).unwrap());
        assert!(known.iter().all(|duties| duties.has_duty()));
        let declined_before = writer.historical_payment_duties(declined).unwrap();
        assert!(!declined_before.has_duty());
        assert!(
            matches!(writer.reserve(original), Err(cec_store::StoreError::Busy)),
            "permanent aggregate limit cannot renew at successor entry"
        );
        assert_eq!(writer.status().unwrap(), before);
        assert_eq!(writer.financial_handover_status().unwrap(), credit);
        assert_eq!(
            retained.map(|id| writer.historical_payment_duties(id).unwrap()),
            known
        );
        assert_eq!(
            writer.historical_payment_duties(declined).unwrap(),
            declined_before
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
    }
}
fn candidate(owner: &mut CurrentWallet, plan: &str) -> Vec<u8> {
    let row = owner
        .wallet
        .store
        .dpos_candidate(&hex::decode(plan).unwrap().try_into().unwrap())
        .unwrap()
        .unwrap();
    cec_api::decode(&row.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap()
}
/// Continue only attempt 01's diagnosed H0 application-allowlist failure.
/// All four original writer databases and custody remain authoritative; the
/// producer authenticates its exact complete init history before new signatures.
pub(super) async fn continue_h0(
    root: PathBuf,
    helper: PathBuf,
    producer: PathBuf,
    started: Instant,
) {
    workload_preflight();
    assert_eq!(root, Path::new(p7::RUN_ROOT));
    assert_eq!(
        fs::read_dir(root.join("driver-decisions")).unwrap().count(),
        2
    );
    assert_eq!(fs::read_dir(root.join("public/blocks")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(root.join("requests")).unwrap().count(), 0);
    assert!(!root.join("owner").exists() && !root.join("claimant").exists());
    for index in 0..4 {
        assert!(config(&root, index).database.is_dir());
    }
    let descriptor = fs::read(root.join("descriptor.json")).unwrap();
    let pins: Value =
        serde_json::from_slice(&fs::read(root.join("initialization-trust.json")).unwrap()).unwrap();
    let trust = cec_ledger::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&pins["genesis_artifact"]),
            proof: id(&pins["proof"]),
            policy: id(&pins["policy"]),
        },
        descriptor: id(&pins["descriptor"]),
    };
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    assert_eq!(*material.trust(), trust);
    let artifacts = material.artifacts();
    let initial = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &fs::read(root.join("nam-genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let init: Value =
        serde_json::from_slice(&fs::read(root.join("native-init-result.json")).unwrap()).unwrap();
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        permit["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap()
    };
    let api_listener = TcpListener::bind(address(0)).unwrap();
    let proxy_listener = TcpListener::bind(address(1)).unwrap();
    let engine = root.join("engine/config/genesis.json");
    assert_eq!(
        fs::read(&engine).unwrap(),
        fs::read(root.join("public/engine-genesis.json")).unwrap()
    );
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    let mut loaded = ApplicationGenesis::load_b10_lifetime_local(
        &helper,
        &engine,
        &root.join("public/blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    assert_eq!(loaded.ledger().state_hash(), initial.state_hash());
    loaded
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    // This authenticated exact-prefix restoration emits no signature and never
    // regenerates keys, genesis, or a prior block.
    let remaining_seconds = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining_seconds > 0);
    let driver = signed::Driver::with_b10_p7_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(remaining_seconds),
    );
    let genesis = Arc::new(loaded);
    let writers = (0..4)
        .map(|index| {
            Arc::new(
                DurableWriter::open_nam_with_limits(
                    config(&root, index),
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            )
        })
        .collect();
    let mut history = History {
        root: root.clone(),
        engine,
        helper,
        genesis,
        rpc,
        driver,
        writers,
    };
    for writer in &history.writers {
        let ledger = writer.snapshot().unwrap();
        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.state_hash(), initial.state_hash());
        assert!(ledger.applied().is_empty() && ledger.committed_payments().is_empty());
        assert_eq!(ledger.staking().unwrap().admission_permission_count(), 0);
        assert!(ledger.staking().unwrap().lifetime_selection().is_none());
        let status = writer.status().unwrap();
        assert_eq!(status.reserve_count, 0);
        assert!(!status.signing_halted);
        let financial = writer.financial_handover_status().unwrap();
        assert!(financial.ready);
        assert_eq!(financial.lifetime_known_originals, 0);
    }
    retain_json(
        &root.join("CONTINUED-H0-02.json"),
        &json!({"original_genesis_sha256":init["genesis_sha256"],
        "original_private_decisions_authenticated":true,"restoration_new_signatures":0,
        "prior_writer_or_family_duties":0,"same_custody":true,
        "original_writer_databases_opened":4,"writer_floor":0,"original_init_and_context_unchanged":true,
        "diagnosis":"exact P7 profile missing from application continuity allowlist",
        "current_invocation_runtime_seconds":900,"cleanup_reserve_seconds":120}),
    );
    for _ in 1..=10 {
        advance(&mut history, vec![], false);
    }
    println!("B10_P7_BASIC_GATES_PASS H1 H5 H10 from original H0");
    let read_seed = |name: &str| {
        zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(fs::read(root.join("custody").join(name)).unwrap()).unwrap(),
        )
    };
    let seed = read_seed("owner.seed");
    let finalizer = SigningKey::from_bytes(&read_seed("finalizer.seed"));
    let issuer = SigningKey::from_bytes(&read_seed("issuer.seed"));
    let target_seed = read_seed("target-owner.seed");
    run_trace(
        history,
        artifacts,
        trust,
        initial,
        init,
        authorization,
        *seed,
        finalizer,
        issuer,
        *target_seed,
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

/// One current public-state encoding per changed phase. These lengths are
/// encoder evidence, not a measurement of physical database or journal growth.
fn phase_inventory(history: &History, ledger: &Ledger, name: &str) {
    let state = ledger.staking().unwrap();
    let encoded_bytes = state.encode().unwrap().len();
    let maximum_encoded_bytes = state.maximum_encoded_bytes().unwrap();
    assert!(encoded_bytes <= maximum_encoded_bytes);
    let writers = history
        .writers
        .iter()
        .enumerate()
        .map(|(index, writer)| {
            let status = writer.status().unwrap();
            let financial = writer.financial_handover_status().unwrap();
            json!({"writer":index,"durable_sequence":status.durable_sequence,
            "lifetime_known_originals":financial.lifetime_known_originals,
            "reserved_completion_credit_bytes":financial.reserved_journal_bytes,
            "max_journal_bytes":financial.max_journal_bytes,
            "completed_handovers":financial.completed_handovers,
            "remaining_handovers":financial.remaining_handovers,"financial_ready":financial.ready})
        })
        .collect::<Vec<_>>();
    retain_json(
        &history.root.join(name),
        &json!({
            "height":ledger.height(),"note_tree_leaves":ledger.tree_size(),"spent_nullifiers":ledger.spends().len(),
            "applied_receipts":ledger.applied().len(),"admission_permissions":state.admission_permission_count(),
            "staking_claim_commitments":state.commitments().len(),"native_completion_reserve":state.native_completion_reserve(),
            "vesting_consumed_bitmap":state.vesting_consumed_bitmap(),
            "vesting_locked_atoms":state.vesting_locked_atoms().to_string(),
            "vesting_delivered_atoms":state.vesting_delivered_atoms().to_string(),
            "locked_treasury_staking_units":state.locked_treasury().get().to_string(),
            "actual_staking_encoder_bytes":encoded_bytes,"maximum_staking_encoded_bytes":maximum_encoded_bytes,
            "actual_state_encoded_once_at_this_changed_phase":true,"physical_disk_bound_established":false,"writers":writers
        }),
    );
}

/// Reconcile attempt 02's F14 writers and already signed H15. No original is
/// recreated and the native producer may append only H16 and later blocks.
pub(super) async fn continue_f14(
    root: PathBuf,
    helper: PathBuf,
    producer: PathBuf,
    started: Instant,
) {
    workload_preflight();
    assert_eq!(root, Path::new(p7::RUN_ROOT));
    assert_eq!(
        fs::read_dir(root.join("driver-decisions")).unwrap().count(),
        34
    );
    assert!(root.join("public/blocks/block-15.json").is_file());
    assert!(root.join("public/blocks/commit-15.json").is_file());
    assert!(!root.join("public/blocks/block-16.json").exists());
    assert!(root.join("owner").is_dir() && root.join("claimant").is_dir());
    assert!(!root.join("observed-H15.json").exists());
    let request15: Value =
        serde_json::from_slice(&fs::read(root.join("driver-decisions/0016-request.json")).unwrap())
            .unwrap();
    let signed15: Value = serde_json::from_slice(
        &fs::read(root.join("driver-decisions/0016-response.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(request15["op"], "block");
    assert_eq!(request15["height"], 15);
    assert_eq!(signed15["op"], "block");
    assert_eq!(signed15["height"], 15);
    let entry = fs::read(root.join("requests/lifetime-selection.entry")).unwrap();
    assert_eq!(request15["entries_hex"], json!([hex::encode(&entry)]));
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let artifacts = material.artifacts();
    let trust = *material.trust();
    let init: Value =
        serde_json::from_slice(&fs::read(root.join("native-init-result.json")).unwrap()).unwrap();
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        permit["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap()
    };
    let api_listener = TcpListener::bind(address(0)).unwrap();
    let proxy_listener = TcpListener::bind(address(1)).unwrap();
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut loaded = ApplicationGenesis::load_b10_lifetime_local(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        id(&permit["config_hash_hex"]),
        artifacts.clone(),
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    let initial = loaded.ledger().clone();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    // Replay authority is derived from the actual live verifier that remains
    // selected for future callbacks; an offline owner cannot mint this seal.
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    // This private-history reconciliation signs nothing, authenticates every
    // original decision and preserves the already signed immutable H15.
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = signed::Driver::with_b10_p7_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(remaining),
    );
    let writers = (0..4)
        .map(|index| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, index),
                    genesis.ledger().clone(),
                    limits(),
                    &replay,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let history = History {
        root: root.clone(),
        engine,
        helper,
        genesis: genesis.clone(),
        rpc,
        driver,
        writers,
    };
    let occupied = history.writers[0].snapshot().unwrap();
    assert_eq!(occupied.height(), 14);
    assert_eq!(
        request15["header_app_hash_hex"],
        hex::encode(occupied.state_hash())
    );
    let mut target_owner = caller::Caller::open(
        &root.join("claimant"),
        &genesis,
        workers(&root),
        1_800_000_000,
    );
    let target_prepared = target_owner.lookup_transfer([6; 16]);
    assert_eq!(
        target_prepared.bytes,
        fs::read(root.join("requests/target.candidate")).unwrap()
    );
    assert!(
        target_prepared.openings()[0].encode().unwrap().as_slice()
            == fs::read(root.join("custody/target-output.opening"))
                .unwrap()
                .as_slice()
    );
    let mut caller =
        caller::Caller::open(&root.join("owner"), &genesis, workers(&root), 1_800_000_000);
    let third = caller.lookup_transfer([7; 16]);
    assert_eq!(
        third.bytes,
        fs::read(root.join("controls/capacity.candidate")).unwrap()
    );
    let mut owner = CurrentWallet {
        wallet: caller.wallet,
        view: caller.view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: address(0),
            native_observer: history.helper.clone(),
            engine_genesis_file: history.engine.clone(),
            history_cache: blocks.clone(),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    let adopt = fs::read(root.join("requests/adopt.candidate")).unwrap();
    let adopt_id = Candidate::decode(&adopt).unwrap().identity().unwrap();
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 1);
    let plan = hex::encode(plans[0].id);
    assert_eq!(candidate(&mut owner, &plan), adopt);
    let saved_confirmation = command(
        &mut owner,
        Command::LookupConfirmation { plan: plan.clone() },
    );
    assert_eq!(saved_confirmation["height"], 11);
    assert_eq!(saved_confirmation["payout_atoms"], 0);
    let adopted = plans[0].public().unwrap();
    let entitlement = adopted.entitlement;
    assert_eq!(adopted.action, cec_nam::dpos::Action::Adopt);
    let partial =
        Vote::decode(&fs::read(root.join("requests/target.partial-v0.vote")).unwrap()).unwrap();
    assert_eq!(partial.phase, Phase::Reserve);
    assert_eq!(partial.tx, target_prepared.tx);
    occupied
        .cec_roster_at(12)
        .unwrap()
        .verify_vote(&occupied.context(), &partial)
        .unwrap();
    for (index, writer) in history.writers.iter().enumerate() {
        let ledger = writer.snapshot().unwrap();
        assert_eq!(ledger.height(), 14);
        assert_eq!(ledger.state_hash(), occupied.state_hash());
        assert_eq!(ledger.applied().get(&adopt_id).unwrap().0, 11);
        assert!(!ledger.applied().contains_key(&target_prepared.tx));
        assert_eq!(
            ledger
                .staking()
                .unwrap()
                .admission_permission(&target_prepared.tx)
                .unwrap(),
            Some(11)
        );
        assert!(ledger.staking().unwrap().source_consumed(entitlement));
        assert!(ledger.staking().unwrap().lifetime_selection().is_none());
        assert!(writer.checkpoint_record(15).unwrap().is_none());
        assert!(
            !writer
                .historical_payment_duties(third.tx)
                .unwrap()
                .has_duty()
        );
        assert!(
            writer
                .historical_payment_duties(adopt_id)
                .unwrap()
                .has_duty()
        );
        let duty = writer
            .historical_payment_duties(target_prepared.tx)
            .unwrap();
        assert_eq!(duty.ordinary_unsigned_intents, 0);
        if index == 0 {
            assert_eq!(duty.ordinary_votes, 1);
        } else {
            assert_eq!(duty.ordinary_votes, 0);
        }
    }
    let claim_commitments = occupied.staking().unwrap().commitments().to_vec();
    assert!(!claim_commitments.is_empty());
    for nf in owner
        .wallet
        .store
        .intent_data(&third.native)
        .unwrap()
        .inputs
    {
        assert!(owner.wallet.store.lock_data(&nf).unwrap().is_some());
    }
    retain_json(
        &root.join("CONTINUED-F14-03.json"),
        &json!({"writer_floor":14,"native_signed_height":15,"original_h15_block":signed15["block_hash_hex"],"same_original_writer_databases":4,"same_owner_and_claimant":true,"same_candidate_proof_outbox_bytes":true,"new_originals_or_proofs":0,"resigned_h15":false,"diagnosis":"independent public replay requires offline genesis rather than live RPC source"}),
    );
    finish_from_f14(
        history,
        artifacts,
        trust,
        initial,
        init,
        authorization,
        owner,
        target_owner,
        target_prepared,
        third,
        plan,
        adopt,
        entitlement,
        claim_commitments,
        occupied,
        started,
        api_listener,
        proxy_listener,
        Some(signed15),
    )
    .await;
}

pub(super) async fn run_trace(
    mut history: History,
    artifacts: Arc<Artifacts>,
    trust: cec_ledger::InitializationTrust,
    initial: Ledger,
    init: Value,
    authorization: Vec<u8>,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    target_seed: [u8; 32],
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
) {
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = started + Duration::from_secs(780);
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    let mut target_owner = caller::Caller::create(
        &root.join("claimant"),
        &genesis,
        &paths,
        workers(&root),
        target_seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        9,
        1_800_000_000,
        1_800_086_400,
    );
    let target_prepared = target_owner.prepare_transfer(
        [6; 16],
        vec![crate::pndr_api::PaymentLeg {
            root_hex: target_owner.receive_root_hex(),
            asset_hex: hex::encode(NATIVE),
            amount: 99,
        }],
        1,
        WalletAdmissionPolicy::ThroughHeight(11),
        deadline,
    );
    let target = target_prepared.bytes.clone();
    let target_id = target_prepared.tx;
    retain(&root.join("requests/target.candidate"), &target);
    retain(
        &root.join("custody/target-output.opening"),
        &target_prepared.openings()[0].encode().unwrap(),
    );
    proof_policy_refusals(&initial, &target, artifacts.clone());
    let mut owner = caller::Caller::create(
        &root.join("owner"),
        &genesis,
        &paths,
        workers(&root),
        seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        9,
        1_800_000_000,
        1_800_086_400,
    );
    let third = owner.prepare_transfer(
        [7; 16],
        vec![crate::pndr_api::PaymentLeg {
            root_hex: owner.receive_root_hex(),
            asset_hex: hex::encode(NATIVE),
            amount: 299,
        }],
        1,
        WalletAdmissionPolicy::NoExpiration,
        deadline,
    );
    retain(&root.join("controls/capacity.candidate"), &third.bytes);
    let mut owner = CurrentWallet {
        wallet: owner.wallet,
        view: owner.view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api_listener.local_addr().unwrap(),
            native_observer: history.helper.clone(),
            engine_genesis_file: history.engine.clone(),
            history_cache: blocks.clone(),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    let entitlement = genesis
        .ledger()
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner.bytes() == owner.wallet.nam_owner().unwrap().bytes())
        .unwrap()
        .identity;
    let adopted = command(
        &mut owner,
        Command::Adopt {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            entitlement: hex::encode(entitlement),
        },
    );
    let plan = adopted["plan"].as_str().unwrap().to_owned();
    command(&mut owner, Command::Prove { plan: plan.clone() });
    let adopt = candidate(&mut owner, &plan);
    let adopt_id = Candidate::decode(&adopt).unwrap().identity().unwrap();
    retain(&root.join("requests/adopt.candidate"), &adopt);
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let (adopt_receipt, adopt_entry) = certify(
        &connected.nodes,
        &history.writers[0].snapshot().unwrap(),
        &adopt,
        None,
    )
    .await;
    retain(&root.join("requests/adopt.receipt"), &adopt_receipt);
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(
        &mut history,
        vec![adopt_entry, cec_ledger::admission::encode(&target).unwrap()],
        true,
    ); //H11
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let partial = component_fixture::peer_vote(&connected.nodes[0], &target, None)
        .await
        .unwrap();
    retain(
        &root.join("requests/target.partial-v0.vote"),
        &partial.encode(),
    );
    assert!(
        history.writers[0]
            .historical_payment_duties(target_id)
            .unwrap()
            .has_duty()
    );
    assert!(
        !history.writers[1]
            .historical_payment_duties(target_id)
            .unwrap()
            .has_duty()
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![], false); //H12 authenticates actual claim and original marker.
    owner
        .advance_to_until(&NativeCrypto::new(), 11, None, deadline)
        .unwrap();
    let confirmation = command(&mut owner, Command::Confirm { plan: plan.clone() });
    assert_eq!(confirmation["height"], 11);
    assert_eq!(confirmation["payout_atoms"], 0);
    let occupied = history.writers[0].snapshot().unwrap();
    assert!(occupied.staking().unwrap().source_consumed(entitlement));
    assert!(!occupied.staking().unwrap().commitments().is_empty());
    let claim_commitments = occupied.staking().unwrap().commitments().to_vec();
    occupied
        .verify_payment_admission(&NativeCrypto::new(), &third.bytes)
        .unwrap();
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    for (index, writer) in history.writers.iter().enumerate() {
        let before = writer.status().unwrap();
        let room = writer.financial_handover_status().unwrap();
        assert!(
            !writer
                .historical_payment_duties(third.tx)
                .unwrap()
                .has_duty()
        );
        assert!(matches!(
            writer.reserve(&third.bytes),
            Err(cec_store::StoreError::Busy)
        ));
        assert_eq!(
            component_fixture::peer_vote(&connected.nodes[index], &third.bytes, None).await,
            Err(cec_api::Code::Busy)
        );
        assert_eq!(writer.status().unwrap(), before);
        assert_eq!(writer.financial_handover_status().unwrap(), room);
        assert!(
            !writer
                .historical_payment_duties(third.tx)
                .unwrap()
                .has_duty()
        );
    }
    assert!(queue.entries.lock().unwrap().is_empty());
    connected.shutdown().await.unwrap();
    drop(queue);
    retain_json(
        &root.join("boundary-refusal.json"),
        &json!({"height":12,"otherwise_valid_genuine_noexpiration":true,"new_writer_intents":0,"unchanged_status_and_completion_credit":true,"third_owner_original_retained":true}),
    );
    history.reopen(0);
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let repeated = component_fixture::peer_vote(&connected.nodes[0], &target, None)
        .await
        .unwrap();
    assert_eq!(
        partial, repeated,
        "same original vote after normal pre-handover reopen"
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![], false);
    advance(&mut history, vec![], false); //F14
    finish_from_f14(
        history,
        artifacts,
        trust,
        initial,
        init,
        authorization,
        owner,
        target_owner,
        target_prepared,
        third,
        plan,
        adopt,
        entitlement,
        claim_commitments,
        occupied,
        started,
        api_listener,
        proxy_listener,
        None,
    )
    .await;
}

async fn finish_from_f14(
    mut history: History,
    artifacts: Arc<Artifacts>,
    trust: cec_ledger::InitializationTrust,
    initial: Ledger,
    init: Value,
    authorization: Vec<u8>,
    mut owner: CurrentWallet,
    mut target_owner: caller::Caller,
    target_prepared: caller::TransferPrepared,
    third: caller::TransferPrepared,
    plan: String,
    adopt: Vec<u8>,
    entitlement: [u8; 32],
    claim_commitments: Vec<cec_nam::note::FieldBytes>,
    occupied: Ledger,
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
    retained_signed: Option<Value>,
) {
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    let target = target_prepared.bytes.clone();
    let target_id = target_prepared.tx;
    let adopt_id = Candidate::decode(&adopt).unwrap().identity().unwrap();
    let cut = history.writers[0].snapshot().unwrap();
    phase_inventory(&history, &cut, "inventory-F14-03.json");
    // Reuse the canonical empty-evidence digest already authenticated by
    // the native consumer. No guessed digest or unverified header is signed.
    let prior_record = history.writers[0].checkpoint_record(14).unwrap().unwrap();
    let prior_native = prior_record.native_input.as_ref().unwrap();
    assert!(prior_native.evidence.is_empty());
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, 15),
        next: powers(&cut, 16),
        evidence_hash: prior_native.evidence_hash,
        evidence: vec![],
    };
    let selection = cec_ledger::lifetime::Transition::prepare(&cut, &native).unwrap();
    let entry = selection.encode().unwrap();
    retain(&root.join("requests/lifetime-selection.entry"), &entry);
    if let Some(signed) = retained_signed {
        work_budget();
        history.advance_retained_h15(vec![entry.clone()], signed);
        finish_handover(&history);
    } else {
        advance(&mut history, vec![entry.clone()], true);
    } //H15 Stage/reopen/Commit; an already signed H15 is never signed again.
    advance(&mut history, vec![], false); //H16 independently signs selection state.
    for index in 0..4 {
        history.reopen(index);
    }
    let reopened16 = history.writers[0].snapshot().unwrap();
    phase_inventory(&history, &reopened16, "inventory-reopened-H16-03.json");
    // Same owning saved wallet/keyring; no private clone or fresh owner.
    let owner_config = crate::cli::Config {
        wallet_dir: owner.config.wallet_dir.clone(),
        api_address: owner.config.api_address,
        native_observer: owner.config.native_observer.clone(),
        engine_genesis_file: owner.config.engine_genesis_file.clone(),
        history_cache: owner.config.history_cache.clone(),
        public_pages_v2: owner.config.public_pages_v2.clone(),
    };
    drop(owner);
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    owner = CurrentWallet {
        wallet,
        view,
        config: owner_config,
        genesis: genesis.clone(),
    };
    assert_eq!(candidate(&mut owner, &plan), adopt);
    target_owner = target_owner.reopen(&genesis);
    target_prepared.assert_same(&target_owner.lookup_transfer([6; 16]));
    advance(&mut history, vec![], false); //H17 requires durable selected successor.
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    // The ordinary all-old/all-target handover has already carried the
    // original partial duty. Request current-authority continuations through
    // the maintained serialized writer API; the old signature is immutable.
    let at17 = history.writers[0].snapshot().unwrap();
    let old_roster = occupied.cec_roster_at(12).unwrap();
    let current_roster = at17.cec_roster_at(18).unwrap();
    assert_ne!(old_roster.authority_tag(), current_roster.authority_tag());
    assert!(
        history
            .writers
            .iter()
            .all(|writer| writer.financial_handover_status().unwrap().ready)
    );
    aggregate_refusal(&history, &third.bytes, target_id, adopt_id, third.tx);
    let reserve_votes = history
        .writers
        .iter()
        .take(3)
        .map(|writer| {
            let outcome = writer
                .continue_financial(Phase::Reserve, &target, None)
                .unwrap();
            financial::vote(outcome)
        })
        .collect::<Vec<_>>();
    let repeated = financial::vote(
        history.writers[0]
            .continue_financial(Phase::Reserve, &target, None)
            .unwrap(),
    );
    assert_eq!(reserve_votes[0], repeated);
    let reserve = certificate(&at17, Phase::Reserve, &reserve_votes);
    let reserve_bytes = reserve.encode().unwrap();
    retain(
        &root.join("requests/target.current.reserve"),
        &reserve_bytes,
    );
    let mut publish_votes = Vec::new();
    for node in connected.nodes.iter().take(3) {
        publish_votes.push(
            component_fixture::peer_vote(node, &target, Some(&reserve_bytes))
                .await
                .unwrap(),
        );
    }
    aggregate_refusal(&history, &third.bytes, target_id, adopt_id, third.tx);
    retain_json(
        &root.join("aggregate-refusal.json"),
        &json!({
            "height":17,"successor_fresh_height_predicate":true,"ready_after_handover":true,
            "same_retained_genuine_noexpiration_original":hex::encode(third.tx),
            "existing_retained_originals":[hex::encode(target_id),hex::encode(adopt_id)],
            "aggregate_fresh_limit":p7::MAX_FRESH_WORK,"writers_refused":4,
            "checks":"before and after exact original current-authority continuation",
            "new_writer_intents":0,"unchanged_durable_sequence_and_completion_credit":true
        }),
    );
    let publish = certificate(&at17, Phase::Publish, &publish_votes);
    let (receipt, settlement) = receipt(&target, &reserve, &publish);
    retain(&root.join("requests/target.receipt"), &receipt);
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![settlement.clone()], true); //H18 original after D11 and firstwindow16.
    let settled = history.writers[0].snapshot().unwrap();
    assert_eq!(settled.applied().get(&target_id).unwrap().0, 18);
    assert_eq!(settled.applied().get(&adopt_id).unwrap().0, 11);
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .admission_permission(&target_id)
            .unwrap(),
        Some(11)
    );
    dry_refuses(&settled, &settlement);
    dry_refuses(&settled, &entry);
    advance(&mut history, vec![], false);
    advance(&mut history, vec![], false); //F20
    let final_state = history.writers[0].snapshot().unwrap();
    phase_inventory(&history, &final_state, "inventory-F20-03.json");
    assert_eq!(
        (
            final_state.height(),
            final_state.applied().len(),
            final_state.committed_payments().len()
        ),
        (20, 2, 2)
    );
    assert_eq!(final_state.tree_size() - initial.tree_size(), 1);
    assert_eq!(final_state.spends().len() - initial.spends().len(), 1);
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 1);
    assert_eq!(
        final_state.staking().unwrap().admission_permission_count(),
        1
    );
    assert!(final_state.staking().unwrap().commitments() == claim_commitments.as_slice());
    assert!(final_state.staking().unwrap().source_consumed(entitlement));
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert_eq!(
        final_state.issued() - initial.issued(),
        final_state.staking().unwrap().funded_subsidy_atoms()
    );
    let subsidy = final_state.staking().unwrap().funded_subsidy_atoms()
        - initial.staking().unwrap().funded_subsidy_atoms();
    let mut pool_units = 0u128;
    for pool in final_state.staking().unwrap().pool_ids() {
        let prior = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let current = final_state
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        let assets = |d: cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        let funded = current.funded_rewards - prior.funded_rewards;
        assert_eq!(assets(current) - assets(prior), funded);
        pool_units = pool_units.checked_add(funded).unwrap();
    }
    assert_eq!(
        pool_units,
        u128::from(
            cec_nam::dpos::Units::from_atoms(u64::try_from(subsidy + 1).unwrap())
                .unwrap()
                .get()
        )
    );
    for nf in &third.candidate().body.nullifiers {
        assert!(!final_state.spends().contains_key(&nf.bytes()));
    }
    for opening in target_prepared.openings() {
        assert!(
            final_state
                .commitments()
                .contains(&opening.commitment().unwrap().bytes())
        );
    }
    let locked = initial.staking().unwrap().locked_allocation().unwrap();
    for tranche in 1..=45 {
        let source = cec_nam::vesting::source(locked.identity, tranche);
        assert_eq!(
            final_state.staking().unwrap().source_consumed(source),
            initial.staking().unwrap().source_consumed(source)
        );
    }
    let record = history.writers[0].checkpoint_record(20).unwrap().unwrap();
    for writer in &history.writers {
        let sequence = writer.status().unwrap().durable_sequence;
        writer.commit_checkpoint(20, record.input_hash).unwrap();
        assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    }
    let previous = powers(&final_state, 20);
    let current = powers(&final_state, 21);
    let next = powers(&final_state, 22);
    let mut follow = signed::BlockRequest::new(21, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((340, 123));
    history.driver.block(follow);
    let replay_genesis = ApplicationGenesis::load_b10_lifetime_local(
        &history.helper,
        &history.engine,
        &blocks,
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts,
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &blocks,
        20,
        deadline,
    )
    .unwrap();
    assert_eq!(replay.ledger().state_hash(), final_state.state_hash());
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &history.helper,
                &history.engine,
                &blocks,
                deadline
            )
            .unwrap()
            .height,
        21
    );
    owner
        .advance_to_until(&NativeCrypto::new(), 20, None, deadline)
        .unwrap();
    assert_eq!(candidate(&mut owner, &plan), adopt);
    target_owner.advance(
        &genesis,
        &caller::History {
            helper: &history.helper,
            engine_genesis: &history.engine,
            blocks: &blocks,
        },
        20,
    );
    target_prepared.assert_same(&target_owner.lookup_transfer([6; 16]));
    target_owner.complete_p4_self_outputs([6; 16]);
    let third_inputs = owner
        .wallet
        .store
        .intent_data(&third.native)
        .unwrap()
        .inputs;
    assert!(!third_inputs.is_empty());
    for nf in third_inputs {
        assert!(owner.wallet.store.lock_data(&nf).unwrap().is_some());
    }
    drop(owner);
    drop(target_owner);
    for index in 0..4 {
        history.reopen(index);
        assert_eq!(
            history.writers[index].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
    }
    history.driver.finish();
    drop(history);
    drop(api_listener);
    drop(proxy_listener);
    assert!(started.elapsed() < Duration::from_secs(900));
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P7_SELECTED_BOUNDARY_COMPONENT_TERMINAL_RIGHT_PARTIAL","F":20,"signed_F_plus_1":21,"authority_F_plus_2":22,"state_cut":14,"selection_entry":15,"selection_anchor":16,"predecessor_terminal":16,"aggregate_terminal":32,"target_marker":11,"target_partial_vote":11,"target_settlement":18,"original_deadline":11,"adopt_settlement":11,"occupied_claim_commitments":claim_commitments.len(),"adopted_entitlement":hex::encode(entitlement),"fresh_refusal":12,"aggregate_refusal":17,"successor_fresh_height_predicate":true,"new_writer_duties_on_refusal":0,"settled_originals":2,"fee_atoms":1,"subsidy_atoms":subsidy.to_string(),"pool_funded_staking_units":pool_units.to_string(),"same_original_candidate_proof":true,"same_custody_reopen":true,"target":hex::encode(target_id),"adopt":hex::encode(adopt_id),"declined":hex::encode(third.tx),"final_state":hex::encode(final_state.state_hash()),"terminal_limitation":p7::TERMINAL_LIMITATION,"total_seconds":started.elapsed().as_secs_f64(),"scope":"signed-offline component; genuine owner/native/writer path, no terminal redemption or indefinite lifetime claim"}),
    );
}

#[test]
fn p7_selected_workload_has_bounded_prepaid_completion() {
    workload_preflight();
    assert!(p7::fresh_work_allowed(11, false));
    assert!(!p7::fresh_work_allowed(12, false));
    assert!(!p7::fresh_work_allowed(16, true));
    assert!(p7::fresh_work_allowed(17, true));
    assert!(!p7::fresh_work_allowed(28, true));
    assert_eq!(p7::remaining_quota(2, p7::MAX_FRESH_WORK).unwrap(), 0);
}
