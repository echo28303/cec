//! Separate-process, no-money audit of an already completed selected Target run. No
//! producer, signer service, new key, proof or payment is created by this path.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;

pub(super) async fn run(current: bool) {
    if current {
        run_selected(target_fixture::V3.root, target_fixture::V3.prefix).await;
    } else {
        run_selected(a6::OWNER_FRONTIER_RUN_ROOT, "CEC_B10_A6_V2").await;
    }
}
pub(super) async fn run_history() {
    run_selected(target_fixture::V4.root, target_fixture::V4.prefix).await;
}
pub(super) async fn run_replay() {
    run_selected(target_fixture::V5.root, target_fixture::V5.prefix).await;
}
pub(super) async fn run_owner_history() {
    run_selected(target_fixture::V6.root, target_fixture::V6.prefix).await;
}
async fn run_selected(expected_root: &str, prefix: &str) {
    assert_eq!(std::env::var(format!("{prefix}_COLD_AUDIT")).unwrap(), "1");
    let root = PathBuf::from(std::env::var_os(format!("{prefix}_AREA")).unwrap());
    assert_eq!(root, Path::new(expected_root));
    assert_eq!(root.canonicalize().unwrap(), root);
    let native_pid = std::env::var(format!("{prefix}_NATIVE_PID"))
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert_ne!(native_pid, std::process::id());
    assert!(
        !PathBuf::from(format!("/proc/{native_pid}")).exists(),
        "original owner-driver PID must be stopped before the separate audit"
    );
    let started = Instant::now();
    let deadline = started + Duration::from_secs(300);
    WORK_END.set(deadline).unwrap();
    let output = root.join("cold-process-audit.json");
    assert!(!output.exists());
    let result: Value =
        serde_json::from_slice(&fs::read(root.join("RESULT.json")).unwrap()).unwrap();
    assert_eq!(result["status"], "A6_RETAINED_TARGET_NATIVE_PAYOUT_PASS");
    assert_eq!(result["selected_owner_frontier_v2"], true);
    assert_eq!(
        result["owner_driver_process_id"].as_u64(),
        Some(u64::from(native_pid))
    );
    assert_eq!(result["F"], 45);
    assert_eq!(result["signed_follow_on"], 46);
    assert_eq!(result["next_authority"], 47);
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("observed-H45.json")).unwrap()).unwrap();
    let expected_state = id(&observed["state"]);
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let fields: Value = serde_json::from_slice(&authorization).unwrap();
    let helper = PathBuf::from(std::env::var_os(format!("{prefix}_HELPER")).unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let phase = Instant::now();
    let mut loaded = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &blocks,
        id(&fields["engine_genesis_sha256"]),
        id(&fields["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &authorization,
        &root,
    )
    .unwrap();
    let loader_seconds = phase.elapsed().as_secs_f64();
    // This read-only loopback adapter serves retained public files. It is not
    // a chain/producer restart and has no private signer or broadcast path.
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&fields["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay_verifier = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let phase = Instant::now();
    let replay =
        VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 45, deadline).unwrap();
    assert_eq!(replay.ledger().state_hash(), expected_state);
    assert_eq!(
        replay
            .verify_follow_on_until(&genesis, &helper, &engine, &blocks, deadline)
            .unwrap()
            .height,
        46
    );
    let replay_seconds = phase.elapsed().as_secs_f64();
    let phase = Instant::now();
    let mut writers = Vec::new();
    let mut writer_rows = Vec::new();
    for i in 0..4 {
        let opened = Instant::now();
        let writer = DurableWriter::open_nam_with_limits_and_replay_history(
            config(&root, i),
            genesis.ledger().clone(),
            limits(),
            &replay_verifier,
        )
        .unwrap();
        assert_eq!(writer.snapshot().unwrap().state_hash(), expected_state);
        let status = writer.status().unwrap();
        let financial = writer.financial_handover_status().unwrap();
        assert_eq!(writer.snapshot().unwrap().height(), 45);
        assert!(financial.ready);
        assert_eq!(financial.lifetime_known_originals, 5);
        assert_eq!(status.active_verifications, 0);
        assert_eq!(status.queued_verifications, 0);
        assert_eq!(
            result["writers_cold_baseline"][i]["durable_sequence"]
                .as_u64()
                .unwrap(),
            status.durable_sequence
        );
        assert_eq!(
            result["writers_cold_baseline"][i]["reserve_count"]
                .as_u64()
                .unwrap(),
            status.reserve_count
        );
        assert_eq!(
            result["writers_cold_baseline"][i]["handovers"]
                .as_u64()
                .unwrap(),
            financial.completed_handovers
        );
        writer_rows.push(json!({"writer":i,"seconds":opened.elapsed().as_secs_f64(),"durable_sequence":status.durable_sequence,
            "reserve_count":status.reserve_count,"known_originals":financial.lifetime_known_originals,"handovers":financial.completed_handovers}));
        writers.push((writer, status));
    }
    let writer_seconds = phase.elapsed().as_secs_f64();
    let phase = Instant::now();
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    assert_eq!(view.height(), 45);
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: fields["nodes"][0]["api_address"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            native_observer: helper.clone(),
            engine_genesis_file: engine.clone(),
            history_cache: blocks.clone(),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    let owner_seconds = phase.elapsed().as_secs_f64();
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 6);
    let public_payments = (0..replay.ledger().payment_count())
        .map(|index| replay.ledger().public_payment(index).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(public_payments.len(), 5);
    let mut plan_rows = Vec::new();
    let mut accepted = 0;
    let mut expired = 0;
    for plan in plans {
        let plan_id = hex::encode(plan.id);
        let raw = candidate(&mut owner, &plan_id);
        let c = Candidate::decode(&raw).unwrap();
        let tx = c.identity().unwrap();
        let Kind::DposClaim { statement } = c.body.kind else {
            panic!("claim operation")
        };
        let s = cec_nam::dpos::Statement::decode(&statement).unwrap();
        let applied = replay.ledger().applied_checked(&tx).unwrap().is_some();
        if applied {
            accepted += 1;
            let committed = public_payments.iter().find(|p| p.tx == tx).unwrap();
            assert_eq!(&committed.payment, &raw);
            for nf in &s.nullifiers {
                assert!(
                    replay
                        .ledger()
                        .staking()
                        .unwrap()
                        .claim_spent_checked(nf.bytes())
                        .unwrap()
                );
            }
        } else {
            expired += 1;
            assert_eq!(s.action, cec_nam::dpos::Action::Adopt);
            assert_eq!(c.body.admission, AdmissionPolicy::ThroughHeight(17));
            assert!(
                !replay
                    .ledger()
                    .staking()
                    .unwrap()
                    .source_consumed_checked(s.entitlement)
                    .unwrap()
            );
            assert!(
                owner
                    .wallet
                    .store
                    .dpos_source_locked(&s.entitlement)
                    .unwrap()
            );
        }
        let saved = root.join(format!("requests/{plan_id}.candidate"));
        if saved.is_file() {
            assert!(fs::read(saved).unwrap() == raw);
        }
        let plan_lookup = command(
            &mut owner,
            Command::LookupPlan {
                plan: plan_id.clone(),
            },
        );
        let confirmation = command(&mut owner, Command::LookupConfirmation { plan: plan_id });
        let mut duty_rows = Vec::new();
        for (writer, _) in &writers {
            let duty = writer.historical_payment_duties(tx).unwrap();
            assert_eq!(duty.has_duty(), applied);
            duty_rows.push(json!({"ordinary_intents":duty.ordinary_intents,"ordinary_votes":duty.ordinary_votes,
                "financial_continuations":duty.financial_continuations,"financial_votes":duty.financial_votes,
                "pending_outbox_rows":duty.pending_outbox_rows,"has_duty":duty.has_duty()}));
        }
        plan_rows.push(json!({"candidate_sha256":hex::encode(Sha256::digest(&raw)),"applied":applied,
            "plan_sha256":hex::encode(Sha256::digest(serde_json::to_vec(&plan_lookup).unwrap())),
            "confirmation_sha256":hex::encode(Sha256::digest(serde_json::to_vec(&confirmation).unwrap())),"duties":duty_rows}));
    }
    assert_eq!((accepted, expired), (5, 1));
    for row in owner.wallet.store.dpos_claims().unwrap() {
        let opening = row.opening().unwrap();
        let nf = opening
            .nullifier(
                row.binding,
                row.profile,
                owner.wallet.nam_secret().unwrap().field(),
            )
            .unwrap();
        let staking = replay.ledger().staking().unwrap();
        if staking
            .claim_position(opening.commitment(row.binding, row.profile).unwrap())
            .unwrap()
            .is_some()
            && !staking.claim_spent_checked(nf.bytes()).unwrap()
        {
            assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
        }
    }
    for note in owner.wallet.store.nam_notes(None, 128).unwrap() {
        assert!(owner.view.spend(&note.nullifier).unwrap().is_none());
        assert!(
            owner
                .wallet
                .store
                .lock_data(&note.nullifier)
                .unwrap()
                .is_none()
        );
    }
    let status = command(&mut owner, Command::Status);
    assert_eq!(status["scope"], "current_work");
    let first = command(
        &mut owner,
        Command::History {
            cursor: None,
            limit: 1,
        },
    );
    let cursor = first["next"].as_str().unwrap().to_owned();
    let second = command(
        &mut owner,
        Command::History {
            cursor: Some(cursor),
            limit: 1,
        },
    );
    assert_eq!(first["plans"].as_array().unwrap().len(), 1);
    assert_eq!(second["plans"].as_array().unwrap().len(), 1);
    assert!(first["plans"][0]["plan"] != second["plans"][0]["plan"]);
    use cec_abci::client_trust::{
        ClientClock, ClientTrust, ClientTrustError, IndependentHeaderPin,
    };
    struct Clock(cec_core::block_context::ConsensusTime);
    impl ClientClock for Clock {
        fn now(
            &mut self,
        ) -> std::result::Result<cec_core::block_context::ConsensusTime, ClientTrustError> {
            Ok(self.0)
        }
    }
    let pin =
        IndependentHeaderPin::from_json(&fs::read(root.join("independent-pin-46.json")).unwrap())
            .unwrap();
    let follow: Value =
        serde_json::from_slice(&fs::read(root.join("independent-anchor-46.json")).unwrap())
            .unwrap();
    let _ = follow; // Header bytes are independently verified by the retained pin.
    let age = result["component_age_offset"].as_u64().unwrap();
    let mut clock = Clock(cec_core::block_context::ConsensusTime {
        seconds: seconds(46, age) as i64,
        nanos: 124,
    });
    let mut trust = ClientTrust::bootstrap_b10_retained_local(
        &genesis, &helper, &engine, &blocks, pin, &mut clock, deadline,
    )
    .unwrap();
    let current = serde_json::to_value(trust.observe(&mut clock).unwrap()).unwrap();
    for (writer, before) in &writers {
        assert_eq!(writer.status().unwrap(), *before);
        assert_eq!(writer.snapshot().unwrap().state_hash(), expected_state);
    }
    assert!(Instant::now() < deadline);
    let checks_seconds = started.elapsed().as_secs_f64()
        - loader_seconds
        - replay_seconds
        - writer_seconds
        - owner_seconds;
    drop(owner);
    drop(writers);
    drop(replay);
    drop(genesis);
    drop(rpc);
    retain_json(
        &output,
        &json!({"schema":"cec-dpos-a6-cold-process-audit-v1","process_id":std::process::id(),"native_process_id":native_pid,
        "F":45,"signed_follow_on":46,"next_authority":47,"state":hex::encode(expected_state),"plan_count":6,"accepted":accepted,"expired_locked_originals":expired,
        "writers":writer_rows,"plans":plan_rows,"current_trust":current,"phase_seconds":{"loader":loader_seconds,"independent_replay":replay_seconds,
        "four_writer_audits":writer_seconds,"owner_reopen":owner_seconds,"checks":checks_seconds,"total":started.elapsed().as_secs_f64()},
        "native_signatures":0,"new_keys":0,"proof_generation":0,"money_operations":0,"private_payloads_exported":false,
        "scope":"separate process with normal OS caches; full retained Guard/DB/owner audit, no OS-cache-cold claim"}),
    );
}
