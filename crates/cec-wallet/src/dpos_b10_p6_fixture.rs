//! One P6 composition using the maintained P4 bootstrap, owner and native helpers.
//! No provider, live consensus or public activation authority is supplied here.
use super::*;
use cec_core::{handover::Capacity, pndr_dpos_b10_p6_binding as p6};

pub(super) fn workload_preflight() {
    let capacity = Capacity::DposB03Local;
    assert_eq!((p6::BLOCK_INTERVAL_MS, p6::EPOCH_BLOCKS), (12_000, 5));
    assert_eq!((p6::MAX_ORIGINALS, p6::MAX_ADMISSION_MARKERS), (12, 8));
    assert_eq!((p6::MAX_FRESH_WORK, p6::MAX_WRITER_ORIGINALS), (2, 16));
    assert_eq!(p6::MAX_CONDITIONAL_SLOTS, 8);
    // Price future certificates against the retained stable-slot bound, not
    // today's four members. Keep both original and full future owner branches.
    let certificate = 41usize
        .checked_add(cec_core::certificate::AuthorityTag::SIZE)
        .unwrap()
        .checked_add(capacity.max_slots().div_ceil(8))
        .unwrap()
        .checked_add(capacity.max_slots().checked_mul(64).unwrap())
        .unwrap();
    let original = cec_nam::operation::MAX_CANDIDATE
        .checked_add(certificate.checked_mul(3).unwrap())
        .unwrap()
        .checked_add(128)
        .unwrap();
    let future = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES
        .checked_add(certificate.checked_mul(3).unwrap())
        .unwrap()
        .checked_add(128)
        .unwrap();
    let local = original
        .checked_mul(2)
        .unwrap()
        .checked_add(future.checked_mul(12).unwrap())
        .unwrap();
    let global = original
        .checked_mul(2)
        .unwrap()
        .checked_add(future.checked_mul(48).unwrap())
        .unwrap();
    assert_eq!(
        (certificate, original, future, local, global),
        (2133, 73527, 22911, 421986, 1246782)
    );
    assert!(local <= capacity.max_origin_dependency_bytes());
    assert!(global <= capacity.global_dependency_bytes());
    assert!(2 + 12 <= p6::MAX_WRITER_ORIGINALS);
    assert!(2 + 48 <= capacity.max_payments());
    // Two pending financial facts, no omitted escrow, claim, carry or vesting
    // branch. Their exact completion is H18, with F20/header21/authority22.
    assert!(18 + 2 <= p6::MAX_NATIVE_HEIGHT);
    assert!(22 <= p6::MAX_NATIVE_HEIGHT && 5 < 8);
}

pub(super) fn bounds() -> Value {
    json!({"F":20,"signed_F_plus_1":21,"next_authority":22,"native_horizon":32,
        "candidate_originals":3,"admitted_originals":2,"max_originals":12,
        "selected_markers":2,"max_markers":8,"fresh_work_limit":2,
        "local_fact_limit":16,"conditional_slots":1,"max_conditional_slots":8,
        "local_dependency_bytes":421986,"global_dependency_bytes":1246782,
        "future_owner_local_padding":12,"future_owner_global_padding":48,
        "full_stable_slot_certificate_bytes":2133,"original_dependency_bytes":73527,
        "future_owner_dependency_bytes":22911,"prepaid_automatic_claim_slots":96,
        "actual_new_notes":2,"actual_completion_facts":2,"required_cuts_max":5,
        "validators":4,"weighted_quorum":3,"epoch_blocks":5,"block_interval_ms":12000,
        "chronology":["H1/H5/H10 before owner/proof work","normal owner Transfer marker11/Reserve11",
        "normal conditional owner proof and marker14","both originals retained by all four writers",
        "otherwise-valid third Transfer reaches actual fresh-work guard and refuses atomically",
        "same custody writer/owner reopen and H15-H17 ordinary all-old/all-target handover",
        "same original group settles18 after both deadlines","F20/signed21/actual authority22/replay"]})
}

pub(super) fn check_selection(ledger: &mut Ledger, authorization: &[u8], root: &Path) {
    let plain = ledger.clone();
    assert!(plain.descriptor().dpos_b10_integrated_local());
    assert!(!plain.descriptor().network_admission_allowed());
    ledger
        .authorize_dpos_b10_integrated_local(authorization, root)
        .unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    for (field, value) in [
        ("schema_version", json!(selected::AUTHORIZATION_SCHEMA)),
        ("local_profile_hex", json!(hex::encode(selected::profile()))),
        ("run_root", json!(selected::RUN_ROOT)),
        ("config_hash_hex", json!(hex::encode([0; 32]))),
        ("claimant_root", json!(root.join("owner"))),
    ] {
        let mut wrong: Value = serde_json::from_slice(authorization).unwrap();
        wrong[field] = value;
        assert!(
            plain
                .clone()
                .authorize_dpos_b10_integrated_local(&cec_core::cj::encode(&wrong).unwrap(), root)
                .is_err()
        );
    }
    assert!(
        plain
            .clone()
            .authorize_dpos_b10_integrated_local(b"{}", root)
            .is_err()
    );
    // This is current dispatch DATA, separately from genuine monetary proofs.
    // Independent statement/proof/authority checks remain in their real owners.
    let kinds = [
        Kind::Transfer,
        Kind::FeeContribution {
            target: [1; 32],
            exclusion: [2; 32],
        },
        Kind::DposAdmin { statement: vec![] },
        Kind::DposClaim { statement: vec![] },
        Kind::Register {
            asset: [1; 32],
            precision: 0,
            policy: cec_nam::supply::SupplyPolicy::LifetimeCap(10),
            issuer: [2; 32],
            nonce: 1,
        },
        Kind::Mint {
            asset: [1; 32],
            amount: 1,
            nonce: 1,
        },
        Kind::Burn {
            asset: [1; 32],
            amount: 1,
            nonce: 1,
        },
        Kind::Rotate {
            asset: [1; 32],
            new_issuer: [2; 32],
            nonce: 1,
        },
        Kind::Vesting { statement: vec![] },
        Kind::Swap { statement: vec![] },
    ];
    for kind in kinds {
        for policy in [
            WalletAdmissionPolicy::NoExpiration,
            WalletAdmissionPolicy::ThroughHeight(7),
        ] {
            crate::check_wallet_admission(Some(policy), ledger.descriptor(), &kind).unwrap();
        }
        assert!(crate::check_wallet_admission(None, ledger.descriptor(), &kind).is_err());
        assert!(
            crate::check_wallet_admission(
                Some(WalletAdmissionPolicy::ThroughHeight(0)),
                ledger.descriptor(),
                &kind
            )
            .is_err()
        );
    }
    assert!(
        crate::check_wallet_admission(
            Some(WalletAdmissionPolicy::NoExpiration),
            ledger.descriptor(),
            &Kind::NativeReward {
                eligible_index: 1,
                amount: 1
            }
        )
        .is_err()
    );
}

fn workers(root: &Path) -> caller::Workers {
    let roles: Value = serde_json::from_slice(
        &fs::read(root.parent().unwrap().join("worker-roles.json")).unwrap(),
    )
    .unwrap();
    caller::Workers {
        fixture: role(&roles["pndr-nd1-fixture"]),
        contact: role(&roles["pndr-contact-history-worker"]),
        seal: role(&roles["pndr-nd1-seal-worker"]),
        open: role(&roles["pndr-nd1-worker"]),
    }
}

#[test]
fn p6_joint_workload_preprices_full_stable_slot_completion() {
    workload_preflight();
}

/// A distinct current-observation boundary over the already completed public
/// history. Reuse one checked material/genesis and one owned ClientTrust replay;
/// no private journal, key or wallet is opened and nothing financial is retried.
pub(super) fn collect_current_trust() {
    use cec_abci::client_trust::{
        ClientClock, ClientTrust, ClientTrustError, IndependentHeaderPin,
    };
    use cec_core::block_context::ConsensusTime;
    struct Clock(ConsensusTime);
    impl ClientClock for Clock {
        fn now(&mut self) -> std::result::Result<ConsensusTime, ClientTrustError> {
            Ok(self.0)
        }
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(300);
    let root = PathBuf::from(std::env::var_os("CEC_B10_P6_AREA").unwrap());
    assert_eq!(root, Path::new(p6::RUN_ROOT));
    let helper = PathBuf::from(std::env::var_os("CEC_B10_P6_HELPER").unwrap());
    let result: Value =
        serde_json::from_slice(&fs::read(root.join("RESULT.json")).unwrap()).unwrap();
    assert_eq!(
        result["status"],
        "PASS_B10_P6_INACTIVE_CAPACITY_CONTINUITY_COMPONENT"
    );
    let init: Value =
        serde_json::from_slice(&fs::read(root.join("native-init-result.json")).unwrap()).unwrap();
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let genesis = material
        .load_application(
            &helper,
            &engine,
            id(&init["genesis_sha256"]),
            id(&permit["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    if std::env::var("CEC_B10_P6_COLLECTION").as_deref() == Ok("configuration") {
        collect_normal_configuration(&root, &helper, &genesis, &permit, &init);
        return;
    }
    let pin_bytes = fs::read(root.join("independent-pin-21.json")).unwrap();
    let pin = IndependentHeaderPin::from_json(&pin_bytes).unwrap();
    let mut clock = Clock(ConsensusTime {
        seconds: 341,
        nanos: 123,
    });
    // Historical constructors cannot alias the current profile, even with an
    // otherwise valid independently supplied pin. These refuse before replay.
    assert!(matches!(
        ClientTrust::bootstrap_b06_local(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pin.clone(),
            &mut clock,
            deadline
        ),
        Err(ClientTrustError::Context)
    ));
    assert!(matches!(
        ClientTrust::bootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pin.clone(),
            &mut clock,
            deadline
        ),
        Err(ClientTrustError::Context)
    ));
    let mut crossed: Value = serde_json::from_slice(&pin_bytes).unwrap();
    crossed["local_profile"] = json!(hex::encode(cec_core::pndr_dpos_b10_p5_binding::profile()));
    let crossed = IndependentHeaderPin::from_json(&serde_json::to_vec(&crossed).unwrap()).unwrap();
    assert!(matches!(
        ClientTrust::bootstrap_b10_integrated_local(
            &genesis, &helper, &engine, &blocks, crossed, &mut clock, deadline
        ),
        Err(ClientTrustError::Context)
    ));
    let mut trust = ClientTrust::bootstrap_b10_integrated_local(
        &genesis, &helper, &engine, &blocks, pin, &mut clock, deadline,
    )
    .unwrap();
    let observation = serde_json::to_value(trust.observe(&mut clock).unwrap()).unwrap();
    assert_eq!(
        observation["schema"],
        "cec-b10-integrated-current-client-observation-v1"
    );
    assert_eq!(observation["state_height"], 20);
    assert_eq!(observation["anchor_height"], 21);
    assert_eq!(observation["state_hash"], result["final_state"]);
    assert_eq!(observation["local_profile"], hex::encode(p6::profile()));
    assert!(observation.get("financial_ready").is_none());
    let (state_hash, consumed_vesting_rights, completion_slots) = trust
        .with_current(&mut clock, |ledger| {
            let initial = genesis.ledger().staking().unwrap();
            let current = ledger.staking().unwrap();
            let allocation = initial.locked_allocation().unwrap();
            let mut consumed = 0usize;
            for tranche in 1..=45 {
                let source = cec_nam::vesting::source(allocation.identity, tranche);
                assert_eq!(
                    current.source_consumed(source),
                    initial.source_consumed(source)
                );
                consumed += usize::from(current.source_consumed(source));
            }
            assert_eq!(
                current.native_completion_reserve(),
                initial.native_completion_reserve()
            );
            (
                hex::encode(ledger.state_hash()),
                consumed,
                current.native_completion_reserve(),
            )
        })
        .unwrap();
    assert_eq!(state_hash, result["final_state"]);
    assert_eq!(consumed_vesting_rights, 0);
    assert_eq!(completion_slots, 96);
    assert!(matches!(
        trust.observe(&mut Clock(ConsensusTime {
            seconds: 340,
            nanos: 123
        })),
        Err(ClientTrustError::ClockRollback)
    ));
    let expires = ConsensusTime {
        seconds: observation["expires_at"]["seconds"].as_i64().unwrap(),
        nanos: observation["expires_at"]["nanos"].as_u64().unwrap() as u32,
    };
    let called = std::cell::Cell::new(false);
    assert!(matches!(
        trust.with_current(&mut Clock(expires), |_| called.set(true)),
        Err(ClientTrustError::Expired)
    ));
    assert!(!called.get());
    assert!(started.elapsed() < Duration::from_secs(300));
    let report = match std::env::var("CEC_B10_P6_COLLECTION").as_deref() {
        Err(_) => "CLIENT-TRUST-COMPONENT.json",
        Ok("rights") => "CLIENT-TRUST-RIGHTS.json",
        _ => panic!("unselected public collection"),
    };
    retain_json(
        &root.join(report),
        &json!({"status":"PASS_CURRENT_P6_TRUST_COMPONENT",
        "normal_material_loader":true,"independent_header_pin":21,"public_state":20,
        "historical_profile_refusals":2,"crossed_context_refusal":true,"clock_rollback_refusal":true,
        "expired_use_refusal":true,"expired_callback_executed":false,"observation":observation,
        "vesting_rights_checked":45,"consumed_vesting_rights":consumed_vesting_rights,
        "native_completion_slots":completion_slots,
        "seconds":started.elapsed().as_secs_f64(),"scope":"scripted local clock; genuine original signed history; no wall-clock freshness, financial authority, private reopen or service-residence claim"}),
    );
}

fn collect_normal_configuration(
    root: &Path,
    helper: &Path,
    genesis: &ApplicationGenesis,
    permit: &Value,
    init: &Value,
) {
    let routes = genesis.ledger().descriptor().members().iter().enumerate().map(|(index,member)|
        json!({"peer_id":member.transport_peer_id.to_string(),"address":format!("/ip4/127.0.0.1/tcp/{}",47000+index)})).collect::<Vec<_>>();
    let pin = fs::read(root.join("independent-pin-21.json")).unwrap();
    let value = json!({"schema":"cec-node-config-v1","pndr_local_authorization":root.join("authorization.json"),
        "current_financial_history":{"schema":"cec-dpos-b10-integrated-financial-history-v1",
            "acquisition_source":"native-selected-independent-header-pin","blocks":root.join("public/blocks"),
            "independent_pin":root.join("independent-pin-21.json"),"independent_pin_sha256_hex":hex::encode(Sha256::digest(&pin)),
            "expected_anchor_height":21,"verification_budget_ms":60000},
        "engine_genesis":root.join("engine/config/genesis.json"),"engine_genesis_sha256_hex":init["genesis_sha256"],
        "config_hash_hex":permit["config_hash_hex"],"native_observer":helper,"profile_dir":root.join("proof-profile"),
        "database":root.join("db-v0"),"identity":root.join("writer-v0"),
        "transport_key":root.join("genesis-signing/transport-key-0.request"),"metrics_token":root.join("metrics-v0.token"),
        "abci_address":"127.0.0.1:50101","api_address":permit["nodes"][0]["api_address"],"engine_rpc":"127.0.0.1:50103",
        "engine_node_id":"22".repeat(20),"anchor_sync":{"run_id":"11".repeat(16),"guard_directory":root.join("guard-v0"),"sources":[]},
        "routes":routes,"verification_workers":1,"proof_threads":2,"collector_workers":1,
        "max_pending":4,"max_per_peer":4,"request_timeout_ms":1000});
    let selected: cec_node::runtime::Config = serde_json::from_value(value.clone()).unwrap();
    component_fixture::validate_runtime_configuration(&selected, genesis).unwrap();
    let mut refused = 0usize;
    for (field, replacement) in [
        ("identity", json!(root.join("foreign-writer"))),
        ("database", json!(root.join("db-v1"))),
        ("api_address", json!("127.0.0.1:1")),
        ("current_financial_history", Value::Null),
        ("engine_genesis_sha256_hex", json!(hex::encode([0; 32]))),
        ("dpos_b07_local_service", json!(true)),
        ("private_api_unix", json!(root.join("unselected.sock"))),
    ] {
        let mut crossed = value.clone();
        crossed[field] = replacement;
        let config: cec_node::runtime::Config = serde_json::from_value(crossed).unwrap();
        assert!(component_fixture::validate_runtime_configuration(&config, genesis).is_err());
        refused += 1;
    }
    for mutation in 0..4 {
        let mut crossed = value.clone();
        match mutation {
            0 => crossed["routes"][0]["address"] = json!("/ip4/8.8.8.8/tcp/47000"),
            1 => crossed["routes"][1]["peer_id"] = crossed["routes"][0]["peer_id"].clone(),
            2 => {
                crossed["anchor_sync"]["sources"] =
                    json!([{"node_id":"33".repeat(20),"rpc":"127.0.0.1:50303"}])
            }
            _ => {
                crossed["current_financial_history"]["blocks"] = json!(root.join("foreign-history"))
            }
        }
        let config: cec_node::runtime::Config = serde_json::from_value(crossed).unwrap();
        assert!(component_fixture::validate_runtime_configuration(&config, genesis).is_err());
        refused += 1;
    }
    retain_json(
        &root.join("NORMAL-NODE-CONFIGURATION.json"),
        &json!({"status":"PASS_P6_NORMAL_NODE_PREFLIGHT",
        "positive":1,"specific_refusals":refused,"same_genesis_context":true,"writer_slot":0,
        "engine_sources":0,"normal_production_checker":true,"private_state_opened":false,"services_started":false,
        "scope":"nonserving production configuration check; later actual writer/key/current-trust checks remain required"}),
    );
}

/// Continue only the diagnosed H0 boundary, before a writer or family owner was
/// created. The ordinary producer authenticates every original private decision;
/// public genesis alone supplies no authority to continue signing.
pub(super) async fn continue_h0(
    root: PathBuf,
    helper: PathBuf,
    producer: PathBuf,
    started: Instant,
) {
    workload_preflight();
    assert_eq!(root, Path::new(p6::RUN_ROOT));
    assert_eq!(
        fs::read_dir(root.join("driver-decisions")).unwrap().count(),
        2
    );
    assert_eq!(fs::read_dir(root.join("public/blocks")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(root.join("requests")).unwrap().count(), 0);
    assert!(!root.join("owner").exists() && !root.join("claimant").exists());
    for index in 0..4 {
        assert!(!config(&root, index).database.exists());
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
    let artifacts = Arc::new(Artifacts::derive().unwrap());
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
    let mut loaded = ApplicationGenesis::load_b10_integrated_local(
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
    let driver = signed::Driver::with_b10_p6_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(780),
    );
    let genesis = Arc::new(loaded);
    let writers = (0..4)
        .map(|index| {
            Arc::new(
                DurableWriter::create_nam_with_limits(
                    config(&root, index),
                    ProvisionedIdentity::open_unbound(&config(&root, index).identity).unwrap(),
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
    retain_json(
        &root.join("CONTINUED-H0.json"),
        &json!({"original_genesis_sha256":init["genesis_sha256"],
        "original_private_decisions_authenticated":true,"restoration_new_signatures":0,
        "prior_writer_or_family_duties":0,"same_custody":true}),
    );
    for _ in 1..=10 {
        advance(&mut history, vec![], false);
    }
    println!("B10_P6_BASIC_GATES_PASS H1 H5 H10 from original H0");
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
    let target_candidate = target_prepared.candidate();
    let target_id = target_prepared.tx;
    retain(&root.join("requests/target.candidate"), &target);
    retain(
        &root.join("custody/target-output.opening"),
        &target_prepared.openings()[0].encode().unwrap(),
    );
    proof_policy_refusals(&initial, &target, artifacts.clone());
    advance(
        &mut history,
        vec![cec_ledger::admission::encode(&target).unwrap()],
        true,
    ); // H11.
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let response = api(
        connected.nodes[0].clone(),
        cec_api::Request::ReservePayment {
            payment_b64: cec_api::encode(&target),
        },
    )
    .await;
    assert!(response.ok, "normal target Reserve: {response:?}");
    let reserve = cec_api::decode(
        response.data.as_ref().unwrap()["reserve_b64"]
            .as_str()
            .unwrap(),
        32768,
    )
    .unwrap();
    retain(&root.join("requests/target.reserve"), &reserve);
    for node in &connected.nodes {
        component_fixture::peer_vote(node, &target, None)
            .await
            .unwrap();
    }
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![], false); // H12 authenticates marker11 for owner history.
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    let mut owner = caller::Caller::create(
        &root.join("owner"),
        &genesis,
        &paths,
        workers(&root),
        seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        11,
        1_800_000_000,
        1_800_086_400,
    );
    let mut funding = owner.genesis_funding();
    funding.retain(|nf| {
        owner
            .wallet
            .store
            .nam_note(nf)
            .unwrap()
            .unwrap()
            .opening()
            .unwrap()
            .amount
            == 300
    });
    funding.sort();
    assert_eq!(funding.len(), 3);
    let finite = owner.prepare_contribution(
        [1; 16],
        crate::pndr_api::ContributionRequest {
            review: None,
            admission: WalletAdmissionPolicy::ThroughHeight(14),
            target_b64: cec_api::encode(&target),
            reserve_b64: cec_api::encode(&reserve),
            slot: 0,
            certify_only: true,
            funding: vec![hex::encode(funding[0])],
            fee: 2,
        },
        deadline,
    );
    proof_policy_refusals(
        &history.writers[0].snapshot().unwrap(),
        &finite.bytes,
        artifacts.clone(),
    );
    retain(&root.join("requests/slot0.candidate"), &finite.bytes);
    let marker =
        cec_ledger::admission::encode_conditional(&finite.bytes, &target, &reserve).unwrap();
    let finite_binding = binding(&finite.bytes, 0);
    let before = history.writers[0].status().unwrap();
    assert!(matches!(
        history.writers[0].conditional_publish(&target, &finite.bytes, &reserve, finite_binding),
        Err(cec_store::StoreError::Ledger(
            LedgerError::AdmissionRequired
        ))
    ));
    assert_eq!(before, history.writers[0].status().unwrap());
    advance(&mut history, vec![], false); // H13.
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let queued = api(
        connected.nodes[0].clone(),
        certify_request(&target, &reserve, &finite),
    )
    .await;
    assert_eq!(queued.code, Some(cec_api::Code::NotReady));
    assert_eq!(queue.entries.lock().unwrap().as_slice(), &[marker.clone()]);
    connected.shutdown().await.unwrap();
    drop(queue);
    let before = history.writers[0].snapshot().unwrap();
    advance(&mut history, vec![marker.clone()], true); // H14=D.
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let certified = api(
        connected.nodes[0].clone(),
        certify_request(&target, &reserve, &finite),
    )
    .await;
    assert!(
        certified.ok,
        "normal pending conditional certification: {certified:?}"
    );
    let group_raw = cec_api::decode(
        certified.data.as_ref().unwrap()["group_b64"]
            .as_str()
            .unwrap(),
        2 * 1024 * 1024,
    )
    .unwrap();
    let group = FeeGroup::decode(&group_raw).unwrap();
    retain(&root.join("requests/finite.group"), &group_raw);
    let mut original_votes = Vec::new();
    for (index, node) in connected.nodes.iter().enumerate() {
        let vote = component_fixture::conditional_peer_vote(
            node,
            &target,
            &finite.bytes,
            &reserve,
            finite_binding,
        )
        .await
        .unwrap();
        retain(
            &root.join(format!("requests/finite-v{index}.vote")),
            &vote.encode(),
        );
        original_votes.push(vote);
    }
    // A fresh, separately approved candidate with an unspent independent input
    // and genuine valid proof. NoExpiration changes only deadline eligibility.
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
    let at14 = history.writers[0].snapshot().unwrap();
    at14.verify_payment_admission(&NativeCrypto::new(), &third.bytes)
        .unwrap();
    assert_eq!(
        at14.staking()
            .unwrap()
            .admission_permission(&finite.tx)
            .unwrap(),
        Some(14)
    );
    let before_status = history
        .writers
        .iter()
        .map(|w| w.status().unwrap())
        .collect::<Vec<_>>();
    let before_room = history
        .writers
        .iter()
        .map(|w| w.financial_handover_status().unwrap())
        .collect::<Vec<_>>();
    for (i, w) in history.writers.iter().enumerate() {
        assert!(w.historical_payment_duties(finite.tx).unwrap().has_duty());
        assert!(!w.historical_payment_duties(third.tx).unwrap().has_duty());
        assert!(
            matches!(w.reserve(&third.bytes), Err(cec_store::StoreError::Busy)),
            "writer{i} real fresh-work cap"
        );
        assert_eq!(
            component_fixture::peer_vote(&connected.nodes[i], &third.bytes, None).await,
            Err(cec_api::Code::Busy)
        );
    }
    let refused = api(
        connected.nodes[0].clone(),
        cec_api::Request::ReservePayment {
            payment_b64: cec_api::encode(&third.bytes),
        },
    )
    .await;
    assert!(
        !refused.ok,
        "all four exact capacity refusals cannot form financial quorum"
    );
    for (i, w) in history.writers.iter().enumerate() {
        assert_eq!(w.status().unwrap(), before_status[i]);
        assert_eq!(w.financial_handover_status().unwrap(), before_room[i]);
        assert!(!w.historical_payment_duties(third.tx).unwrap().has_duty());
        assert_eq!(w.snapshot().unwrap().state_hash(), at14.state_hash());
    }
    assert!(queue.entries.lock().unwrap().is_empty());
    retain_json(
        &root.join("capacity-refusal.json"),
        &json!({"height":14,"fresh_work_limit":2,
        "pending_originals":[hex::encode(target_id),hex::encode(finite.tx)],"refused":hex::encode(third.tx),
        "otherwise_valid_proof":true,"writer_refusal":"Busy","peer_refusal":"Busy",
        "collector_response":serde_json::to_value(&refused).unwrap(),"new_financial_duty":false,
        "unchanged_writer_status":true,"unchanged_completion_credit":true,"unchanged_state":true}),
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    history.reopen(0);
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let same = component_fixture::conditional_peer_vote(
        &connected.nodes[0],
        &target,
        &finite.bytes,
        &reserve,
        finite_binding,
    )
    .await
    .unwrap();
    assert_eq!(same, original_votes[0]);
    connected.shutdown().await.unwrap();
    drop(queue);
    owner = owner.reopen(&genesis);
    finite.assert_same(&owner.lookup_contribution([1; 16]));
    target_owner = target_owner.reopen(&genesis);
    target_prepared.assert_same(&target_owner.lookup_transfer([6; 16]));
    for _ in 15..=17 {
        advance(&mut history, vec![], false);
    }
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 16);
    assert!(
        !owner
            .wallet
            .pndr_reconcile_contribution(&mut owner.view, finite.native)
            .unwrap()
    );
    assert!(owner.wallet.store.lock_data(&funding[0]).unwrap().is_some());
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let late = api(
        connected.nodes[1].clone(),
        certify_request(&target, &reserve, &finite),
    )
    .await;
    assert!(
        late.ok,
        "same prepaid original after cutoff and handover: {late:?}"
    );
    let late_raw = cec_api::decode(
        late.data.as_ref().unwrap()["group_b64"].as_str().unwrap(),
        2 * 1024 * 1024,
    )
    .unwrap();
    let late_group = FeeGroup::decode(&late_raw).unwrap();
    assert_eq!(late_group.target, target);
    assert_eq!(late_group.reserve, reserve);
    assert_eq!(late_group.additions[0].payment, finite.bytes);
    assert_eq!(late_group.additions[0].binding, finite_binding);
    // Current-epoch certification may carry current authority signatures. Exact
    // original money, proof, permission, fee and target reserve never change.
    retain(&root.join("requests/late-finite.group"), &late_raw);
    let submitted = api(
        connected.nodes[1].clone(),
        cec_api::Request::SubmitFeeGroup {
            group_b64: cec_api::encode(&late_raw),
        },
    )
    .await;
    assert!(submitted.ok);
    assert_eq!(
        queue.entries.lock().unwrap().last().unwrap(),
        &frame(&late_group)
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![frame(&late_group)], true); // H18, same two originals once.
    let settled = history.writers[0].snapshot().unwrap();
    assert_eq!(settled.applied().get(&target_id).unwrap().0, 18);
    assert_eq!(settled.applied().get(&finite.tx).unwrap().0, 18);
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .admission_permission(&target_id)
            .unwrap(),
        Some(11)
    );
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .admission_permission(&finite.tx)
            .unwrap(),
        Some(14)
    );
    assert!(!settled.applied().contains_key(&third.tx));
    dry_refuses(&settled, &frame(&group));
    dry_refuses(&settled, &marker);
    advance(&mut history, vec![], false);
    advance(&mut history, vec![], false); // F20.
    let final_state = history.writers[0].snapshot().unwrap();
    assert_eq!(
        (
            final_state.height(),
            final_state.applied().len(),
            final_state.committed_payments().len()
        ),
        (20, 2, 2)
    );
    assert_eq!(final_state.spends().len() - initial.spends().len(), 2);
    assert_eq!(final_state.tree_size() - initial.tree_size(), 2);
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 3);
    assert_eq!(
        final_state.staking().unwrap().admission_permission_count(),
        2
    );
    assert_eq!(final_state.collected_fees(), 0);
    assert!(final_state.fee_holdings().values().all(|h| h.amount == 0));
    assert_eq!(
        final_state.issued() - initial.issued(),
        final_state.staking().unwrap().funded_subsidy_atoms()
    );
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    let subsidy = final_state.staking().unwrap().funded_subsidy_atoms()
        - initial.staking().unwrap().funded_subsidy_atoms();
    assert_eq!(
        final_state.registry().native().future_issued - initial.registry().native().future_issued,
        subsidy
    );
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
            cec_nam::dpos::Units::from_atoms(u64::try_from(subsidy + 3).unwrap())
                .unwrap()
                .get()
        )
    );
    assert_eq!(final_state.spends().get(&funding[0]), Some(&finite.tx));
    for opening in finite
        .openings()
        .into_iter()
        .chain(target_prepared.openings())
    {
        assert!(
            final_state
                .commitments()
                .contains(&opening.commitment().unwrap().bytes())
        );
    }
    assert_eq!(
        final_state.commitments()[initial.tree_size() as usize],
        target_candidate.body.outputs[0].bytes()
    );
    assert_eq!(
        final_state.commitments()[initial.tree_size() as usize + 1],
        finite.candidate().body.outputs[0].bytes()
    );
    for nullifier in &target_candidate.body.nullifiers {
        assert_eq!(
            final_state.spends().get(&nullifier.bytes()),
            Some(&target_id)
        );
    }
    for nf in &third.candidate().body.nullifiers {
        assert!(!final_state.spends().contains_key(&nf.bytes()));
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
    let replay_genesis = ApplicationGenesis::load_b10_integrated_local(
        &history.helper,
        &history.engine,
        &blocks,
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    let replay_started = Instant::now();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &blocks,
        20,
        Instant::now() + Duration::from_secs(90),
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
                Instant::now() + Duration::from_secs(30)
            )
            .unwrap()
            .height,
        21
    );
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 20);
    target_owner.advance(&genesis, &paths, 20);
    finite.assert_same(&owner.lookup_contribution([1; 16]));
    third.assert_same(&owner.lookup_transfer([7; 16]));
    target_prepared.assert_same(&target_owner.lookup_transfer([6; 16]));
    owner.complete_p4_self_outputs([1; 16]);
    target_owner.complete_p4_self_outputs([6; 16]);
    // The declined owner's exact third outbox and locks remain retained: local
    // backpressure is not global-absence authority or a cancellation permission.
    let third_inputs = owner
        .wallet
        .store
        .intent_data(&third.native)
        .unwrap()
        .inputs;
    assert!(!third_inputs.is_empty());
    for nf in &third_inputs {
        assert!(owner.wallet.store.lock_data(nf).unwrap().is_some());
    }
    let replay_seconds = replay_started.elapsed().as_secs_f64();
    let cleanup = Instant::now();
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
    let api_address = api_listener.local_addr().unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    drop(api_listener);
    drop(proxy_listener);
    drop(TcpListener::bind(api_address).unwrap());
    drop(TcpListener::bind(proxy_address).unwrap());
    assert!(started.elapsed() < Duration::from_secs(900));
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P6_INACTIVE_CAPACITY_CONTINUITY_COMPONENT",
        "F":20,"signed_F_plus_1":21,"authority_F_plus_2":22,"target_marker":11,"conditional_marker":14,
            "capacity_refusal":14,"fresh_work_limit":2,"settled_originals":2,"markers":2,"fee_atoms":3,
            "subsidy_atoms":subsidy.to_string(),"pool_funded_staking_units":pool_units.to_string(),
        "same_candidate_proof_permission_fee":true,"third_owner_original_retained_locked":true,"third_writer_duties":0,
        "target":hex::encode(target_id),"conditional":hex::encode(finite.tx),"declined":hex::encode(third.tx),
        "configuration":hex::encode(initial.context().config),"profile":hex::encode(p6::profile()),
        "final_state":hex::encode(final_state.state_hash()),"replay_seconds":replay_seconds,
        "cleanup_seconds":cleanup.elapsed().as_secs_f64(),"total_seconds":started.elapsed().as_secs_f64(),
        "scope":"genuine normal owner consent/proof/encrypted originals, API/peer/serialized writer, signed offline native; local-native-only, no provider/live consensus/public activation"}),
    );
}
