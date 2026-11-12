//! One explicitly selected B03 native case. No test phase launches a service.
//! All runtime state is fresh/private; stopped phases use actual signed history.
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
    s07_native_tests::{config, id, limits, read, save, trust},
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    handover::{Capacity, Completion, Manifest, Report as FinancialReport},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use cec_nam::{
    Id,
    dpos::{
        self, Class, Exposure, Metadata, Units, Witness,
        admin::{Context, ControlAction, ControlRequest},
    },
    genesis_partition::{Registration, Role},
    note::{self, FieldBytes, NATIVE},
    operation::{Candidate, Kind},
    proof::{Artifacts, TransferKind},
};
use cec_store::{DurableWriter, EnrolledWriterAdmission, ProvisionedIdentity};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
const SCHEMA: &str = "cec-b03-native-authority-continuity-public-v1";
fn followup_root(root: &Path) -> bool {
    root.ends_with(".local/dpos-b03-f1/native-01") || root.ends_with(".local/dpos-b03-f2/native-01")
}
fn phase_output(root: &Path, name: &str) -> PathBuf {
    if let Some(output) = std::env::var_os("CEC_B03_OUTPUT") {
        let output = PathBuf::from(output);
        let task = std::env::var("CEC_B03_TASK").unwrap_or_else(|_| "B03-F3".into());
        let area = match task.as_str() {
            "B03-F3" => "dpos-b03-f3/continuation-01",
            "B03-F4" => "dpos-b03-f4/continuation-01",
            "B03-F5" => "dpos-b03-f5/continuation-01",
            _ => panic!("unsupported retained task"),
        };
        assert_eq!(output, root.parent().unwrap().parent().unwrap().join(area));
        assert_eq!(output.canonicalize().unwrap(), output);
        output.join(name)
    } else {
        root.join(name)
    }
}
// Historical inputs remain in their original area; phase_output selects only
// new results, never a substitute source for an already installed manifest.
fn f4_input(root: &Path, name: &str) -> PathBuf {
    root.parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dpos-b03-f4/continuation-01")
        .join(name)
}
fn later_cuts_enabled() -> bool {
    matches!(
        std::env::var("CEC_B03_TASK").as_deref(),
        Ok("B03-F4" | "B03-F5")
    )
}
fn retain_bytes(path: impl AsRef<Path>, raw: &[u8]) {
    let path = path.as_ref();
    if path.exists() {
        assert_eq!(fs::read(path).unwrap(), raw, "retained result differs");
    } else {
        put(path, raw);
    }
}
fn random() -> Id {
    let mut b = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b
}
fn key() -> SigningKey {
    let mut b = random();
    let k = SigningKey::from_bytes(&b);
    b.fill(0);
    k
}
fn put(path: impl AsRef<Path>, b: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(b).unwrap();
    f.sync_all().unwrap();
}
fn native_key(path: &Path) -> SigningKey {
    let v = read(path);
    let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut word, mut bits) = (0u32, 0);
    let mut raw = Vec::new();
    for c in v["priv_key"]["value"].as_str().unwrap().bytes().take(86) {
        word = (word << 6) | a.iter().position(|x| *x == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw.push((word >> bits) as u8);
        }
    }
    assert_eq!(raw.len(), 64);
    let k = SigningKey::from_bytes(&raw[..32].try_into().unwrap());
    assert_eq!(&raw[32..], k.verifying_key().as_bytes());
    raw.fill(0);
    k
}
fn request(l: &Ledger, pool: Id, sequence: u64, action: ControlAction) -> ControlRequest {
    ControlRequest {
        context: l.descriptor().retirement_context(l.staking().unwrap()),
        nam_context: l.descriptor().nam_context().identity(),
        pool,
        request_id: random(),
        sequence,
        action,
    }
}
fn candidate(f: &f::Fixture, l: &Ledger, r: &ControlRequest, k: &SigningKey) -> Vec<u8> {
    let mut c = f
        .prover
        .funded(
            l.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: r.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(l.root()).unwrap(),
        )
        .unwrap();
    c.signature = Some(k.sign(&c.authorization_message().unwrap()).to_bytes());
    c.encode().unwrap()
}
fn pop_json(root: &Path, name: &str, r: &ControlRequest, reg: &Registration, pop: [u8; 64]) {
    let bytes = r.encode().unwrap();
    save(
        root.join(format!("{name}-pop-request.json")),
        &json!({"schema":"cec-dpos-b03-live-key-possession-v1","context_hex":hex::encode(r.nam_context),"continuity_hex":hex::encode(&bytes[..bytes.len()-64]),"registration":{"pool_hex":hex::encode(reg.pool),"operator_hex":hex::encode(reg.operator),"consensus_hex":hex::encode(reg.consensus),"financial_owner_hex":hex::encode(reg.financial_owner.bytes()),"initial_commission":reg.initial_commission,"commission":reg.commission,"maximum_commission":reg.maximum_commission,"self_bond_minimum":reg.self_bond_minimum,"metadata":reg.metadata,"sequence":reg.sequence,"paused":reg.paused,"retired":reg.retired}}),
    );
    save(
        root.join(format!("{name}-pop-expected.json")),
        &json!({"public_key_hex":hex::encode(reg.consensus),"signature_hex":hex::encode(pop)}),
    );
}
fn initialize(root: &Path) {
    let public: [Id; 5] = std::array::from_fn(|i| {
        fs::create_dir(root.join(format!("v{i}/writer"))).unwrap();
        ProvisionedIdentity::provision(&config(root, i).identity)
            .unwrap()
            .public_key()
    });
    let native: [SigningKey; 6] = std::array::from_fn(|i| {
        native_key(&root.join(format!("v{i}/engine/config/priv_validator_key.json")))
    });
    let operators: [SigningKey; 4] = std::array::from_fn(|_| key());
    let finalizer = key();
    let mut secret = random();
    secret[30..].fill(0);
    secret[0] |= 1;
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: FieldBytes::new(secret).unwrap(),
        network: random(),
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let native_origin: [SigningKey; 4] = std::array::from_fn(|i| native[i].clone());
    let (mut fixture, plan) = financial_handover::fixture_with_operational_entry_keys(
        &public[..4].try_into().unwrap(),
        artifacts.clone(),
        &native_origin,
        &keys,
    );
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let l = fixture.ledger(&NativeCrypto::new());
    let rc = plan
        .registration_context(
            fixture.genesis.allocations(),
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    for (i, n) in native[..4].iter().enumerate() {
        let r = &plan
            .registrations
            .iter()
            .find(|r| r.registration.consensus == n.verifying_key().to_bytes())
            .unwrap()
            .registration;
        save(
            root.join(format!("genesis-pop-request-{i}.json")),
            &json!({"schema":"cec-dpos-b03-authority-continuity-genesis-pop-v1","context_hex":hex::encode(rc),"registration":{"pool_hex":hex::encode(r.pool),"operator_hex":hex::encode(r.operator),"consensus_hex":hex::encode(r.consensus),"financial_owner_hex":hex::encode(r.financial_owner.bytes()),"initial_commission":r.initial_commission,"commission":r.commission,"maximum_commission":r.maximum_commission,"self_bond_minimum":r.self_bond_minimum,"metadata":r.metadata,"sequence":r.sequence,"paused":r.paused,"retired":r.retired}}),
        );
        save(
            root.join(format!("genesis-pop-expected-{i}.json")),
            &json!({"public_key_hex":hex::encode(r.consensus),"signature_hex":hex::encode(plan.registrations.iter().find(|x|x.registration.pool==r.pool).unwrap().consensus_pop)}),
        );
    }
    let admin = key();
    let pool = cec_nam::genesis_partition::stable_pool_id(
        l.descriptor().network_id(),
        admin.verifying_key().to_bytes(),
    );
    let reg = Registration {
        pool,
        operator: admin.verifying_key().to_bytes(),
        consensus: native[4].verifying_key().to_bytes(),
        financial_owner: f::owner(77),
        initial_commission: 100_000,
        commission: 100_000,
        maximum_commission: 200_000,
        self_bond_minimum: 1,
        metadata: "B03 fresh funded pool".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let mut register = request(
        &l,
        pool,
        1,
        ControlAction::Register {
            registration: reg.clone(),
            consensus_pop: [0; 64],
        },
    );
    let pop = native[4]
        .sign(&register.registration_pop_message().unwrap())
        .to_bytes();
    if let ControlAction::Register { consensus_pop, .. } = &mut register.action {
        *consensus_pop = pop;
    }
    pop_json(root, "join", &register, &reg, pop);
    put(
        root.join("register.candidate"),
        &candidate(&fixture, &l, &register, &admin),
    );
    let mut enroll = request(
        &l,
        pool,
        2,
        ControlAction::FinancialEnroll {
            financial_key: public[4],
            possession: [0; 64],
        },
    );
    let identity = ProvisionedIdentity::open_unbound(&config(root, 4).identity).unwrap();
    let proof = identity.prove_financial_enrollment(&enroll).unwrap();
    drop(identity);
    if let ControlAction::FinancialEnroll { possession, .. } = &mut enroll.action {
        *possession = proof;
    }
    put(
        root.join("enroll.candidate"),
        &candidate(&fixture, &l, &enroll, &admin),
    );
    let mut rotate = request(
        &l,
        pool,
        3,
        ControlAction::RotateConsensus {
            old_key: reg.consensus,
            new_key: native[5].verifying_key().to_bytes(),
            possession: [0; 64],
        },
    );
    let pop = native[5]
        .sign(&rotate.possession_message().unwrap())
        .to_bytes();
    if let ControlAction::RotateConsensus { possession, .. } = &mut rotate.action {
        *possession = pop;
    }
    let mut next = reg.clone();
    next.consensus = native[5].verifying_key().to_bytes();
    pop_json(root, "successor", &rotate, &next, pop);
    put(
        root.join("rotate.candidate"),
        &candidate(&fixture, &l, &rotate, &admin),
    );
    let original = fixture
        .prover
        .build(
            l.descriptor().nam_context(),
            TransferKind::Payment,
            f::installed_spends(&l, &fixture.genesis, &[0]),
            &[f::output(NATIVE, 993, 23)],
            7,
        )
        .unwrap();
    put(root.join("original.candidate"), &original);
    let principal = 100_000_000u64;
    let source = random();
    let units = Units::from_atoms(principal).unwrap();
    let metadata = Metadata {
        pool,
        role: Role::SelfBond,
        class: Class::PendingEntry,
        units: units.into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: source,
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![Exposure::new(source, units)],
    };
    let witness = Witness::deposit(
        l.staking().unwrap().binding(),
        l.staking().unwrap().checkpoint(),
        source,
        f::field(77).field(),
        metadata,
        l.descriptor().nam_context().identity(),
        FieldBytes::new(l.root()).unwrap(),
    )
    .unwrap();
    let spend = f::installed_spends(&l, &fixture.genesis, &[1]);
    let amount = fixture.genesis.opening(1).unwrap().amount;
    assert!(amount > principal);
    let bond = fixture
        .prover
        .fund_claim(
            l.descriptor().nam_context(),
            &dpos::Artifacts::derive().unwrap(),
            &witness,
            spend,
            &[f::output(NATIVE, amount - principal, 77)],
            0,
        )
        .unwrap()
        .encode()
        .unwrap();
    put(root.join("bond.candidate"), &bond);
    let app = EngineAppState {
        network_descriptor: fixture.descriptor,
        nam_genesis: fixture.genesis_bytes,
        config_hash: l.context().config,
    };
    let powers = l.staking().unwrap().authority_at(1).unwrap();
    save(
        root.join("public.json"),
        &json!({"schema":SCHEMA,"profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),"chain_id":l.chain_id(),"config_hash_hex":hex::encode(l.context().config),"app_hash_hex":hex::encode(l.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),"trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},"pool_hex":hex::encode(pool),"principal":principal,"original_tx_hex":hex::encode(Candidate::decode(&original).unwrap().identity().unwrap()),"original_sha256":hex::encode(Sha256::digest(&original)),"powers":powers.iter().map(|p|json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>()}),
    );
    fs::create_dir(root.join("profile")).unwrap();
    put(
        root.join("profile/nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        root.join("profile/nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        root.join("profile/Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(
        root.join("profile/initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
    );
}
fn history(root: &Path) -> PathBuf {
    if let Some(selected) = std::env::var_os("CEC_B03_HISTORY") {
        assert!(followup_root(root));
        let selected = PathBuf::from(selected);
        let canonical = selected.canonicalize().unwrap();
        assert_eq!(selected, canonical, "history path must be canonical");
        assert!(canonical == root.join("history") || canonical.starts_with(root.join("captures")));
        assert!(canonical.is_dir());
        canonical
    } else {
        root.join("history")
    }
}
fn stopped_replay_phase(name: &str) -> bool {
    matches!(
        name,
        "anchor-6" | "anchor-11" | "anchor-key" | "member-replay" | "replay"
    )
}
fn load(root: &Path, helper: &Path) -> Arc<ApplicationGenesis> {
    load_for_phase(root, helper, &std::env::var("CEC_B03_PHASE").unwrap())
}
fn load_for_phase(root: &Path, helper: &Path, name: &str) -> Arc<ApplicationGenesis> {
    let p = read(root.join("public.json"));
    assert_eq!(p["schema"], SCHEMA);
    // Writer openings derive a bounded replay dependency from the live context.
    // Stopped public replay instead retains its exact history-bound verifier.
    let stopped_replay = stopped_replay_phase(name);
    if std::env::var_os("CEC_B03_OUTPUT").is_some() && !stopped_replay {
        let network = read(root.join("network.json"));
        return Arc::new(
            ApplicationGenesis::load_authority_continuity(
                helper,
                &root.join("engine-genesis.json"),
                network["nodes"][0]["rpc"].as_str().unwrap(),
                Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into(),
                id(&p["config_hash_hex"]),
                Arc::new(Artifacts::derive().unwrap()),
                &trust(&p),
            )
            .unwrap(),
        );
    }
    Arc::new(
        ApplicationGenesis::load_authority_continuity_component(
            helper,
            &root.join("engine-genesis.json"),
            &history(root),
            Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into(),
            id(&p["config_hash_hex"]),
            Arc::new(Artifacts::derive().unwrap()),
            &trust(&p),
        )
        .unwrap(),
    )
}
fn open(root: &Path, g: &ApplicationGenesis, count: usize) -> Vec<DurableWriter> {
    let replay = if std::env::var_os("CEC_B03_OUTPUT").is_some()
        && !g.ledger().evidence_history_matches(&history(root))
    {
        Some(g.ledger().replay_history_verifier(&history(root)).unwrap())
    } else {
        None
    };
    (0..count)
        .map(|i| {
            if i == 4 {
                let bytes = fs::read(root.join("admission.public")).unwrap();
                if let Some(replay) = &replay {
                    let a = EnrolledWriterAdmission::decode_public_with_history_verifier(
                        g.ledger().clone(),
                        &bytes,
                        replay,
                    )
                    .unwrap();
                    DurableWriter::open_nam_enrolled_with_history_verifier(
                        config(root, i),
                        &a,
                        limits(),
                        replay,
                    )
                    .unwrap()
                } else {
                    let a =
                        EnrolledWriterAdmission::decode_public(g.ledger().clone(), &bytes).unwrap();
                    DurableWriter::open_nam_enrolled(config(root, i), &a, limits()).unwrap()
                }
            } else if let Some(replay) = &replay {
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(root, i),
                    g.ledger().clone(),
                    limits(),
                    replay,
                )
                .unwrap()
            } else {
                DurableWriter::open_nam_with_limits(config(root, i), g.ledger().clone(), limits())
                    .unwrap()
            }
        })
        .collect()
}
fn vote(v: cec_store::VoteOutcome) -> Vote {
    match v {
        cec_store::VoteOutcome::Vote(v) => v.vote,
        x => panic!("genuine guarded vote required: {x:?}"),
    }
}
fn cert(writers: &[DurableWriter], bytes: &[u8]) -> Vec<u8> {
    let l = writers[0].snapshot().unwrap();
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = l.cec_roster_at(l.height() + 1).unwrap();
    let reserve = Certificate::collect(
        &l.context(),
        &roster,
        Phase::Reserve,
        tx,
        &writers
            .iter()
            .map(|w| vote(w.reserve(bytes).unwrap()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let raw = reserve.encode().unwrap();
    let publish = Certificate::collect(
        &l.context(),
        &roster,
        Phase::Publish,
        tx,
        &writers
            .iter()
            .map(|w| vote(w.publish(bytes, &raw).unwrap()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let receipt = Receipt::encode_selected(bytes, &reserve, &publish, ReceiptProfile::Nam).unwrap();
    let mut out = vec![];
    put_bytes(&mut out, &receipt).unwrap();
    out
}
// Complete only ordinary already-supported five-member cuts. The selected first
// four-to-five cut retains its separate withheld-report/ACK/reopen exercise.
fn complete_supported_cuts(writers: &[DurableWriter], before_target: Option<u64>) -> Vec<Value> {
    assert_eq!(writers.len(), 5);
    let mut completed = Vec::new();
    let mut previous = 0;
    for _ in 0..128 {
        if writers
            .iter()
            .all(|w| w.financial_handover_status().unwrap().ready)
        {
            return completed;
        }
        let transition = writers[0].handover_transition().unwrap();
        let effective = transition.target.tag.effective_height;
        if before_target.is_some_and(|bound| effective >= bound) {
            return completed;
        }
        assert!(effective > previous, "financial cut must advance");
        let l = writers[0].snapshot().unwrap();
        let old = l
            .cec_roster_at(transition.old.tag.effective_height)
            .unwrap();
        let target = l.cec_roster_at(effective).unwrap();
        assert_eq!(
            (old.len(), target.len()),
            (5, 5),
            "cannot bypass selected first handover"
        );
        let reports = writers
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect();
        let capacity = Capacity::DposB03Local;
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        let acks = writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&old, &target, capacity)
            .unwrap();
        for w in writers {
            w.release_financial(&completion).unwrap();
        }
        completed.push(json!({"old_effective":transition.old.tag.effective_height,"target_effective":effective,"height":l.height(),"all_old_reports":5,"all_target_acks":5}));
        previous = effective;
    }
    panic!("retained financial transition domain exhausted");
}
fn handler_preflight(
    root: &Path,
    helper: &Path,
    writer: Arc<DurableWriter>,
    entries: Vec<Vec<u8>>,
) {
    use crate::native_messages::*;
    use crate::{NativeApplication, application::CecApplication};
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let engine = root.join("v0/engine/config/genesis.json");
    let rpc = network["nodes"][0]["rpc"].as_str().unwrap();
    // The ordinary live loader pins the real source but never contacts RPC in
    // these read-only callbacks. No native process or listener is constructed.
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            helper,
            &engine,
            rpc,
            Sha256::digest(fs::read(&engine).unwrap()).into(),
            id(&public["config_hash_hex"]),
            Arc::new(Artifacts::derive().unwrap()),
            &trust(&public),
        )
        .unwrap(),
    );
    assert!(crate::observer::supported_native_staking(
        genesis.ledger().staking().unwrap()
    ));
    let before = writer.committed_head().unwrap();
    let sequence = writer.status().unwrap().durable_sequence;
    let reserve_count = writer.status().unwrap().reserve_count;
    let app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        rpc,
    )
    .unwrap();
    let query = || {
        app.query(RequestQuery {
            path: "/cec/state".into(),
            ..Default::default()
        })
    };
    let old_query = query();
    assert_eq!(old_query.code, 0);
    let old_info = app.info(RequestInfo::default());
    let height = writer.snapshot().unwrap().height();
    assert_eq!(old_info.last_block_height, height as i64);
    for entry in &entries {
        assert_eq!(
            app.check_tx(RequestCheckTx {
                tx: entry.clone().into(),
                ..Default::default()
            })
            .code,
            0
        );
    }
    let mut time = writer
        .snapshot()
        .unwrap()
        .block_context()
        .time
        .or_else(|| genesis.initial_time())
        .unwrap();
    if height > 0 {
        time.seconds += 12;
    }
    let time = tendermint_proto::google::protobuf::Timestamp {
        seconds: time.seconds,
        nanos: time.nanos as i32,
    };
    let prepared = app.prepare_proposal(RequestPrepareProposal {
        height: (height + 1) as i64,
        time: Some(time.clone()),
        max_tx_bytes: 2_097_152,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    });
    assert_eq!(
        prepared.txs.iter().map(|x| x.to_vec()).collect::<Vec<_>>(),
        entries
    );
    let entry = entries[0].clone();
    let hash = Sha256::digest(entries.concat()).to_vec(); // Uncommitted supplied proposal coordinate, not native evidence.
    assert_eq!(
        app.process_proposal(RequestProcessProposal {
            height: (height + 1) as i64,
            time: Some(time.clone()),
            hash: hash.clone().into(),
            txs: prepared.txs,
            ..Default::default()
        })
        .status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
    let mut bad = entry.clone();
    bad.push(0);
    assert_ne!(
        app.check_tx(RequestCheckTx {
            tx: bad.clone().into(),
            ..Default::default()
        })
        .code,
        0
    );
    assert_eq!(
        app.process_proposal(RequestProcessProposal {
            height: (height + 1) as i64,
            time: Some(time),
            hash: hash.into(),
            txs: vec![bad.into()],
            ..Default::default()
        })
        .status,
        response_process_proposal::ProposalStatus::Reject as i32
    );
    assert_eq!(query(), old_query);
    assert_eq!(app.info(RequestInfo::default()), old_info);
    assert_eq!(writer.committed_head().unwrap(), before);
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    assert_eq!(writer.status().unwrap().reserve_count, reserve_count);
    let result = json!({"status":"PASS","handler_check_tx":"PASS","handler_prepare_proposal":"PASS","handler_process_proposal":"PASS","handler_state_unchanged":true,"handler_entry_sha256":hex::encode(Sha256::digest(&entry)),"height":height,"durable_sequence":sequence,"invalid_framing_refused":true});
    let output = phase_output(root, "handler-preflight.json");
    if std::env::var("CEC_B03_TASK").as_deref() == Ok("B03-F5") {
        retain_bytes(output, &serde_json::to_vec(&result).unwrap());
    } else {
        save(output, &result);
    }
}

fn prepare_installed_cut(root: &Path, g: &ApplicationGenesis) {
    let capacity = Capacity::DposB03Local;
    let raw = fs::read(f4_input(root, "observed-all-old.manifest")).unwrap();
    let manifest_sha = hex::encode(Sha256::digest(&raw));
    assert_eq!(
        manifest_sha,
        "33e8b03e1f8d39efb0fffe30b0c8b0518b3cb26cd112258bc61376af3e36f196"
    );
    let manifest = Manifest::decode_with_capacity(&raw, capacity).unwrap();
    let transition = manifest.transition().unwrap().clone();
    assert_eq!(
        (
            transition.old.tag.effective_height,
            transition.target.tag.effective_height
        ),
        (1, 7)
    );
    let manifest_root = manifest.root_with_capacity(capacity).unwrap();
    assert_eq!(
        hex::encode(manifest_root),
        "51f21d5807e1316922c46bb5d1b5b9dd236f5f22e6ba85a012db3d6ac27482e4"
    );
    let mut writers = open(root, g, 5); // v4 MUST reopen its original USED admission.
    let ledger = writers[0].snapshot().unwrap();
    assert_eq!(ledger.height(), 8);
    assert_eq!(
        hex::encode(ledger.state_hash()),
        "2cac04040e4750b86ad7aeca599dde6dc66ae4d224a2ac8582a54e3737be1056"
    );
    let old = ledger.cec_roster_at(1).unwrap();
    let target = ledger.cec_roster_at(7).unwrap();
    manifest
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let public = read(root.join("public.json"));
    let original = fs::read(root.join("original.candidate")).unwrap();
    let reserve = fs::read(root.join("original.reserve")).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&original)),
        public["original_sha256"]
    );
    let tx = Candidate::decode(&original).unwrap().identity().unwrap();
    assert_eq!(tx, id(&public["original_tx_hex"]));
    let rc = Certificate::decode(&reserve, &old).unwrap();
    assert_eq!(rc.tx_id(), tx);
    assert_eq!(ledger.issued(), 200000032000000);
    assert_eq!((ledger.collected_fees(), ledger.spends().len()), (0, 1));
    assert!(!ledger.applied().contains_key(&tx));
    let heads = writers
        .iter()
        .map(|w| w.committed_head().unwrap())
        .collect::<Vec<_>>();
    let key = |kind: &[u8]| {
        let mut key = b"dpos/p4/".to_vec();
        key.extend(kind);
        key.push(b'/');
        key.extend(transition.id_with_capacity(capacity).unwrap());
        key
    };
    for (i, writer) in writers.iter().enumerate() {
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        let forensic = cec_store::ForensicStore::open_existing(
            &config(root, i).database,
            &phase_output(
                root,
                &format!("first-cut-forensic-{i}-{}", hex::encode(random())),
            ),
        )
        .unwrap();
        if i < 4 {
            assert_eq!(
                forensic.get("meta", &key(b"report")).unwrap().unwrap(),
                manifest.reports[i].encode_with_capacity(capacity).unwrap()
            );
        }
        let installed = forensic.get("meta", &key(b"install")).unwrap();
        if i == 0 || installed.is_some() {
            assert_eq!(
                installed.unwrap(),
                raw,
                "resume identical durable installation"
            );
        }
    }
    retain_bytes(phase_output(root, "first-cut.manifest"), &raw);
    let mut acks = Vec::new();
    for (i, writer) in writers.iter().enumerate() {
        let before = writer.status().unwrap().durable_sequence;
        let ack = writer.install_financial(&manifest).unwrap();
        ack.verify_with_capacity(&manifest, &old, &target, capacity)
            .unwrap();
        assert_eq!(ack.signer, i as u32);
        let candidate = writer.financial_candidate_status(tx).unwrap();
        assert!(candidate.payment_known && candidate.fact_known);
        assert_eq!(candidate.restriction_count, 2);
        let after = writer.status().unwrap().durable_sequence;
        assert_eq!(writer.install_financial(&manifest).unwrap(), ack);
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            after,
            "exact retry duplicated an install/import/ACK"
        );
        retain_bytes(
            phase_output(root, &format!("first-cut-ack-{i}.bin")),
            &ack.encode_with_capacity(capacity).unwrap(),
        );
        let receipt = phase_output(
            root,
            &format!("first-cut-install-{i}-{before}-{after}.json"),
        );
        if !receipt.exists() {
            save(
                receipt,
                &json!({"index":i,"before_sequence":before,"after_sequence":after,"manifest_sha256":manifest_sha,"manifest_root":hex::encode(manifest_root),"ack_verified":true,"candidate_restrictions":2,"retry_sequence_unchanged":true}),
            );
        }
        acks.push(ack);
    }
    // If an earlier invocation reached release before losing its reply, require
    // the retained refusal/reopen receipts rather than recreate that experiment.
    let already_released = writers
        .iter()
        .any(|w| w.financial_handover_status().unwrap().ready);
    let missing_path = phase_output(root, "first-cut-missing-ack.json");
    let reopen_path = phase_output(root, "first-cut-reopen.json");
    if !already_released {
        let incomplete = Completion {
            manifest: manifest.clone(),
            acks: acks[..4].to_vec(),
        };
        assert!(
            incomplete
                .verify_with_capacity(&old, &target, capacity)
                .is_err()
        );
        let sequences = writers
            .iter()
            .map(|w| w.status().unwrap().durable_sequence)
            .collect::<Vec<_>>();
        let statuses = writers
            .iter()
            .map(|w| w.financial_handover_status().unwrap())
            .collect::<Vec<_>>();
        assert!(writers[0].release_financial(&incomplete).is_err());
        for (i, writer) in writers.iter().enumerate() {
            assert_eq!(writer.financial_handover_status().unwrap(), statuses[i]);
            assert!(!statuses[i].ready);
            assert_eq!(writer.status().unwrap().durable_sequence, sequences[i]);
            assert_eq!(
                writer
                    .financial_candidate_status(tx)
                    .unwrap()
                    .restriction_count,
                2
            );
        }
        retain_bytes(&missing_path, &serde_json::to_vec(&json!({"status":"PASS","manifest_root":hex::encode(manifest_root),"omitted_signer":4,"all_unready":true,"sequences_unchanged":true,"restrictions_unchanged":true})).unwrap());
        let before = writers[4].status().unwrap().durable_sequence;
        drop(writers.pop().unwrap());
        let replay = g.ledger().replay_history_verifier(&history(root)).unwrap();
        let admission = EnrolledWriterAdmission::decode_public_with_history_verifier(
            g.ledger().clone(),
            &fs::read(root.join("admission.public")).unwrap(),
            &replay,
        )
        .unwrap();
        let join = DurableWriter::open_nam_enrolled_with_history_verifier(
            config(root, 4),
            &admission,
            limits(),
            &replay,
        )
        .unwrap();
        let reopened = join.status().unwrap().durable_sequence;
        assert_eq!(reopened, before, "ordinary reopen changed durable duties");
        assert_eq!(join.install_financial(&manifest).unwrap(), acks[4]);
        assert_eq!(join.status().unwrap().durable_sequence, reopened);
        assert_eq!(
            join.financial_candidate_status(tx)
                .unwrap()
                .restriction_count,
            2
        );
        let receipt = json!({"status":"PASS","manifest_root":hex::encode(manifest_root),"same_used_v4":true,"before_sequence":before,"reopened_sequence":reopened,"ack_sha256":hex::encode(Sha256::digest(acks[4].encode_with_capacity(capacity).unwrap())),"exact_retry_no_duplicate_effects":true});
        retain_bytes(&reopen_path, &serde_json::to_vec(&receipt).unwrap());
        writers.push(join);
    } else {
        for path in [&missing_path, &reopen_path] {
            let receipt = read(path);
            assert_eq!(receipt["status"], "PASS");
            assert_eq!(receipt["manifest_root"], hex::encode(manifest_root));
        }
    }
    let completion = Completion { manifest, acks };
    completion
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let completion_raw = completion.encode_with_capacity(capacity).unwrap();
    retain_bytes(phase_output(root, "first-cut.completion"), &completion_raw);
    for (i, writer) in writers.iter().enumerate() {
        writer.release_financial(&completion).unwrap();
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready);
        assert_eq!(status.financial, status.effective);
        assert_eq!(status.financial.unwrap().effective_height, 7);
        assert_eq!(writer.committed_head().unwrap(), heads[i]);
        let forensic = cec_store::ForensicStore::open_existing(
            &config(root, i).database,
            &phase_output(
                root,
                &format!("first-cut-released-forensic-{i}-{}", hex::encode(random())),
            ),
        )
        .unwrap();
        assert_eq!(
            forensic.get("meta", &key(b"install")).unwrap().unwrap(),
            raw
        );
        assert_eq!(
            forensic.get("meta", &key(b"release")).unwrap().unwrap(),
            completion_raw
        );
        assert_eq!(
            writer
                .financial_candidate_status(tx)
                .unwrap()
                .restriction_count,
            2
        );
        retain_bytes(phase_output(root, &format!("first-cut-release-{i}.json")), &serde_json::to_vec(&json!({"index":i,"manifest_root":hex::encode(manifest_root),"completion_sha256":hex::encode(Sha256::digest(&completion_raw)),"financial_effective":7,"ready":true,"committed_head_unchanged":true})).unwrap());
    }
    assert_eq!(fs::read(root.join("original.candidate")).unwrap(), original);
    assert_eq!(fs::read(root.join("original.reserve")).unwrap(), reserve);
    retain_bytes(phase_output(root, "first-cut.json"), &serde_json::to_vec(&json!({"status":"PASS_EXACT_INSTALLED_CUT_RELEASED","height":8,"manifest_sha256":manifest_sha,"manifest_root":hex::encode(manifest_root),"all_old_reports":4,"all_target_acks":5,"missing_v4_ack_refused":true,"same_used_v4_reopened":true,"exact_retry_no_duplicate_effects":true,"all_financial_ready":true,"committed_heads_unchanged":true,"original_candidate_reserve_unchanged":true})).unwrap());
}

fn phase(root: &Path, helper: &Path, name: &str) {
    if name == "verify-routing" {
        let mut rows = Vec::new();
        let selected_phases = if std::env::var("CEC_B03_TASK").as_deref() == Ok("B03-F5") {
            vec![
                "prepare-installed-cut",
                "rotate",
                "rotation-application",
                "key-transfer",
                "complete",
                "anchor-key",
                "replay",
            ]
        } else {
            vec!["member-application", "anchor-key", "replay"]
        };
        for selected in selected_phases {
            let g = load_for_phase(root, helper, selected);
            let bound = g.ledger().evidence_history_matches(&history(root));
            assert_eq!(bound, stopped_replay_phase(selected));
            if !bound {
                g.ledger().replay_history_verifier(&history(root)).unwrap();
            }
            rows.push(json!({"phase":selected,"history_bound":bound,"live_rpc_with_bounded_history":!bound}));
        }
        let result = json!({"status":"PASS_ACTUAL_RETAINED_LOADER_ROUTES","routes":rows,"later_cuts_enabled":later_cuts_enabled()});
        let output = phase_output(root, "source-routing.json");
        if std::env::var("CEC_B03_TASK").as_deref() == Ok("B03-F5") {
            retain_bytes(output, &serde_json::to_vec(&result).unwrap());
        } else {
            save(output, &result);
        }
        return;
    }
    let g = load(root, helper);
    if name == "prepare-installed-cut" {
        prepare_installed_cut(root, &g);
        return;
    }
    if name == "rotation-application" {
        let mut writers = open(root, &g, 5);
        assert!(
            writers
                .iter()
                .all(|w| w.financial_handover_status().unwrap().ready)
        );
        handler_preflight(
            root,
            helper,
            Arc::new(writers.remove(0)),
            vec![fs::read(root.join("rotate.entry")).unwrap()],
        );
        return;
    }
    if name == "member-replay" {
        let deadline = Instant::now() + Duration::from_secs(240);
        let replay = VerifiedReplay::replay_until(
            &g,
            helper,
            &root.join("engine-genesis.json"),
            &history(root),
            7,
            deadline,
        )
        .unwrap();
        let follow = replay
            .verify_follow_on_until(
                &g,
                helper,
                &root.join("engine-genesis.json"),
                &history(root),
                deadline,
            )
            .unwrap();
        assert_eq!(follow.height, 8);
        let prior = read(
            root.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("dpos-b03-f3/continuation-01/anchor-6.json"),
        );
        assert_eq!(
            read(history(root).join("block-7.json"))["result"]["block"]["header"]["app_hash"]
                .as_str()
                .unwrap()
                .to_lowercase(),
            prior["state_hash_hex"]
        );
        let writers = open(root, &g, 5);
        let mut rows = Vec::new();
        for (i, w) in writers.iter().enumerate() {
            let sequence = w.status().unwrap().durable_sequence;
            let checkpoint = w.checkpoint_record(7).unwrap().unwrap();
            assert!(checkpoint.committed);
            assert_eq!(checkpoint.state_hash, replay.ledger().state_hash());
            let head = w.snapshot().unwrap();
            assert_eq!(head.height(), 8);
            assert!(!w.financial_handover_status().unwrap().ready);
            assert_eq!(w.status().unwrap().durable_sequence, sequence);
            rows.push(json!({"index":i,"named_height":7,"named_state_hash":hex::encode(checkpoint.state_hash),"actual_height":head.height(),"actual_state_hash":hex::encode(head.state_hash()),"durable_sequence":sequence,"nonvoting":true}));
        }
        let transition = writers[0].handover_transition().unwrap();
        let mut key = b"dpos/p4/install/".to_vec();
        key.extend(transition.id_with_capacity(Capacity::DposB03Local).unwrap());
        let forensic = cec_store::ForensicStore::open_existing(
            &config(root, 0).database,
            &phase_output(root, "stopped-manifest-join-v0"),
        )
        .unwrap();
        let installed = forensic.get("meta", &key).unwrap().unwrap();
        assert_eq!(
            installed,
            fs::read(phase_output(root, "observed-all-old.manifest")).unwrap()
        );
        save(
            phase_output(root, "member-replay.json"),
            &json!({"status":"PASS_SIGNED_MEMBER_CHECKPOINT_REPLAY","member_E":7,"signed_follow":8,"state_hash":hex::encode(replay.ledger().state_hash()),"real_H7_authenticates_S6":true,"real_H8_authenticates_S7":true,"original_installed_manifest_exact":true,"writers":rows}),
        );
        return;
    }
    if name == "observe-stopped" {
        let writers = open(root, &g, 5);
        let l = writers[0].snapshot().unwrap();
        let transition = writers[0].handover_transition().unwrap();
        let capacity = Capacity::DposB03Local;
        let cut = transition.id_with_capacity(capacity).unwrap();
        let old = l
            .cec_roster_at(transition.old.tag.effective_height)
            .unwrap();
        let target = l
            .cec_roster_at(transition.target.tag.effective_height)
            .unwrap();
        let original_tx = id(&read(root.join("public.json"))["original_tx_hex"]);
        let mut reports = Vec::new();
        let mut observations = Vec::new();
        let crypto = NativeCrypto::new();
        for (i, w) in writers.iter().enumerate() {
            let sequence = w.status().unwrap().durable_sequence;
            let snapshot = w.snapshot().unwrap();
            let status = w.financial_handover_status().unwrap();
            let candidate = w.financial_candidate_status(original_tx).unwrap();
            let key = |kind: &[u8]| {
                let mut key = b"dpos/p4/".to_vec();
                key.extend(kind);
                key.push(b'/');
                key.extend(cut);
                key
            };
            // Ordinary opening above reconciles complete private history. Read
            // exact retained metadata without learning/installing/signing again.
            let forensic = cec_store::ForensicStore::open_existing(
                &config(root, i).database,
                &phase_output(root, &format!("stopped-forensic-{i}")),
            )
            .unwrap();
            let raw_report = forensic.get("meta", &key(b"report")).unwrap();
            let installed = forensic.get("meta", &key(b"install")).unwrap();
            let ack = forensic.get("meta", &key(b"ack")).unwrap();
            let mut dependencies = Vec::new();
            if let Some(raw) = raw_report {
                let report = FinancialReport::decode_with_capacity(&raw, capacity).unwrap();
                report
                    .verify_with_capacity(&old, &target, capacity)
                    .unwrap();
                for raw in &report.dependencies {
                    let mut reader = cec_core::wire::Reader::new(raw, 64 * 1024 * 1024).unwrap();
                    assert_eq!(
                        reader.take(b"CEC-P4-DEPENDENCY-1\0".len()).unwrap(),
                        b"CEC-P4-DEPENDENCY-1\0"
                    );
                    let payment_raw = reader.bytes(64 * 1024 * 1024).unwrap();
                    let payment = l.verify_payment(&crypto, payment_raw).unwrap();
                    let count = reader.u8().unwrap();
                    let mut certificates = Vec::new();
                    for _ in 0..count {
                        let phase = reader.u8().unwrap();
                        let raw = reader.bytes(64 * 1024 * 1024).unwrap();
                        let tag = Certificate::authority_tag_from_bytes(raw).unwrap().unwrap();
                        let roster = l.cec_roster_at(tag.effective_height).unwrap();
                        certificates.push(json!({"phase":phase,"tag_effective":tag.effective_height,"tag_matches_historical_roster":roster.authority_tag()==Some(tag)}));
                    }
                    reader.finish().unwrap();
                    dependencies.push(json!({"tx":hex::encode(payment.tx_id()),"anchor":hex::encode(payment.anchor()),"anchor_currently_accepted":l.accepted_roots().contains(payment.anchor()),"applied":l.applied().contains_key(payment.tx_id()),"certificates":certificates}));
                }
                reports.push(report);
            }
            assert_eq!(w.status().unwrap().durable_sequence, sequence);
            observations.push(json!({"index":i,"height":snapshot.height(),"state_hash":hex::encode(snapshot.state_hash()),"issued":snapshot.issued().to_string(),"fees":snapshot.collected_fees(),"spends":snapshot.spends().len(),"original_applied":snapshot.applied().contains_key(&original_tx),"financial_ready":status.ready,"sealed":status.sealed,"installed":status.installed.map(hex::encode),"install_record_present":installed.is_some(),"ack_record_present":ack.is_some(),"target_contains_signer":transition.target.contains_signer(i as u32),"target_key_matches":target.keys().nth(i)==Some(w.public_key().unwrap()),"original_payment_known":candidate.payment_known,"original_fact_known":candidate.fact_known,"original_restrictions":candidate.restriction_count,"durable_sequence":sequence,"dependencies":dependencies}));
        }
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        let bytes = manifest.encode_with_capacity(capacity).unwrap();
        put(phase_output(root, "observed-all-old.manifest"), &bytes);
        save(
            phase_output(root, "stopped-observation.json"),
            &json!({"status":"PASS_NONMUTATING_RETAINED_H8_OBSERVATION","height":l.height(),"manifest_sha256":hex::encode(Sha256::digest(&bytes)),"old_effective":transition.old.tag.effective_height,"target_effective":transition.target.tag.effective_height,"writers":observations}),
        );
        return;
    }
    if name == "member-application" {
        let writers = open(root, &g, 5);
        let expected = read(
            root.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("dpos-b03-f3/continuation-01/anchor-6.json"),
        );
        let mut heads = serde_json::Map::new();
        for (i, w) in writers.iter().enumerate() {
            let l = w.snapshot().unwrap();
            assert_eq!(l.height(), 6);
            assert_eq!(hex::encode(l.state_hash()), expected["state_hash_hex"]);
            assert_eq!(
                w.checkpoint_record(6).unwrap().unwrap().state_hash,
                l.state_hash()
            );
            assert!(!w.financial_handover_status().unwrap().ready);
            if i < 4 {
                let original = w
                    .financial_candidate_status(id(
                        &read(root.join("public.json"))["original_tx_hex"],
                    ))
                    .unwrap();
                assert!(
                    original.payment_known
                        && original.fact_known
                        && original.restriction_count == 2
                );
            }
            heads.insert(i.to_string(), json!({"height":6,"state_hash":hex::encode(l.state_hash()),"durable_sequence":w.status().unwrap().durable_sequence,"financial_ready":false}));
        }
        drop(writers);
        let public = read(root.join("public.json"));
        let nodes = read(root.join("network.json"));
        let mut args = vec!["--dpos-authority-continuity".to_string()];
        for (key, value) in [
            (
                "--genesis",
                root.join("v4/engine/config/genesis.json")
                    .display()
                    .to_string(),
            ),
            (
                "--genesis-sha256",
                hex::encode(Sha256::digest(
                    fs::read(root.join("engine-genesis.json")).unwrap(),
                )),
            ),
            (
                "--config-hash",
                public["config_hash_hex"].as_str().unwrap().to_string(),
            ),
            ("--native-helper", helper.display().to_string()),
            ("--profile", root.join("profile").display().to_string()),
            ("--store", config(root, 4).database.display().to_string()),
            ("--identity", config(root, 4).identity.display().to_string()),
            (
                "--listen",
                nodes["nodes"][4]["abci"].as_str().unwrap().to_string(),
            ),
            (
                "--engine-rpc",
                nodes["nodes"][4]["rpc"].as_str().unwrap().to_string(),
            ),
            (
                "--financial-admission",
                root.join("admission.public").display().to_string(),
            ),
            (
                "--reopen-native-history",
                history(root).display().to_string(),
            ),
        ] {
            args.push(key.into());
            args.push(value);
        }
        let options = crate::cli::NodeOptions::parse(args.into_iter()).unwrap();
        let (app, writer, _, _) = options.application().unwrap();
        use crate::NativeApplication;
        let info = app.info(crate::native_messages::RequestInfo::default());
        let query = app.query(crate::native_messages::RequestQuery {
            path: "/cec/state".into(),
            ..Default::default()
        });
        assert_eq!(info.last_block_height, 6);
        assert_eq!(query.code, 0);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            id(&expected["state_hash_hex"])
        );
        assert!(!writer.financial_handover_status().unwrap().ready);
        save(
            phase_output(root, "member-application.json"),
            &json!({"status":"PASS_NON_SERVING_MEMBER_APPLICATION","heads":heads,"no_listener":true,"no_native_start":true,"info_height":info.last_block_height,"query_code":query.code,"admission_sha256":hex::encode(Sha256::digest(fs::read(root.join("admission.public")).unwrap()))}),
        );
        return;
    }
    if name == "observer-preflight" {
        // Public genesis only. No writer/native store open or signing operation.
        assert!(followup_root(root));
        let staking = g.ledger().staking().unwrap();
        assert_eq!(
            staking.config().local_profile,
            cec_ledger::staking::authority_continuity_profile()
        );
        assert!(crate::observer::supported_native_staking(staking));
        assert_eq!(staking.authority_at(1).unwrap().len(), 4);
        save(
            root.parent()
                .unwrap()
                .join("observer-correction-check.json"),
            &json!({"status":"PASS_PUBLIC_GENESIS_OBSERVER_PROFILE_GATE","profile":hex::encode(staking.config().local_profile),"genesis_members":4,"native_services":false,"writer_open":false}),
        );
        return;
    }
    if name == "diagnose-refusal" {
        let ledger = g.ledger();
        let entry = fs::read(root.join("register.entry")).unwrap();
        let block = cec_ledger::BlockContext {
            height: 1,
            engine_hash: None,
            time: ledger.block_context().time.or_else(|| g.initial_time()),
        };
        let crypto = NativeCrypto::new();
        let single = ledger
            .validate_checkpoint_entry_with_context(&crypto, block, &entry)
            .map(|_| ());
        let batch = ledger.validate_operational_native_controls(&crypto, block, &[entry]);
        save(
            root.join("refusal-diagnosis.json"),
            &json!({
                "scope":"stopped original exact CheckTx input; no service/writer/signing/proof",
                "genesis_height":ledger.height(), "single":format!("{:?}",single),
                "ordered_proposal":format!("{:?}",batch),
                "seconds":block.time.map(|t|t.seconds),
            }),
        );
        return;
    }
    if name == "continue-registered" {
        assert!(std::env::var_os("CEC_B03_OUTPUT").is_some());
        assert!(root.parent().unwrap().join("native-use.json").is_file());
        assert!(!phase_output(root, "../native-use.json").exists());
        let prepared = read(root.join("prepared.json"));
        let public = read(root.join("public.json"));
        assert_eq!(prepared["profile"], public["profile"]);
        assert_eq!(
            public["profile"],
            hex::encode(cec_ledger::staking::authority_continuity_profile())
        );
        for stem in ["register", "enroll", "bond", "rotate", "original"] {
            assert_eq!(
                hex::encode(Sha256::digest(
                    fs::read(root.join(format!("{stem}.candidate"))).unwrap()
                )),
                prepared["candidate_sha256"][stem]
            );
        }
        let writers = open(root, &g, 4);
        let original = fs::read(root.join("original.candidate")).unwrap();
        let tx = Candidate::decode(&original).unwrap().identity().unwrap();
        let reserve_bytes = fs::read(root.join("original.reserve")).unwrap();
        let ledger = writers[0].snapshot().unwrap();
        let reserve =
            Certificate::decode(&reserve_bytes, &ledger.cec_roster_at(1).unwrap()).unwrap();
        assert_eq!(reserve.tx_id(), tx);
        assert_eq!(reserve.phase(), Phase::Reserve);
        reserve
            .verify(&ledger.context(), &ledger.cec_roster_at(1).unwrap())
            .unwrap();
        let registration = Candidate::decode(&fs::read(root.join("register.candidate")).unwrap())
            .unwrap()
            .identity()
            .unwrap();
        let expected = id(
            &read(root.join("first-committed-registration.json"))["application_states"]["0"]["state_hash"],
        );
        let mut heads = Vec::new();
        for (i, w) in writers.iter().enumerate() {
            let l = w.snapshot().unwrap();
            assert_eq!(l.height(), 1);
            assert_eq!(l.state_hash(), expected);
            assert_eq!(l.applied().get(&registration).unwrap().0, 1);
            assert_eq!(l.applied().len(), 1);
            assert!(!l.applied().contains_key(&tx));
            assert_eq!(l.collected_fees(), 0);
            assert_eq!(l.spends().len(), 0);
            assert_eq!(l.issued(), 200000004000000);
            let checkpoint = w.checkpoint_record(1).unwrap().unwrap();
            assert!(checkpoint.committed);
            assert_eq!(checkpoint.state_hash, l.state_hash());
            let status = w.financial_candidate_status(tx).unwrap();
            assert!(status.payment_known && status.fact_known);
            assert!(
                status.restriction_count > 0,
                "original reservation restrictions retained"
            );
            heads.push(json!({"index":i,"height":l.height(),"state_hash":hex::encode(l.state_hash()),"durable_sequence":w.status().unwrap().durable_sequence,"reserve_count":w.status().unwrap().reserve_count,"original_payment_known":status.payment_known,"original_fact_known":status.fact_known,"original_restrictions":status.restriction_count}));
        }
        // Opening replays intact private history; no new original reservation is requested.
        assert_eq!(
            fs::read(root.join("original.reserve")).unwrap(),
            reserve_bytes
        );
        let mut entries = Vec::new();
        for stem in ["enroll", "bond"] {
            let raw = fs::read(root.join(format!("{stem}.candidate"))).unwrap();
            let path = root.join(format!("{stem}.entry"));
            let entry = if path.exists() {
                let entry = fs::read(&path).unwrap();
                let mut frame = cec_core::wire::Reader::new(&entry, 64 * 1024 * 1024).unwrap();
                let receipt = Receipt::decode_selected(
                    frame.bytes(64 * 1024 * 1024).unwrap(),
                    &ledger.context(),
                    &ledger.cec_roster_at(2).unwrap(),
                    64 * 1024 * 1024,
                    ReceiptProfile::Nam,
                )
                .unwrap();
                frame.finish().unwrap();
                assert_eq!(receipt.payment, raw);
                entry
            } else {
                let entry = cert(&writers, &raw);
                put(&path, &entry);
                entry
            };
            save(
                phase_output(root, &format!("offline-duty-{stem}.json")),
                &json!({"candidate_sha256":hex::encode(Sha256::digest(&raw)),"entry_sha256":hex::encode(Sha256::digest(&entry)),"same_retained_candidate":true,"reserve_publish_retained":true}),
            );
            entries.push(entry);
        }
        let before = writers[0].status().unwrap().durable_sequence;
        let block = cec_ledger::BlockContext {
            height: 2,
            engine_hash: None,
            time: ledger.block_context().time,
        };
        let mut ordered = entries.clone();
        ordered.sort_by_key(|entry| {
            ledger
                .validate_checkpoint_entry_with_context(&NativeCrypto::new(), block, entry)
                .unwrap()
                .entry_id()
        });
        ledger
            .validate_operational_native_controls(&NativeCrypto::new(), block, &ordered)
            .unwrap();
        assert_eq!(writers[0].status().unwrap().durable_sequence, before);
        assert_eq!(
            writers[0].snapshot().unwrap().state_hash(),
            ledger.state_hash()
        );
        let mut writers = writers;
        handler_preflight(root, helper, Arc::new(writers.remove(0)), ordered);
        save(
            phase_output(root, "retained-readiness.json"),
            &json!({"status":"PASS_RETAINED_H1_READY","heads":heads,"registration_once":true,"original_reserve_unchanged":true,"ordered_enrollment_funding":"PASS_NONMUTATING","initial_S1_follow_on_authenticated":false,"entry_sha256":{"enroll":hex::encode(Sha256::digest(&entries[0])),"bond":hex::encode(Sha256::digest(&entries[1]))}}),
        );
        return;
    }
    if name == "preflight" || name == "preflight-resume" {
        if followup_root(root) {
            assert!(
                !root.parent().unwrap().join("native-use.json").exists(),
                "follow-up allowance is consumed"
            );
        }
        assert!(
            !root.join("native-deadline.json").exists(),
            "offline correction cannot renew a live window"
        );
        let writers = if name == "preflight-resume" {
            let writers = open(root, &g, 4);
            assert!(writers.iter().all(|w| w.snapshot().unwrap().height() == 0));
            assert!(root.join("original.reserve").exists());
            assert!(!root.join("register.entry").exists());
            writers
        } else {
            (0..4)
                .map(|i| {
                    DurableWriter::create_nam_with_limits(
                        config(root, i),
                        ProvisionedIdentity::open_unbound(&config(root, i).identity).unwrap(),
                        g.ledger().clone(),
                        limits(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let bytes = fs::read(root.join("original.candidate")).unwrap();
        let l = writers[0].snapshot().unwrap();
        let tx = Candidate::decode(&bytes).unwrap().identity().unwrap();
        let votes = writers
            .iter()
            .map(|w| vote(w.reserve(&bytes).unwrap()))
            .collect::<Vec<_>>();
        let rc = Certificate::collect(
            &l.context(),
            &l.cec_roster_at(1).unwrap(),
            Phase::Reserve,
            tx,
            &votes,
        )
        .unwrap();
        if name == "preflight-resume" {
            assert_eq!(
                fs::read(root.join("original.reserve")).unwrap(),
                rc.encode().unwrap()
            );
        } else {
            put(root.join("original.reserve"), &rc.encode().unwrap());
        }
        put(
            root.join("register.entry"),
            &cert(
                &writers,
                &fs::read(root.join("register.candidate")).unwrap(),
            ),
        );
        // Exercise the exact initial native CheckTx path before consuming a
        // service window; a signed receipt alone does not establish proposal admission.
        g.ledger()
            .validate_operational_native_controls(
                &NativeCrypto::new(),
                cec_ledger::BlockContext {
                    height: 1,
                    engine_hash: None,
                    time: g.ledger().block_context().time.or_else(|| g.initial_time()),
                },
                &[fs::read(root.join("register.entry")).unwrap()],
            )
            .unwrap();
        let count = votes.len();
        let f1 = followup_root(root);
        if f1 {
            let mut writers = writers;
            handler_preflight(
                root,
                helper,
                Arc::new(writers.remove(0)),
                vec![fs::read(root.join("register.entry")).unwrap()],
            );
        }
        let mut result = json!({"status":"PASS","epoch_blocks":5,"block_interval_ms":12000,"original_reserve_votes":count});
        if f1 {
            let handler = read(root.join("handler-preflight.json"));
            for key in [
                "handler_check_tx",
                "handler_prepare_proposal",
                "handler_process_proposal",
                "handler_state_unchanged",
                "handler_entry_sha256",
            ] {
                result[key] = handler[key].clone();
            }
        }
        save(root.join("preflight.json"), &result);
        return;
    }
    if name == "anchor-6" || name == "anchor-11" || name == "anchor-key" {
        let height = if name == "anchor-key" {
            read(phase_output(root, "anchor-request-key.json"))["height"]
                .as_u64()
                .unwrap()
        } else {
            read(phase_output(
                root,
                &format!(
                    "anchor-request-{}.json",
                    if name == "anchor-6" { 6 } else { 11 }
                ),
            ))["height"]
                .as_u64()
                .unwrap()
        };
        let replay = VerifiedReplay::replay_until(
            &g,
            helper,
            &root.join("engine-genesis.json"),
            &history(root),
            height,
            Instant::now() + Duration::from_secs(240),
        )
        .unwrap();
        if name == "anchor-key" {
            let schedule = read(phase_output(root, "key-schedule.json"));
            let rows = replay
                .ledger()
                .staking()
                .unwrap()
                .consensus_history(id(&read(root.join("public.json"))["pool_hex"]))
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].2, schedule["request_height"].as_u64().unwrap());
            assert_eq!(rows[0].3, schedule["selection"].as_u64().unwrap());
            assert_eq!(rows[0].4, schedule["E"].as_u64().unwrap());
            assert_eq!(height + 1, rows[0].4);
        }
        let source = if name == "anchor-6" { 3 } else { 4 };
        let projection =
            read(root.join(format!("v{source}/engine/config/cec-native-authority.json")));
        assert_eq!(projection["height"].as_u64().unwrap(), height);
        assert_eq!(
            projection["app_hash_hex"].as_str().unwrap(),
            hex::encode(replay.ledger().state_hash())
        );
        if std::env::var_os("CEC_B03_OUTPUT").is_some() {
            let writers = open(root, &g, if height == 6 { 4 } else { 5 });
            let original_tx = id(&read(root.join("public.json"))["original_tx_hex"]);
            let observations = writers.iter().enumerate().map(|(i, w)| {
                let sequence = w.status().unwrap().durable_sequence;
                let l = w.snapshot().unwrap();
                let checkpoint = w.checkpoint_record(height).unwrap().unwrap();
                assert!(checkpoint.committed);
                assert_eq!(checkpoint.state_hash, replay.ledger().state_hash());
                assert_eq!(l.height(), height);
                assert_eq!(l.state_hash(), replay.ledger().state_hash());
                let financial = w.financial_handover_status().unwrap();
                let candidate = w.financial_candidate_status(original_tx).unwrap();
                assert_eq!(w.status().unwrap().durable_sequence, sequence);
                json!({"index":i,"height":l.height(),"state_hash":hex::encode(l.state_hash()),"issued":l.issued().to_string(),"fees":l.collected_fees(),"spends":l.spends().len(),"original_applied":l.applied().contains_key(&original_tx),"financial_ready":financial.ready,"effective":format!("{:?}",financial.effective),"financial":format!("{:?}",financial.financial),"sealed":financial.sealed,"installed":financial.installed.map(hex::encode),"candidate_payment_known":candidate.payment_known,"candidate_fact_known":candidate.fact_known,"candidate_restrictions":candidate.restriction_count,"nonvoting":true,"durable_sequence":sequence})
            }).collect::<Vec<_>>();
            save(
                phase_output(root, &format!("stopped-anchored-writers-{height}.json")),
                &json!({"status":"PASS_NONVOTING_STOPPED_CHECKPOINT_AGREEMENT","writers":observations,"tip_post_state_follow_on_authenticated":false}),
            );
        }
        save(
            phase_output(root, &format!("anchor-{height}.json")),
            &json!({"status":"PASS_INDEPENDENT_PUBLIC_ANCHOR","height":height,"state_hash_hex":hex::encode(replay.ledger().state_hash())}),
        );
        return;
    }
    if name == "enroll" || name == "rotate" {
        let f5 = std::env::var("CEC_B03_TASK").as_deref() == Ok("B03-F5");
        if name == "rotate" && !f5 {
            phase(root, helper, "join-finish");
        }
        let writers = open(root, &g, if name == "enroll" { 4 } else { 5 });
        if f5 {
            assert_eq!(name, "rotate");
            assert_eq!(
                read(phase_output(root, "first-cut.json"))["status"],
                "PASS_EXACT_INSTALLED_CUT_RELEASED"
            );
            assert!(
                writers
                    .iter()
                    .all(|w| w.financial_handover_status().unwrap().ready)
            );
            let ledger = writers[0].snapshot().unwrap();
            assert_eq!(ledger.height(), 8);
            let public = read(root.join("public.json"));
            assert!(
                !ledger
                    .applied()
                    .contains_key(&id(&public["original_tx_hex"]))
            );
            let raw = fs::read(root.join("rotate.candidate")).unwrap();
            let path = root.join("rotate.entry");
            let entry = if path.exists() {
                fs::read(&path).unwrap()
            } else {
                let entry = cert(&writers, &raw);
                put(&path, &entry);
                entry
            };
            let mut frame = cec_core::wire::Reader::new(&entry, 64 * 1024 * 1024).unwrap();
            let receipt = Receipt::decode_selected(
                frame.bytes(64 * 1024 * 1024).unwrap(),
                &ledger.context(),
                &ledger.cec_roster_at(ledger.height() + 1).unwrap(),
                64 * 1024 * 1024,
                ReceiptProfile::Nam,
            )
            .unwrap();
            frame.finish().unwrap();
            assert_eq!(receipt.payment, raw);
            retain_bytes(phase_output(root, "rotation-certification.json"), &serde_json::to_vec(&json!({"status":"PASS_ORIGINAL_ROTATION_CERTIFIED","height":8,"candidate_sha256":hex::encode(Sha256::digest(&raw)),"entry_sha256":hex::encode(Sha256::digest(&entry)),"same_retained_candidate":true,"reserve_publish_verified":true,"first_cut_already_released":true,"original_fee7_unapplied":true})).unwrap());
            return;
        }
        for stem in if name == "enroll" {
            vec!["enroll", "bond"]
        } else {
            vec!["rotate"]
        } {
            put(
                root.join(format!("{stem}.entry")),
                &cert(
                    &writers,
                    &fs::read(root.join(format!("{stem}.candidate"))).unwrap(),
                ),
            );
        }
        return;
    }
    if name == "join-transfer" || name == "join-finish" || name == "key-transfer" {
        let mut writers = open(root, &g, if name == "join-transfer" { 4 } else { 5 });
        if name == "key-transfer" && later_cuts_enabled() {
            let expected = read(phase_output(root, "key-schedule.json"))["E"]
                .as_u64()
                .unwrap();
            let completed = complete_supported_cuts(&writers, Some(expected));
            save(
                phase_output(root, "intervening-cuts-key.json"),
                &json!({"completed":completed,"before_target":expected}),
            );
        }
        let l = writers[0].snapshot().unwrap();
        let transition = writers[0].handover_transition().unwrap();
        if name == "key-transfer" && later_cuts_enabled() {
            let schedule = read(phase_output(root, "key-schedule.json"));
            assert_eq!(
                transition.target.tag.effective_height,
                schedule["E"].as_u64().unwrap()
            );
        }
        let old = l
            .cec_roster_at(transition.old.tag.effective_height)
            .unwrap();
        let target = l
            .cec_roster_at(transition.target.tag.effective_height)
            .unwrap();
        let admission = if name == "join-transfer" {
            let checkpoints = (1..=l.height())
                .map(|h| writers[0].checkpoint_record(h).unwrap().unwrap())
                .collect();
            let enrollment =
                Candidate::decode(&fs::read(root.join("enroll.candidate")).unwrap()).unwrap();
            let Kind::DposAdmin { statement } = &enrollment.body.kind else {
                panic!("retained enrollment kind")
            };
            let ControlAction::FinancialEnroll { financial_key, .. } =
                ControlRequest::decode(statement).unwrap().action
            else {
                panic!("retained financial enrollment")
            };
            let a = if std::env::var_os("CEC_B03_OUTPUT").is_some() {
                let replay = g.ledger().replay_history_verifier(&history(root)).unwrap();
                EnrolledWriterAdmission::verify_with_history_verifier(
                    g.ledger().clone(),
                    checkpoints,
                    transition.clone(),
                    financial_key,
                    &replay,
                )
                .unwrap()
            } else {
                EnrolledWriterAdmission::verify(
                    g.ledger().clone(),
                    checkpoints,
                    transition.clone(),
                    financial_key,
                )
                .unwrap()
            };
            let encoded = a.encode_public().unwrap();
            let admission = root.join("admission.public");
            if admission.exists() {
                assert_eq!(fs::read(&admission).unwrap(), encoded);
            } else {
                assert!(
                    !config(root, 4).database.exists(),
                    "used writer missing admission"
                );
                put(&admission, &encoded);
            }
            let join = if config(root, 4).database.exists() {
                let replay = g.ledger().replay_history_verifier(&history(root)).unwrap();
                DurableWriter::open_nam_enrolled_with_history_verifier(
                    config(root, 4),
                    &a,
                    limits(),
                    &replay,
                )
                .unwrap()
            } else {
                let identity =
                    ProvisionedIdentity::open_unbound(&config(root, 4).identity).unwrap();
                assert_eq!(identity.public_key(), financial_key);
                DurableWriter::create_nam_enrolled(config(root, 4), identity, &a, limits()).unwrap()
            };
            writers.push(join);
            Some(a)
        } else if name == "join-finish" {
            let bytes = fs::read(root.join("admission.public")).unwrap();
            Some(if std::env::var_os("CEC_B03_OUTPUT").is_some() {
                let replay = g.ledger().replay_history_verifier(&history(root)).unwrap();
                EnrolledWriterAdmission::decode_public_with_history_verifier(
                    g.ledger().clone(),
                    &bytes,
                    &replay,
                )
                .unwrap()
            } else {
                EnrolledWriterAdmission::decode_public(g.ledger().clone(), &bytes).unwrap()
            })
        } else {
            None
        };
        let old_count = if name == "join-transfer" || name == "join-finish" {
            4
        } else {
            5
        };
        let capacity = Capacity::DposB03Local;
        let mut reports = writers[..old_count - 1]
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect::<Vec<_>>();
        assert!(Manifest::new_with_capacity(reports.clone(), &old, &target, capacity).is_err());
        assert!(
            writers
                .iter()
                .all(|w| !w.financial_handover_status().unwrap().ready)
        );
        let hashes = reports
            .iter()
            .map(|r| hex::encode(Sha256::digest(r.encode_with_capacity(capacity).unwrap())))
            .collect::<Vec<_>>();
        if name == "join-transfer" {
            for (i, report) in reports.iter().enumerate() {
                let raw = report.encode_with_capacity(capacity).unwrap();
                let path = phase_output(root, &format!("old-report-{i}.bin"));
                if path.exists() {
                    assert_eq!(fs::read(path).unwrap(), raw);
                } else {
                    put(path, &raw);
                }
            }
            assert_eq!(l.height(), 6);
            save(
                phase_output(root, "join-pending.json"),
                &json!({"status":"MISSING_OLD_REPORT_FINANCIALLY_CLOSED","height":l.height(),"old_effective":transition.old.tag.effective_height,"target_effective":transition.target.tag.effective_height,"report_hashes":hashes,"reports":3,"target_acks":0}),
            );
            return;
        }
        if name == "join-finish" {
            let before = read(phase_output(root, "join-pending.json"));
            assert_eq!(before["report_hashes"], json!(hashes));
            assert!(l.height() >= 8);
            assert_eq!(l.staking().unwrap().authority_at(7).unwrap().len(), 5);
            save(
                phase_output(root, "native-advanced-financial-closed.json"),
                &json!({"status":"PASS_NATIVE_ADVANCED_WITH_MISSING_OLD_REPORT","native_height":l.height(),"effective_members":5,"all_financial_writers_closed":true,"old_effective":transition.old.tag.effective_height,"target_effective":transition.target.tag.effective_height,"original_report_bytes_preserved":true}),
            );
        }
        reports.push(writers[old_count - 1].seal_financial(&transition).unwrap());
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        let mut acks = writers[..4]
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect::<Vec<_>>();
        let withheld = writers[4].install_financial(&manifest).unwrap();
        let incomplete = Completion {
            manifest: manifest.clone(),
            acks: acks.clone(),
        };
        assert!(
            incomplete
                .verify_with_capacity(&old, &target, capacity)
                .is_err()
        );
        assert!(writers[0].release_financial(&incomplete).is_err());
        if let Some(a) = admission {
            drop(writers.pop().unwrap());
            let join = if std::env::var_os("CEC_B03_OUTPUT").is_some() {
                let replay = g.ledger().replay_history_verifier(&history(root)).unwrap();
                DurableWriter::open_nam_enrolled_with_history_verifier(
                    config(root, 4),
                    &a,
                    limits(),
                    &replay,
                )
                .unwrap()
            } else {
                DurableWriter::open_nam_enrolled(config(root, 4), &a, limits()).unwrap()
            };
            assert_eq!(join.install_financial(&manifest).unwrap(), withheld);
            writers.push(join);
        }
        acks.push(withheld);
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&old, &target, capacity)
            .unwrap();
        for w in &writers {
            w.release_financial(&completion).unwrap();
        }
        save(
            phase_output(root, &format!("{name}.json")),
            &json!({"status":"PASS_GUARDED_TRANSFER","height":l.height(),"old_effective":transition.old.tag.effective_height,"target_effective":transition.target.tag.effective_height,"all_old_reports":old_count,"all_target_acks":5,"withheld_report_refused":true,"withheld_ack_refused":true,"same_join_pending_reopen":name=="join-finish"}),
        );
        return;
    }
    if name == "complete" {
        let writers = open(root, &g, 5);
        if later_cuts_enabled() {
            let completed = complete_supported_cuts(&writers, None);
            assert!(
                writers
                    .iter()
                    .all(|w| w.financial_handover_status().unwrap().ready)
            );
            save(
                phase_output(root, "intervening-cuts-original.json"),
                &json!({"completed":completed,"all_financial_ready":true}),
            );
        }
        let l = writers[0].snapshot().unwrap();
        let original = fs::read(root.join("original.candidate")).unwrap();
        let public = read(root.join("public.json"));
        assert_eq!(
            hex::encode(Sha256::digest(&original)),
            public["original_sha256"].as_str().unwrap()
        );
        let tx = Candidate::decode(&original).unwrap().identity().unwrap();
        let reserve = l.cec_roster_at(1).unwrap();
        let rc = Certificate::decode(&fs::read(root.join("original.reserve")).unwrap(), &reserve)
            .unwrap();
        let target = l.cec_roster_at(l.height() + 1).unwrap();
        let votes = writers
            .iter()
            .map(|w| {
                vote(
                    w.continue_financial(
                        Phase::Publish,
                        &original,
                        Some(&fs::read(root.join("original.reserve")).unwrap()),
                    )
                    .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let pc = Certificate::collect(&l.context(), &target, Phase::Publish, tx, &votes).unwrap();
        let raw = Receipt::encode_selected(&original, &rc, &pc, ReceiptProfile::Nam).unwrap();
        let mut entry = vec![];
        put_bytes(&mut entry, &raw).unwrap();
        put(root.join("original.entry"), &entry);
        save(
            phase_output(root, "completion.json"),
            &json!({"status":"PASS_ORIGINAL_CONTINUATION","height":l.height(),"tx_hex":hex::encode(tx),"fee":7}),
        );
        return;
    }
    if name == "replay" {
        let selection = read(phase_output(root, "selection.json"));
        let final_h = selection["final_height"].as_u64().unwrap();
        let deadline = Instant::now() + Duration::from_secs(240);
        let replay = VerifiedReplay::replay_until(
            &g,
            helper,
            &root.join("engine-genesis.json"),
            &history(root),
            final_h,
            deadline,
        )
        .unwrap();
        let follow = replay
            .verify_follow_on_until(
                &g,
                helper,
                &root.join("engine-genesis.json"),
                &history(root),
                deadline,
            )
            .unwrap();
        let l = replay.ledger();
        let p = read(root.join("public.json"));
        let tx = id(&p["original_tx_hex"]);
        assert!(l.applied().contains_key(&tx));
        assert_eq!(
            l.committed_payments()
                .iter()
                .filter(|x| *x.payment().tx_id() == tx)
                .count(),
            1
        );
        // Native finalization funds staking and consumes the same block's fee
        // holding atomically; this balance is not a cumulative fee counter.
        assert_eq!(l.collected_fees(), 0);
        let original =
            Candidate::decode(&fs::read(root.join("original.candidate")).unwrap()).unwrap();
        assert_eq!(original.body.fee, 7);
        assert_eq!(l.applied().get(&tx).unwrap().0, final_h);
        for nf in &original.body.nullifiers {
            assert_eq!(l.spends().get(&nf.bytes()), Some(&tx));
        }
        for output in &original.body.outputs {
            assert!(l.commitments().iter().any(|c| c == &output.bytes()));
        }
        assert_eq!(l.spends().len(), 2);
        let state = l.staking().unwrap();
        let row = state.candidate(id(&p["pool_hex"])).unwrap();
        assert_eq!(
            (
                row.origin.initial_commission,
                row.accepted_commission,
                row.accepted_maximum_commission
            ),
            (100_000, 100_000, 200_000)
        );
        assert_eq!(
            row.origin.consensus,
            id(&read(root.join("network.json"))["nodes"][4]["public_key_hex"])
        );
        assert_eq!(
            row.consensus,
            id(&read(root.join("network.json"))["nodes"][5]["public_key_hex"])
        );
        let initial = g.ledger().staking().unwrap().diagnostics();
        let now = state.diagnostics();
        assert_eq!(
            l.issued(),
            g.ledger().issued() + state.funded_subsidy_atoms()
        );
        assert_eq!(state.funded_fee_atoms(), 7);
        for height in 1..=final_h {
            assert_eq!(
                state.funding_record(height).unwrap().fee_atoms,
                if height == final_h { 7 } else { 0 },
                "the original fee must fund exactly its named inclusion block"
            );
        }
        let block = l.block_context().engine_hash.unwrap();
        let holding = l.fee_holding(&block).unwrap();
        assert_eq!((holding.height, holding.amount), (final_h, 0));
        assert_eq!(
            now.funded_deposits,
            u128::from(p["principal"].as_u64().unwrap()) * u128::from(dpos::Q)
        );
        assert_eq!(
            u128::from(now.backing.get())
                + u128::from(now.commission_reserve.get())
                + u128::from(state.locked_treasury().get())
                + u128::from(now.held_reserve.get())
                + u128::from(now.unbonded.get())
                + now.paid_native,
            u128::from(initial.backing.get())
                + u128::from(initial.commission_reserve.get())
                + now.funded_deposits
                + (state.funded_subsidy_atoms() + state.funded_fee_atoms()) * u128::from(dpos::Q)
        );
        assert_eq!(l.financial_mapping_at(final_h).unwrap().len(), 5);
        assert_eq!(
            l.staking()
                .unwrap()
                .consensus_history(id(&p["pool_hex"]))
                .unwrap()
                .len(),
            1
        );
        if followup_root(root) {
            // Stopped, nonvoting observation only: no reserve/publish/install/release.
            let writers = open(root, &g, 5);
            let observations = writers.iter().enumerate().map(|(i,w)| {
                let sequence = w.status().unwrap().durable_sequence;
                let checkpoint = w.checkpoint_record(final_h).unwrap().unwrap();
                assert!(checkpoint.committed);
                assert_eq!(checkpoint.state_hash, l.state_hash());
                let snapshot = w.snapshot().unwrap();
                let financial = w.financial_handover_status().unwrap();
                let candidate = w.financial_candidate_status(tx).unwrap();
                assert_eq!(w.status().unwrap().durable_sequence, sequence);
                json!({"index":i,"named_height":final_h,"named_state_hash":hex::encode(checkpoint.state_hash),
                    "actual_height":snapshot.height(),"actual_state_hash":hex::encode(snapshot.state_hash()),
                    "financial_ready":financial.ready,"effective":format!("{:?}",financial.effective),
                    "financial":format!("{:?}",financial.financial),"sealed":financial.sealed,
                    "installed":financial.installed.map(hex::encode),"candidate_payment_known":candidate.payment_known,
                    "candidate_fact_known":candidate.fact_known,"candidate_restrictions":candidate.restriction_count,
                    "nonvoting":true,"durable_sequence":sequence})
            }).collect::<Vec<_>>();
            save(
                phase_output(root, "stopped-writer-observation.json"),
                &json!({"status":"PASS_NONVOTING_NAMED_CHECKPOINT_AGREEMENT","writers":observations}),
            );
        }
        save(
            phase_output(root, "replay.json"),
            &json!({"status":"PASS_SIGNED_NAMED_FINAL_REPLAY","height":final_h,"follow_height":follow.height,"state_hash_hex":hex::encode(l.state_hash()),"issued":l.issued().to_string(),"fees":l.collected_fees(),"spends":l.spends().len(),"original_once":true,"bond_atoms":p["principal"],"funded_subsidy_atoms":state.funded_subsidy_atoms().to_string(),"funded_fee_atoms":state.funded_fee_atoms().to_string(),"funded_deposits_Q":now.funded_deposits.to_string(),"backing_Q":now.backing.get().to_string(),"held_reserve_Q":now.held_reserve.get().to_string(),"commission_reserve_Q":now.commission_reserve.get().to_string(),"commission_carry":now.commission_rate_carry,"treasury_Q":state.locked_treasury().get().to_string(),"unbonded_Q":now.unbonded.get().to_string(),"paid_native_Q":now.paid_native.to_string(),"conservation":"PASS"}),
        );
        return;
    }
    panic!("unsupported B03 phase");
}
#[test]
#[ignore = "one authorized fresh B03 native instance; explicit phase/root; never starts services"]
fn fixture_phase() {
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(root.canonicalize().unwrap(), root);
    let phase_name = std::env::var("CEC_B03_PHASE").unwrap();
    if phase_name == "init" {
        initialize(&root);
    } else {
        phase(
            &root,
            &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
            &phase_name,
        );
    }
}

#[test]
#[ignore = "one explicitly authorized independent B03-F1 case; no service spawn"]
fn followup_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f1/native-01")
            .canonicalize()
            .unwrap()
    );
    let name = std::env::var("CEC_B03_PHASE").unwrap();
    if name == "init" {
        initialize(&root);
    } else {
        phase(
            &root,
            &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
            &name,
        );
    }
}

#[test]
#[ignore = "one explicitly authorized independent B03-F2 case; no service spawn"]
fn followup_f2_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f2/native-01")
            .canonicalize()
            .unwrap()
    );
    let name = std::env::var("CEC_B03_PHASE").unwrap();
    if name == "init" {
        initialize(&root);
    } else {
        phase(
            &root,
            &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
            &name,
        );
    }
}

#[test]
#[ignore = "finite offline F1 source profile derivation"]
fn followup_profile() {
    println!(
        "B03_F1_PROFILE={}",
        hex::encode(cec_ledger::staking::authority_continuity_profile())
    );
}

#[test]
#[ignore = "bounded retained F2 continuation; no fresh initialization or services"]
fn retained_f3_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f2/native-01")
            .canonicalize()
            .unwrap()
    );
    let name = std::env::var("CEC_B03_PHASE").unwrap();
    assert!(
        [
            "continue-registered",
            "anchor-6",
            "join-transfer",
            "rotate",
            "anchor-11",
            "key-transfer",
            "complete",
            "replay"
        ]
        .contains(&name.as_str()),
        "no fresh or registration dispatch"
    );
    assert!(std::env::var_os("CEC_B03_OUTPUT").is_some());
    phase(
        &root,
        &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
        &name,
    );
}

#[test]
#[ignore = "retained F2 H6 member continuation; no fresh initialization or service spawn"]
fn retained_f4_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f2/native-01")
            .canonicalize()
            .unwrap()
    );
    assert_eq!(std::env::var("CEC_B03_TASK").as_deref(), Ok("B03-F4"));
    let name = std::env::var("CEC_B03_PHASE").unwrap();
    assert!(
        [
            "prepare-member",
            "member-application",
            "observe-stopped",
            "member-replay",
            "verify-routing",
            "anchor-key",
            "rotate",
            "key-transfer",
            "complete",
            "replay"
        ]
        .contains(&name.as_str()),
        "F4 cannot dispatch a completed phase"
    );
    phase_output(&root, "checked-root");
    phase(
        &root,
        &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
        if name == "prepare-member" {
            "join-transfer"
        } else {
            &name
        },
    );
}

#[test]
#[ignore = "retained F2 H8 installed-manifest continuation; never initializes custody or starts services"]
fn retained_f5_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f2/native-01")
            .canonicalize()
            .unwrap()
    );
    assert_eq!(std::env::var("CEC_B03_TASK").as_deref(), Ok("B03-F5"));
    let name = std::env::var("CEC_B03_PHASE").unwrap();
    assert!(
        [
            "prepare-installed-cut",
            "rotate",
            "rotation-application",
            "verify-routing",
            "anchor-key",
            "key-transfer",
            "complete",
            "replay",
        ]
        .contains(&name.as_str()),
        "F5 cannot repeat the completed member/funding prefix"
    );
    phase_output(&root, "checked-root");
    phase(
        &root,
        &PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap()),
        &name,
    );
}
