//! Isolated executable phases for the short actual Comet evidence lane.
//! Only this test target can start the closed-financial S07 application.
use crate::{
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    InitializationTrust,
    staking::{EvidenceCategory, EvidenceDisposition, ParticipationSlot, ParticipationWindow},
};
use cec_nam::proof::Artifacts;
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) fn read(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
pub(super) fn id(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
pub(super) fn save(path: impl AsRef<Path>, value: &Value) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(&mut file, value).unwrap();
    file.write_all(b"\n").unwrap();
    file.sync_all().unwrap();
}
// Existing S07/P2 component envelope, selected at every create/reopen. The
// general writer default remains16GiB; no production capacity is changed.
pub(super) fn limits() -> WriterResourceLimits {
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}

pub(super) fn config(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("v{index}/writer/db")),
        identity: root.join(format!("v{index}/writer/identity")),
    }
}
// Decode only the current engine's 64-byte Ed25519 credential representation.
// It is read locally from the fresh disposable fixture; it is never exported.
fn fresh_key(path: &Path) -> SigningKey {
    let mut value = read(path);
    let encoded = value["priv_key"]["value"].as_str().unwrap();
    assert_eq!(encoded.len(), 88);
    assert!(encoded.ends_with("=="));
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(64);
    let mut word = 0u32;
    let mut bits = 0;
    for c in encoded.bytes().take(86) {
        let n = alphabet.iter().position(|v| *v == c).unwrap() as u32;
        word = (word << 6) | n;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((word >> bits) as u8);
        }
    }
    assert_eq!(out.len(), 64);
    assert_eq!(word & 15, 0);
    let key = SigningKey::from_bytes(&out[..32].try_into().unwrap());
    assert_eq!(&out[32..], key.verifying_key().as_bytes());
    out.fill(0);
    value["priv_key"]["value"] = Value::Null;
    key
}
pub(super) fn initialize(root: &Path) -> (cec_nam::genesis_partition::Plan, [u8; 32]) {
    let (plan, registration_context, _) = initialize_fixture(root, None);
    (plan, registration_context)
}

pub(super) fn initialize_fixture(
    root: &Path,
    operational: Option<&financial_handover::OperationalEntryFixtureKeys<'_>>,
) -> (
    cec_nam::genesis_partition::Plan,
    [u8; 32],
    cec_nam::dpos::admin::Context,
) {
    assert!(!root.join("public.json").exists());
    let public: [_; 4] = std::array::from_fn(|i| {
        fs::create_dir(root.join(format!("v{i}/writer"))).unwrap();
        ProvisionedIdentity::provision(&config(root, i).identity)
            .unwrap()
            .public_key()
    });
    let keys: [SigningKey; 4] = std::array::from_fn(|i| {
        fresh_key(&root.join(format!("v{i}/engine/config/priv_validator_key.json")))
    });
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (mut fixture, plan) = if let Some(operational) = operational {
        financial_handover::fixture_with_operational_entry_keys(
            &public,
            artifacts,
            &keys,
            operational,
        )
    } else {
        financial_handover::fixture_with_native_keys_and_plan(&public, artifacts, &keys)
    };
    let registration_context = plan
        .registration_context(
            fixture.genesis.allocations(),
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    let (schema, profile, public_schema) = if operational.is_some() {
        (
            "cec-network-dpos-s08-operational-entry-local-v1",
            cec_ledger::staking::operational_entry_profile(),
            "cec-s08-operational-entry-native-public-v1",
        )
    } else {
        (
            "cec-network-dpos-s07-core-v1",
            cec_ledger::staking::s07_profile(),
            "cec-s07-p3-native-public-v1",
        )
    };
    descriptor["schema_version"] = json!(schema);
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let ledger = fixture.ledger(&NativeCrypto::new());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!ledger.descriptor().network_admission_allowed());
    let powers = ledger.staking().unwrap().authority_at(1).unwrap();
    let offender = powers
        .iter()
        .min_by_key(|p| (p.power, p.consensus))
        .unwrap();
    assert!(offender.power * 3 < powers.iter().map(|p| p.power).sum::<u64>());
    let app = EngineAppState {
        network_descriptor: fixture.descriptor,
        nam_genesis: fixture.genesis_bytes,
        config_hash: ledger.context().config,
    };
    save(
        root.join("public.json"),
        &json!({"schema":public_schema,"chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),"app_hash_hex":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),"trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},"powers":powers.iter().map(|p|json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>(),"offender_pool_hex":hex::encode(offender.pool),"offender_consensus_hex":hex::encode(offender.consensus)}),
    );
    (
        plan,
        registration_context,
        ledger
            .descriptor()
            .retirement_context(ledger.staking().unwrap()),
    )
}
pub(super) fn trust(public: &Value) -> InitializationTrust {
    let t = &public["trust"];
    InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&t["artifact"]),
            proof: id(&t["proof"]),
            policy: id(&t["policy"]),
        },
        descriptor: id(&t["descriptor"]),
    }
}
pub(super) fn load(
    root: &Path,
    helper: &Path,
    live: Option<&str>,
    history: &Path,
) -> ApplicationGenesis {
    let public = read(root.join("public.json"));
    let sha = Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    match live {
        Some(rpc) => ApplicationGenesis::load_s07_native_for_test(
            helper,
            &root.join("engine-genesis.json"),
            rpc,
            sha,
            id(&public["config_hash_hex"]),
            artifacts,
            &trust(&public),
        ),
        None => ApplicationGenesis::load_s07_component(
            helper,
            &root.join("engine-genesis.json"),
            history,
            sha,
            id(&public["config_hash_hex"]),
            artifacts,
            &trust(&public),
        ),
    }
    .unwrap()
}
fn serve(root: &Path, helper: &Path) {
    let index = std::env::var("CEC_S07_NODE")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(index < 4);
    let network = read(root.join("network.json"));
    let node = &network["nodes"][index];
    let rpc = node["rpc"].as_str().unwrap();
    let genesis = Arc::new(load(root, helper, Some(rpc), root));
    let identity = ProvisionedIdentity::open_unbound(&config(root, index).identity).unwrap();
    let writer = Arc::new(
        DurableWriter::create_nam_with_limits(
            config(root, index),
            identity,
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap(),
    );
    let maximum = genesis.transport_frame_bytes();
    let app = CecApplication::s07_evidence_only_for_test(
        writer,
        genesis,
        &root.join("engine-genesis.json"),
        rpc,
    )
    .unwrap();
    crate::transport::serve_loopback_with_limits(
        node["abci"].as_str().unwrap().parse().unwrap(),
        app,
        crate::transport::TransportLimits {
            max_frame_bytes: maximum,
            ..Default::default()
        },
    )
    .unwrap();
}
fn replay(root: &Path, helper: &Path) {
    let public = read(root.join("public.json"));
    let selection = read(root.join("cut.json"));
    let submission = read(root.join("evidence-submission.json"));
    assert_eq!(
        submission["offender_consensus_hex"],
        public["offender_consensus_hex"]
    );
    assert_eq!(submission["offense_height"], json!(1));
    let f = selection["F"].as_u64().unwrap();
    let h = selection["H"].as_u64().unwrap();
    assert!(h >= 2 && f >= h + 4 && f < 64);
    let pool = id(&public["offender_pool_hex"]);
    let key = id(&public["offender_consensus_hex"]);
    let mut common = None;
    for index in 0..4 {
        let history = root.join(format!("history/v{index}"));
        let genesis = load(root, helper, None, &history);
        let deadline = Instant::now() + Duration::from_secs(600);
        let replay = VerifiedReplay::replay_until(
            &genesis,
            helper,
            &root.join("engine-genesis.json"),
            &history,
            f,
            deadline,
        )
        .unwrap();
        let follow = replay
            .verify_follow_on_until(
                &genesis,
                helper,
                &root.join("engine-genesis.json"),
                &history,
                deadline,
            )
            .unwrap();
        assert_eq!(follow.height, f + 1);
        let ledger = replay.ledger();
        let s = ledger.staking().unwrap();
        let initial = genesis.ledger().staking().unwrap();
        assert_eq!(s.serious_events().len(), 1);
        let event = s.serious_event(pool).unwrap();
        assert_eq!(event.finalized_height, h);
        assert_eq!(event.historical_consensus, key);
        assert_eq!(event.evidence, id(&submission["evidence_hash_hex"]));
        assert_eq!(
            event.reference_height,
            submission["offense_height"].as_u64().unwrap()
        );
        let included = s.finalized_native_input(h).unwrap();
        assert_eq!(included.evidence.len(), 1);
        assert_eq!(included.evidence[0].identity, event.evidence);
        assert_eq!(included.evidence[0].offense_height, event.reference_height);
        assert!(s.is_tombstoned(pool) && s.consensus_key_tombstoned(key));
        assert_eq!(s.evidence_verdicts().len(), 1);
        let verdict = &s.evidence_verdicts()[0].verdict;
        assert_eq!(verdict.identity, event.evidence);
        assert_eq!(verdict.offenders.len(), 1);
        assert_eq!(verdict.offenders[0].consensus, key);
        assert_eq!(verdict.category, Some(EvidenceCategory::DuplicateVote));
        assert_eq!(verdict.disposition, EvidenceDisposition::VerifiedTimely);
        let assessment = s.monetary_assessment(pool).unwrap();
        assert!(assessment.collected.get() > 0);
        assert_eq!(assessment.collected, s.locked_treasury());
        assert_eq!(
            s.penalty_outflows()
                .values()
                .map(|v| v.get() as u128)
                .sum::<u128>(),
            s.locked_treasury().get() as u128
        );
        assert_eq!(
            ledger.issued(),
            genesis.ledger().issued() + s.funded_subsidy_atoms()
        );
        assert_eq!(ledger.collected_fees(), 0);
        assert_eq!(ledger.tree_size(), genesis.ledger().tree_size());
        assert_eq!(ledger.spends(), genesis.ledger().spends());
        let base = initial.diagnostics();
        let now = s.diagnostics();
        assert_eq!(base.held_reserve, now.held_reserve);
        assert_eq!(base.paid_native, now.paid_native);
        assert_eq!(
            base.backing.get() as u128
                + base.commission_reserve.get() as u128
                + base.held_reserve.get() as u128
                + base.paid_native
                + s.funded_subsidy_atoms() * 4096,
            now.backing.get() as u128
                + now.commission_reserve.get() as u128
                + now.held_reserve.get() as u128
                + now.paid_native
                + s.locked_treasury().get() as u128
        );
        let mut rows = Vec::new();
        for height in 1..=f {
            let native = s.finalized_native_input(height).unwrap();
            let record = s.funding_record(height).unwrap();
            let effective = s.historical(height).unwrap();
            assert_eq!(effective.iter().any(|p| p.consensus == key), height < h + 2);
            if height >= h + 2 {
                assert_eq!(effective.len(), 3);
                assert!(!record.allocations.contains_key(&pool));
            }
            let total = effective.iter().map(|p| p.power as u128).sum::<u128>();
            let mut expected = effective
                .iter()
                .map(|p| {
                    (
                        p.pool,
                        record.reward_atoms as u128 * p.power as u128 / total,
                        record.reward_atoms as u128 * p.power as u128 % total,
                    )
                })
                .collect::<Vec<_>>();
            let rest = record.reward_atoms as u128 - expected.iter().map(|p| p.1).sum::<u128>();
            expected.sort_by_key(|p| (std::cmp::Reverse(p.2), p.0));
            for item in expected.iter_mut().take(rest as usize) {
                item.1 += 1;
            }
            for (pool, amount, _) in expected {
                assert_eq!(record.allocations[&pool].allocation_atoms as u128, amount);
            }
            assert_eq!(native.current.len(), effective.len());
            assert_eq!(native.next.iter().any(|p| p.consensus == key), height <= h);
            assert_eq!(native.evidence.len(), usize::from(height == h));
            rows.push(json!({"height":height,"effective":effective.iter().map(|p|json!({"key":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>(),"next":native.next.iter().map(|p|json!({"key":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>(),"reward_atoms":record.reward_atoms,"allocations":record.allocations.iter().map(|(pool,a)|json!({"pool":hex::encode(pool),"atoms":a.allocation_atoms})).collect::<Vec<_>>() }));
        }
        // The complete replay and its signed F+1 already authenticated every
        // canonical signature and each original duty/validator export below.
        let mut participation = Vec::new();
        for original in public["powers"].as_array().unwrap() {
            let consensus = id(&original["consensus_hex"]);
            let address = hex::encode_upper(&Sha256::digest(consensus)[..20]);
            let mut window = ParticipationWindow::default();
            window.observe(1, None).unwrap();
            for header_height in 2..=f + 1 {
                let block = read(history.join(format!("block-{header_height}.json")));
                let block = block.get("result").unwrap_or(&block);
                let vals = read(history.join(format!("validators-{}.json", header_height - 1)));
                let vals = vals.get("result").unwrap_or(&vals);
                let index = vals["validators"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|v| v["address"] == address);
                let duty = s
                    .historical(header_height - 1)
                    .unwrap()
                    .iter()
                    .any(|p| p.consensus == consensus);
                assert_eq!(duty, index.is_some());
                let slot = index.map(|i| {
                    let signature = &block["block"]["last_commit"]["signatures"][i];
                    let flag = signature["block_id_flag"].as_u64().unwrap();
                    if flag != 1 {
                        assert_eq!(signature["validator_address"], address);
                    }
                    match flag {
                        1 => ParticipationSlot::Absent,
                        2 => ParticipationSlot::Commit,
                        3 => ParticipationSlot::Nil,
                        _ => panic!("canonical slot flag"),
                    }
                });
                window.observe(header_height, slot).unwrap();
            }
            assert_eq!(window.meets_observed_participation(), None);
            let (commit, nil, absent) = window.counts();
            participation.push(json!({"consensus_hex":hex::encode(consensus),"commit":commit,"nil":nil,"absent":absent,"meets_observed_participation":Value::Null,"authority":"OBSERVATION_ONLY_NO_JAIL"}));
        }
        save(
            root.join(format!("participation-v{index}.json")),
            &json!(participation),
        );
        // Open the original identity/guard/database after every service exited.
        // Normal recovery preserves any original pending Stage and its hashes.
        let writer = DurableWriter::open_nam_with_limits(
            config(root, index),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        let stopped = writer.snapshot().unwrap();
        let head = writer.committed_head().unwrap();
        assert_eq!(stopped.height(), head.height);
        assert_eq!(stopped.state_hash(), head.state_hash);
        assert!(head.height >= f);
        let cut = writer.checkpoint_record(f).unwrap().unwrap();
        assert!(cut.committed);
        assert_eq!(cut.state_hash, ledger.state_hash());
        let trailing = writer.checkpoint_record(head.height + 1).unwrap();
        save(
            root.join(format!("stopped-writer-v{index}.json")),
            &json!({"status":"ORIGINAL_GUARDED_STORE_OPENED","actual_committed_height":head.height,"actual_state_hash_hex":hex::encode(head.state_hash),"selected_F":f,"selected_F_state_hash_hex":hex::encode(cut.state_hash),"trailing_stage":trailing.map(|r|json!({"height":r.height,"committed":r.committed,"input_hash_hex":hex::encode(r.input_hash),"state_hash_hex":hex::encode(r.state_hash)}))}),
        );
        drop(writer);
        let hash = ledger.state_hash();
        if let Some(prior) = common {
            assert_eq!(hash, prior);
        } else {
            common = Some(hash);
        }
        save(
            root.join(format!("replay-v{index}.json")),
            &json!({"status":"PASS","F":f,"F_plus_one":follow.height,"H":h,"state_hash_hex":hex::encode(hash),"treasury_quanta":s.locked_treasury().get().to_string(),"nominal_quanta":assessment.nominal.get().to_string(),"collected_quanta":assessment.collected.get().to_string(),"debt_quanta":assessment.debt.get().to_string(),"rows":rows}),
        );
    }
}
#[test]
#[ignore = "explicit frozen-artifact native S07-P3 phases only"]
fn s07_native_phase() {
    let root = PathBuf::from(std::env::var("CEC_S07_NATIVE_ROOT").expect("fresh isolated root"));
    assert_eq!(root.canonicalize().unwrap(), root);
    let phase = std::env::var("CEC_S07_NATIVE_PHASE").unwrap();
    if phase == "init" {
        initialize(&root);
        return;
    }
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap());
    match phase.as_str() {
        "serve" => serve(&root, &helper),
        "replay" => replay(&root, &helper),
        _ => panic!("unknown phase"),
    }
}
