//! Genuine public-history boundary regression. The operator command is tested
//! separately against the same saved public inputs; no writer or signer exists.
use crate::{
    cli::{NamProfileFiles, NodeOptions},
    observer::VerifiedReplay,
    participation,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

#[test]
fn participation_cli_refuses_effects_and_currentness_before_io() {
    let base = [
        "--participation-history",
        "--genesis",
        "/absent/genesis",
        "--genesis-sha256",
        &"11".repeat(32),
        "--config-hash",
        &"22".repeat(32),
        "--native-helper",
        "/absent/helper",
        "--profile",
        "/absent/profile",
        "--blocks",
        "/absent/blocks",
        "--height",
        "14",
        "--trusted-header",
        "/absent/pin",
    ]
    .map(str::to_owned);
    assert!(NodeOptions::parse(base.clone().into_iter()).is_ok());
    for tail in [
        vec!["--create"],
        vec!["--replay"],
        vec!["--inspect"],
        vec!["--s07-client-observe"],
        vec!["--dpos-authority-continuity"],
        vec!["--store", "/absent/store"],
        vec!["--identity", "/absent/key"],
        vec!["--engine-rpc", "http://127.0.0.1:9"],
        vec!["--financial-admission", "/absent/admission"],
        vec!["--create-client-guard"],
        vec!["--current"],
    ] {
        let mut args = base.to_vec();
        args.extend(tail.iter().map(|v| (*v).to_owned()));
        assert!(NodeOptions::parse(args.into_iter()).is_err(), "{tail:?}");
    }
    for h in ["0", "4097", "18446744073709551615"] {
        let mut args = base.to_vec();
        args[14] = h.to_owned();
        assert!(NodeOptions::parse(args.into_iter()).is_err());
    }
    let mut missing = base.to_vec();
    missing.truncate(missing.len() - 2);
    assert!(NodeOptions::parse(missing.into_iter()).is_err());
}

#[test]
#[ignore = "explicit immutable public case and normal pinned participation helper"]
fn signed_public_replay_noninterference_and_sealed_projection() {
    use crate::client_trust::{ClientClock, SystemClock};
    let root = PathBuf::from(std::env::var_os("CEC_B09_PUBLIC").expect("public fixture"));
    let helper = PathBuf::from(std::env::var_os("CEC_B09_HELPER").expect("pinned helper"));
    let input: Value =
        serde_json::from_slice(&fs::read(root.join("trusted-header.json")).unwrap()).unwrap();
    let args = vec![
        "--participation-history".to_owned(),
        "--genesis".into(),
        root.join("engine-genesis.json").display().to_string(),
        "--genesis-sha256".into(),
        input["engine_genesis_sha256"].as_str().unwrap().into(),
        "--config-hash".into(),
        input["config_hash"].as_str().unwrap().into(),
        "--native-helper".into(),
        helper.display().to_string(),
        "--profile".into(),
        root.join("profile").display().to_string(),
        "--blocks".into(),
        root.join("blocks").display().to_string(),
        "--height".into(),
        "14".into(),
        "--trusted-header".into(),
        root.join("trusted-header.json").display().to_string(),
    ];
    let options = NodeOptions::parse(args.into_iter()).unwrap();
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let genesis = options.load_genesis(&profile).unwrap();
    assert!(options.load_writer(&genesis).is_err());
    assert!(options.application().is_err());
    let executable = genesis.native_executable().unwrap();
    assert!(executable.participation());
    assert!(!executable.operational_native());
    assert!(
        cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            executable.clone(),
            &root.join("engine-genesis.json"),
            "http://127.0.0.1:9",
            genesis.engine_sha256()
        )
        .is_err()
    );
    for mode in [
        "--inspect-finalized-block",
        "--verify-finalized-evidence",
        "--inspect-finalized-block=true",
        "--verify-finalized-evidence=true",
        "-inspect-finalized-block",
        "-verify-finalized-evidence",
        "-inspect-finalized-block=true",
        "-verify-finalized-evidence=false",
    ] {
        assert!(
            crate::native::NativeProcess::spawn_pinned(
                &executable,
                &[
                    std::ffi::OsStr::new("--verify-evidence"),
                    std::ffi::OsStr::new(mode)
                ],
                None,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    let ordinary = VerifiedReplay::replay_until(
        &genesis,
        &helper,
        &root.join("engine-genesis.json"),
        &root.join("blocks"),
        14,
        deadline,
    )
    .unwrap();
    let cut = VerifiedReplay::replay_participation_until(
        &genesis,
        &helper,
        &root.join("engine-genesis.json"),
        &root.join("blocks"),
        14,
        deadline,
    )
    .unwrap();
    let followed = cut
        .extend_until(
            &genesis,
            &helper,
            &root.join("engine-genesis.json"),
            &root.join("blocks"),
            15,
            deadline,
        )
        .unwrap();
    assert_eq!(ordinary.ledger().state_hash(), cut.ledger().state_hash());
    assert_eq!(
        ordinary.ledger().staking().unwrap().encode().unwrap(),
        cut.ledger().staking().unwrap().encode().unwrap()
    );
    assert_eq!(
        serde_json::to_value(ordinary.blocks()).unwrap(),
        serde_json::to_value(cut.blocks()).unwrap()
    );
    let ordinary_followed = ordinary
        .extend_until(
            &genesis,
            &helper,
            &root.join("engine-genesis.json"),
            &root.join("blocks"),
            15,
            deadline,
        )
        .unwrap();
    assert_eq!(
        ordinary_followed.ledger().state_hash(),
        followed.ledger().state_hash()
    );
    let before = cut.ledger().state_hash();
    let at = SystemClock.now().unwrap();
    let first = participation::project(&cut, &followed, at, [1; 32]).unwrap();
    // Projection has no filesystem dependency: even replacing/removing the
    // transport path cannot substitute bytes after native verification.
    let moved = root.join("blocks-sealed-control");
    fs::rename(root.join("blocks"), &moved).unwrap();
    let repeated = participation::project(&cut, &followed, at, [1; 32]);
    fs::rename(&moved, root.join("blocks")).unwrap();
    let repeated = repeated.unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&repeated).unwrap()
    );
    assert_eq!(cut.ledger().state_hash(), before);
    let before_facts = ordinary.canonical_participation();
    assert!(before_facts.is_none());
    assert!(participation::project(&ordinary, &ordinary_followed, at, [1; 32]).is_err());
    let result = json!({"status":"PASS", "scope":"genuine public replay; opt-in vs ordinary full CEC state equality and projection after transport rename", "cut_height":14,"successor_height":15,"state_hash":hex::encode(before)});
    fs::write(
        root.parent().unwrap().join("noninterference.json"),
        serde_json::to_vec_pretty(&result).unwrap(),
    )
    .unwrap();
}

#[path = "s07_fixture.rs"]
mod signed_fixture;

#[test]
#[ignore = "one fresh current-format signed-public trace; explicit primary root and test-only producer"]
fn create_signed_public_history() {
    use crate::{
        genesis::EngineAppState,
        nam_fixtures::{self as f, financial_handover},
        s07_native_tests::save,
    };
    use cec_core::{
        certificate::{Certificate, Receipt, ReceiptProfile, Vote},
        wire::{Phase, put_bytes},
    };
    use cec_crypto::NativeCrypto;
    use cec_ledger::{BlockContext, ConsensusTime, NativeBlockInput, NativePower};
    use cec_nam::{
        dpos::admin::{ControlAction, ControlRequest},
        note::FieldBytes,
        operation::{Candidate, Kind},
        proof::Artifacts,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        io::Read,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        sync::Arc,
    };
    fn random() -> [u8; 32] {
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
    fn powers(l: &cec_ledger::Ledger, h: u64) -> Vec<NativePower> {
        let mut v = l
            .staking()
            .unwrap()
            .authority_at(h)
            .unwrap()
            .iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        v.sort_by_key(|p| p.consensus);
        v
    }
    let area = PathBuf::from(std::env::var_os("CEC_B09_AREA").unwrap());
    assert!(area.is_absolute());
    let public = area.join("public");
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    fs::DirBuilder::new().mode(0o700).create(&public).unwrap();
    let native: [SigningKey; 4] = std::array::from_fn(|_| key());
    let financial: [SigningKey; 4] = std::array::from_fn(|_| key());
    let operators: [SigningKey; 4] = std::array::from_fn(|_| key());
    let successor = key();
    let finalizer = key();
    let mut bond = random();
    bond[30..].fill(0);
    bond[0] |= 1;
    let network = random();
    // Retain every fresh test identity before constructor POPs or native votes.
    save(
        area.join("fixture-keys.json"),
        &json!({"native":native.each_ref().map(|k|hex::encode(k.to_bytes())),"financial":financial.each_ref().map(|k|hex::encode(k.to_bytes())),"operators":operators.each_ref().map(|k|hex::encode(k.to_bytes())),"successor":hex::encode(successor.to_bytes()),"finalizer":hex::encode(finalizer.to_bytes()),"bond":hex::encode(bond),"network":hex::encode(network)}),
    );
    let fixture_keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: FieldBytes::new(bond).unwrap(),
        network,
    };
    let (mut fixture, _plan) = financial_handover::fixture_with_operational_entry_keys(
        &financial.each_ref().map(|k| k.verifying_key().to_bytes()),
        artifacts.clone(),
        &native,
        &fixture_keys,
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
    let crypto = NativeCrypto::new();
    let mut ledger = fixture.ledger(&crypto);
    let initial = ledger.clone();
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    let small = ledger
        .staking()
        .unwrap()
        .authority_at(1)
        .unwrap()
        .into_iter()
        .min_by_key(|p| p.power)
        .unwrap();
    let registration = &ledger
        .staking()
        .unwrap()
        .candidate(small.pool)
        .unwrap()
        .origin;
    let operator = operators
        .iter()
        .find(|k| k.verifying_key().to_bytes() == registration.operator)
        .unwrap();
    let worker = PathBuf::from(std::env::var_os("CEC_B09_FIXTURE_BIN").unwrap());
    let mut driver = signed_fixture::Driver::with_participation_timeout(
        &worker,
        &public,
        Duration::from_secs(480),
    );
    let init = driver.call(json!({"op":"init","chain_id":ledger.chain_id(),"app_state_hex":hex::encode(EngineAppState{network_descriptor:fixture.descriptor.clone(),nam_genesis:fixture.genesis_bytes.clone(),config_hash:ledger.context().config}.encode().unwrap()),"app_hash_hex":hex::encode(ledger.state_hash()),"validators":native.iter().map(|k|json!({"seed_hex":hex::encode(k.to_bytes()),"power":powers(&ledger,1).iter().find(|p|p.consensus==k.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>(),"successor_seed_hex":hex::encode(successor.to_bytes())}));
    let helper = PathBuf::from(std::env::var_os("CEC_B09_HELPER").unwrap());
    let genesis = crate::genesis::ApplicationGenesis::load_participation_history(
        &helper,
        &public.join("engine-genesis.json"),
        &public.join("blocks"),
        crate::s07_native_tests::id(&init["genesis_sha256"]),
        ledger.context().config,
        artifacts.clone(),
        &fixture.trust,
    )
    .unwrap();
    ledger = genesis.ledger().clone();
    let mut prior = powers(&ledger, 1);
    let mut final_hash = String::new();
    for height in 1..=15u64 {
        let mut entries = Vec::new();
        if height == 1 || height == 6 {
            let mut request = ControlRequest {
                context: ledger
                    .descriptor()
                    .retirement_context(ledger.staking().unwrap()),
                nam_context: ledger.descriptor().nam_context().identity(),
                pool: small.pool,
                request_id: random(),
                sequence: if height == 1 { 1 } else { 2 },
                action: if height == 1 {
                    ControlAction::RotateConsensus {
                        old_key: small.consensus,
                        new_key: successor.verifying_key().to_bytes(),
                        possession: [0; 64],
                    }
                } else {
                    ControlAction::Pause
                },
            };
            if height == 1 {
                let pop = successor
                    .sign(&request.possession_message().unwrap())
                    .to_bytes();
                if let ControlAction::RotateConsensus { possession, .. } = &mut request.action {
                    *possession = pop;
                }
            }
            let mut candidate = fixture
                .prover
                .funded(
                    ledger.descriptor().nam_context(),
                    Kind::DposAdmin {
                        statement: request.encode().unwrap(),
                    },
                    vec![],
                    &[],
                    0,
                    FieldBytes::new(ledger.root()).unwrap(),
                )
                .unwrap();
            candidate.signature = Some(
                operator
                    .sign(&candidate.authorization_message().unwrap())
                    .to_bytes(),
            );
            let payment = candidate.encode().unwrap();
            let tx = Candidate::decode(&payment).unwrap().identity().unwrap();
            let roster = ledger.cec_roster_at(height).unwrap();
            let cert = |phase| {
                let votes = financial
                    .iter()
                    .enumerate()
                    .filter_map(|(i, k)| {
                        let m = roster.statement(&ledger.context(), phase, tx);
                        Some(Vote {
                            phase,
                            tx,
                            signer: i as u32,
                            signature: k.sign(&m).to_bytes(),
                        })
                    })
                    .collect::<Vec<_>>();
                Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
            };
            let receipt = Receipt::encode_selected(
                &payment,
                &cert(Phase::Reserve),
                &cert(Phase::Publish),
                ReceiptProfile::Nam,
            )
            .unwrap();
            let mut framed = vec![];
            put_bytes(&mut framed, &receipt).unwrap();
            entries.push(framed);
        }
        let current = powers(&ledger, height);
        let next = powers(&ledger, height + 1);
        let rows = |v: &[NativePower]| {
            v.iter()
                .map(|p| json!({"consensus_key_hex":hex::encode(p.consensus),"power":p.power}))
                .collect::<Vec<_>>()
        };
        let mut request = json!({"op":"block","height":height,"header_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),"previous_validators":rows(&prior),"current_validators":rows(&current),"next_validators":rows(&next),"time_seconds":100+12*(height-1),"time_nanos":123,"evidence_case":"none"});
        if height == 2 || height == 3 {
            request["previous_slot"] = json!(if height == 2 { "NIL" } else { "ABSENT" });
            request["slot_consensus_hex"] = json!(hex::encode(small.consensus));
        }
        let answer = driver.call(request);
        final_hash = answer["block_hash_hex"].as_str().unwrap().into();
        let context = BlockContext {
            height,
            time: Some(ConsensusTime {
                seconds: (100 + 12 * (height - 1)) as i64,
                nanos: 123,
            }),
            engine_hash: Some(crate::s07_native_tests::id(&answer["block_hash_hex"])),
        };
        let native_input = NativeBlockInput {
            current: current.clone(),
            next,
            evidence_hash: crate::s07_native_tests::id(&answer["evidence_hash_hex"]),
            evidence: vec![],
        };
        let prepared = ledger
            .prepare_with_native_context(&crypto, context, &entries, &native_input)
            .unwrap();
        ledger.activate(&prepared).unwrap();
        prior = current;
    }
    driver.finish();
    let profile = public.join("profile");
    fs::DirBuilder::new().mode(0o700).create(&profile).unwrap();
    fs::write(
        profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    )
    .unwrap();
    fs::write(profile.join("nam-verifier.bin"), artifacts.verifier_bytes()).unwrap();
    fs::write(
        profile.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    )
    .unwrap();
    save(
        profile.join("initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
    );
    save(
        public.join("trusted-header.json"),
        &json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":initial.chain_id(),"engine_genesis_sha256":init["genesis_sha256"],"cec_genesis_hash":hex::encode(initial.genesis_hash()),"descriptor":hex::encode(fixture.trust.descriptor),"config_hash":hex::encode(initial.context().config),"local_profile":hex::encode(initial.staking().unwrap().config().local_profile),"header_height":15,"header_hash":final_hash}),
    );
    let replay = VerifiedReplay::replay_until(
        &genesis,
        &helper,
        &public.join("engine-genesis.json"),
        &public.join("blocks"),
        15,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    assert_eq!(ledger.state_hash(), replay.ledger().state_hash());
    fs::write(area.join("fresh-fixture-result.json"),serde_json::to_vec_pretty(&json!({"status":"PASS","scope":"fresh15-block signed-public offline history; no live chain or financial writer","profile":hex::encode(initial.staking().unwrap().config().local_profile),"epoch_blocks":5,"block_interval_ms":12000,"nil_duty":1,"canonical_absent_duty":2,"pool":hex::encode(small.pool),"old_key":hex::encode(small.consensus),"successor_key":hex::encode(successor.verifying_key().to_bytes()),"final_state_hash":hex::encode(ledger.state_hash())})).unwrap()).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o700)).unwrap();
}
