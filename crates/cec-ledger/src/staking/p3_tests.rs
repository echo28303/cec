//! Fixed-member admission tests reuse the genuine authenticated partition fixture.
use super::*;
use cec_core::pndr_s28_capacity::{
    DposI5Local, DposP3Local, DposP5Local, DposP6Local, DposP9Local,
};
use serde_json::{Value, json};

fn fixture_p3() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| build_fixture_count(100_000, false, 4))
}
fn descriptor_value(f: &Fixture) -> Value {
    let roster = f.state.genesis.partition().pools().iter().enumerate().map(|(i, p)| {
        json!({
            "cec_public_key_hex": hex::encode(SigningKey::from_bytes(&[100+i as u8;32]).verifying_key().to_bytes()),
            "comet_public_key_hex": hex::encode(p.registration.consensus),
            "transport_peer_id": libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()
        })
    }).collect::<Vec<_>>();
    let c = f.state.config;
    json!({"schema_version":"cec-network-dpos-s05-p3-local-v1",
        "genesis_artifact":hex::encode(f.trust.artifact),"profile_id":hex::encode(f.trust.proof),"roster":roster,
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":2*1024*1024,"max_checkpoint_bytes":8*1024*1024,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":resource_policy().max_public_bytes,"max_work":resource_policy().max_work.to_string()},
        "staking":{"initial_height":c.initial_height,"protocol_minimum":c.protocol_minimum,"trust_seconds":c.trust_seconds,"evidence_seconds":c.evidence_seconds,"unbonding_seconds":c.unbonding_seconds,"local_profile_hex":hex::encode(DposP3Local::identity())}})
}
fn ledger_p3() -> crate::Ledger {
    let f = fixture_p3();
    let bytes = cec_core::cj::encode(&descriptor_value(f)).unwrap();
    crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap()
}
fn block_context() -> crate::BlockContext {
    crate::BlockContext {
        height: 1,
        engine_hash: Some([71; 32]),
        time: Some(crate::ConsensusTime {
            seconds: 100,
            nanos: 333,
        }),
    }
}
#[test]
fn p3_profile_is_distinct_and_requires_all_four_members() {
    assert_ne!(DposP3Local::identity(), DposI5Local::identity());
    assert_ne!(DposP3Local::identity(), commission_core_profile());
    let f = fixture_p3();
    let original = descriptor_value(f);
    let parse = |v: &Value| {
        let bytes = cec_core::cj::encode(v).unwrap();
        crate::NetworkDescriptor::parse_nam(
            &bytes,
            &f.state.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&bytes),
        )
    };
    assert!(parse(&original).unwrap().dpos_reward_only());
    for identity in [
        DposI5Local::identity(),
        commission_core_profile(),
        financial_handover_core_profile(),
    ] {
        let mut wrong = original.clone();
        wrong["staking"]["local_profile_hex"] = json!(hex::encode(identity));
        assert!(parse(&wrong).is_err());
    }
    let mut wrong = original.clone();
    wrong["roster"].as_array_mut().unwrap().pop();
    assert!(parse(&wrong).is_err());
    let mut wrong = original.clone();
    wrong["roster"][3] = original["roster"][0].clone();
    assert!(parse(&wrong).is_err());
    let mut wrong = original;
    wrong["roster"][3]["comet_public_key_hex"] = json!(hex::encode([99; 32]));
    assert!(parse(&wrong).is_err());
}

#[test]
fn p4_core_profile_is_bound_and_cannot_authorize_a_live_network() {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p4-core-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(financial_handover_core_profile()));
    let bytes = cec_core::cj::encode(&value).unwrap();
    let mut ledger = crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap();
    assert!(ledger.descriptor().financial_handover_enabled());
    assert!(!ledger.descriptor().dpos_reward_only());
    assert!(!ledger.descriptor().network_admission_allowed());
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        // Refuse the profile before parsing any user-supplied permit.
        assert!(ledger.authorize_dpos_p3_local(&[], [1; 32]).is_err());
        assert!(ledger.authorize_dpos_i5_local(&[], [1; 32]).is_err());
        assert!(ledger.authorize_pndr_local(&[], [1; 32]).is_err());
    }
    value["staking"]["local_profile_hex"] = json!(hex::encode(commission_core_profile()));
    let wrong = cec_core::cj::encode(&value).unwrap();
    assert!(
        crate::NetworkDescriptor::parse_nam(
            &wrong,
            &f.state.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&wrong),
        )
        .is_err()
    );
}
#[test]
fn p3_empty_native_reward_and_raw_financial_refusal() {
    let mut ledger = ledger_p3();
    let crypto = crate::NativeCrypto::new();
    let before = ledger.state_hash();
    // Malformed candidate bytes produce the profile refusal before even decoding
    // framing/proofs or asking the state view for monetary data.
    let raw = [0xff];
    assert!(matches!(
        ledger.descriptor().payment_id(&raw),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.validate_retained_payment(&crypto, &raw),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.validate_entry(&crypto, &raw),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    let entries = vec![raw.to_vec()];
    assert!(matches!(
        ledger.prepare_with_context(&crypto, block_context(), &entries),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    {
        let mut view = crate::state_view::MemoryView { ledger: &ledger };
        let mut evaluator =
            crate::state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context())
                .with_block_context(block_context());
        assert!(matches!(
            evaluator.evaluate(&crypto, 1, &entries),
            Err(crate::LedgerError::UnsupportedKind)
        ));
        assert!(matches!(
            evaluator.validate_checkpoint_entry(&crypto, &raw),
            Err(crate::LedgerError::UnsupportedKind)
        ));
    }
    assert_eq!(ledger.state_hash(), before);
    let issued = ledger.issued();
    let tree = ledger.tree_size();
    let state = ledger.staking().unwrap();
    let native = crate::NativeBlockInput {
        current: scheduler::native_powers(state.authority_at(1).unwrap()),
        next: scheduler::native_powers(state.authority_at(2).unwrap()),
        evidence_hash: [72; 32],
        evidence: vec![],
    };
    let mut wrong = native.clone();
    wrong.next[3].power += 1;
    assert!(
        ledger
            .prepare_with_native_context(&crypto, block_context(), &[], &wrong)
            .is_err()
    );
    let prepared = ledger
        .prepare_with_native_context(&crypto, block_context(), &[], &native)
        .unwrap();
    ledger.activate(&prepared).unwrap();
    assert_eq!(ledger.issued(), issued + 4_000_000);
    assert_eq!(ledger.tree_size(), tree);
    assert_eq!(ledger.fees(), 0);
    let state = ledger.staking().unwrap();
    assert_eq!(state.current().len(), 4);
    assert_eq!(state.funded_subsidy_atoms(), 4_000_000);
    let funding = state.funding_record(1).unwrap();
    assert_eq!(funding.reward_atoms, 4_000_000);
    assert_eq!(funding.fee_atoms, 0);
    assert_eq!(funding.allocations.len(), 4);
    assert_eq!(
        funding
            .allocations
            .values()
            .map(|p| p.allocation_atoms)
            .sum::<u64>(),
        4_000_000
    );
    assert!(state.funding_record(2).is_err());
    let mut altered = state.clone();
    altered.current[3].consensus = [99; 32];
    assert!(altered.validate().is_err());
    let mut altered = state.clone();
    altered.current[3].power = 0;
    assert!(altered.validate().is_err());
    for p in state.current() {
        assert!(
            state
                .commission_credit(p.pool, CommissionKind::Shares)
                .is_err()
        );
        assert!(
            state
                .commission_credit(p.pool, CommissionKind::Reserve)
                .is_err()
        );
    }
    assert!(
        State::decode(
            &state.genesis,
            &fixture_p3().trust,
            state.config(),
            &state.encode().unwrap()
        )
        .is_ok()
    );
}

#[cfg(feature = "pndr-local-network-candidate")]
fn manifest(ledger: &crate::Ledger) -> Value {
    let descriptor = ledger.descriptor();
    let nodes = descriptor.members().iter().enumerate().map(|(i,m)| {
        let p = descriptor.nam_genesis().partition().pools().iter().find(|p| p.registration.consensus==m.comet_public_key).unwrap();
        let port=40000+i*5;
        json!({"cec_public_key_hex":hex::encode(m.cec_public_key),"comet_public_key_hex":hex::encode(m.comet_public_key),"transport_peer_id":m.transport_peer_id.to_string(),"pool_id_hex":hex::encode(p.registration.pool),"operator_public_key_hex":hex::encode(p.registration.operator),"initial_power":u64::try_from(p.power).unwrap(),
            "engine_node_id":format!("{:040x}",i+1),"api_address":format!("127.0.0.1:{port}"),"abci_address":format!("127.0.0.1:{}",port+1),"engine_rpc":format!("127.0.0.1:{}",port+2),"engine_p2p_address":format!("127.0.0.1:{}",port+3),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",port+4),"engine_config_path":format!("/public-test/p3-{i}.toml"),"engine_config_sha256_hex":hex::encode([4;32])})
    }).collect::<Vec<_>>();
    json!({"schema_version":"cec-dpos-s05-p3-local-network-authorization-v1","local_profile_hex":hex::encode(DposP3Local::identity()),"run_id":"11".repeat(16),"network_id_hex":hex::encode(descriptor.network_id()),"config_hash_hex":hex::encode(ledger.context().config),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),"engine_genesis_sha256_hex":hex::encode([3;32]),"proof_profile_id_hex":hex::encode(descriptor.profile_id()),"genesis_artifact_hex":hex::encode(descriptor.nam_genesis().artifact_identity()),"resource_policy_id_hex":hex::encode(descriptor.nam_context().policy),"descriptor_id_hex":hex::encode(crate::descriptor_digest(descriptor.bytes())),"nodes":nodes})
}
#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p3_separate_permit_binds_nonfirst_candidate_and_all_pins() {
    let mut ledger = ledger_p3();
    assert!(!ledger.descriptor().network_admission_allowed());
    let original = manifest(&ledger);
    for field in [
        "local_profile_hex",
        "network_id_hex",
        "config_hash_hex",
        "genesis_hash_hex",
        "engine_genesis_sha256_hex",
        "proof_profile_id_hex",
        "genesis_artifact_hex",
        "resource_policy_id_hex",
        "descriptor_id_hex",
    ] {
        let mut wrong = original.clone();
        wrong[field] = json!(hex::encode([0; 32]));
        assert!(
            ledger
                .clone()
                .authorize_dpos_p3_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{field}"
        );
    }
    for field in [
        "pool_id_hex",
        "operator_public_key_hex",
        "comet_public_key_hex",
        "cec_public_key_hex",
    ] {
        let mut wrong = original.clone();
        wrong["nodes"][3][field] = original["nodes"][0][field].clone();
        assert!(
            ledger
                .clone()
                .authorize_dpos_p3_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{field}"
        );
    }
    let mut wrong = original.clone();
    wrong["nodes"][3]["initial_power"] = json!(0);
    assert!(
        ledger
            .clone()
            .authorize_dpos_p3_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
            .is_err()
    );
    for schema in [
        "cec-nam-local-network-authorization-v1",
        "cec-dpos-i5-local-network-authorization-v1",
    ] {
        let mut wrong = original.clone();
        wrong["schema_version"] = json!(schema);
        assert!(
            ledger
                .clone()
                .authorize_dpos_p3_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err()
        );
    }
    let raw = cec_core::cj::encode(&original).unwrap();
    assert!(ledger.clone().authorize_pndr_local(&raw, [3; 32]).is_err());
    assert!(
        ledger
            .clone()
            .authorize_dpos_i5_local(&raw, [3; 32])
            .is_err()
    );
    ledger.authorize_dpos_p3_local(&raw, [3; 32]).unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    assert!(matches!(
        ledger.validate_entry(&crate::NativeCrypto::new(), &[0xff]),
        Err(crate::LedgerError::UnsupportedKind)
    ));
}

fn ledger_p5() -> crate::Ledger {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p5-local-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(DposP5Local::identity()));
    let bytes = cec_core::cj::encode(&value).unwrap();
    crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap()
}

#[test]
fn p5_profile_has_its_own_rules_and_keeps_consensus_accounting_independent() {
    for other in [
        DposI5Local::identity(),
        DposP3Local::identity(),
        commission_core_profile(),
        financial_handover_core_profile(),
    ] {
        assert_ne!(DposP5Local::identity(), other);
    }
    let mut ledger = ledger_p5();
    assert!(ledger.descriptor().dpos_native_financial());
    assert!(ledger.descriptor().financial_handover_enabled());
    assert!(!ledger.descriptor().network_admission_allowed());
    // No local financial permit or handover readiness is needed to derive the
    // native finalized reward/effects. Use the ordinary maintained accountant.
    let crypto = crate::NativeCrypto::new();
    let state = ledger.staking().unwrap();
    let native = crate::NativeBlockInput {
        current: scheduler::native_powers(state.authority_at(1).unwrap()),
        next: scheduler::native_powers(state.authority_at(2).unwrap()),
        evidence_hash: [72; 32],
        evidence: vec![],
    };
    let prepared = ledger
        .prepare_with_native_context(&crypto, block_context(), &[], &native)
        .unwrap();
    ledger.activate(&prepared).unwrap();
    assert_eq!(
        ledger
            .staking()
            .unwrap()
            .funding_record(1)
            .unwrap()
            .reward_atoms,
        4_000_000
    );
    let mut corrupt = ledger.staking().unwrap().clone();
    corrupt.current[3].power = 0;
    assert!(corrupt.validate().is_err());
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p5_distinct_permit_binds_all_four_and_refuses_old_profiles() {
    let mut ledger = ledger_p5();
    let mut permit = manifest(&ledger);
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    permit["local_profile_hex"] = json!(hex::encode(DposP5Local::identity()));
    permit["native_artifacts"] = json!({"engine_sha256_hex":hex::encode([6;32]), "guard_sha256_hex":hex::encode([7;32]), "observer_sha256_hex":hex::encode([8;32])});
    let raw = cec_core::cj::encode(&permit).unwrap();
    assert!(
        ledger
            .clone()
            .authorize_dpos_p3_local(&raw, [3; 32])
            .is_err()
    );
    assert!(
        ledger
            .clone()
            .authorize_dpos_i5_local(&raw, [3; 32])
            .is_err()
    );
    assert!(ledger.clone().authorize_pndr_local(&raw, [3; 32]).is_err());
    for schema in [
        "cec-dpos-s05-p3-local-network-authorization-v1",
        "cec-dpos-i5-local-network-authorization-v1",
        "cec-nam-local-network-authorization-v1",
    ] {
        let mut wrong = permit.clone();
        wrong["schema_version"] = json!(schema);
        assert!(
            ledger
                .clone()
                .authorize_dpos_p5_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err()
        );
    }
    for field in [
        "cec_public_key_hex",
        "comet_public_key_hex",
        "pool_id_hex",
        "operator_public_key_hex",
        "transport_peer_id",
    ] {
        let mut wrong = permit.clone();
        wrong["nodes"][3][field] = permit["nodes"][0][field].clone();
        assert!(
            ledger
                .clone()
                .authorize_dpos_p5_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{field}"
        );
    }
    ledger.authorize_dpos_p5_local(&raw, [3; 32]).unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
}

#[test]
fn p5_raw_verifier_allowlist_refuses_asset_controls_and_contributions() {
    use cec_nam::operation::{Body, Candidate, Kind};
    let ledger = ledger_p5();
    let crypto = crate::NativeCrypto::new();
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: ledger.descriptor().nam_context().clone(),
            root: scalar(1),
            nullifiers: vec![scalar(2)],
            outputs: vec![scalar(3)],
            fee: 7,
            kind: Kind::Transfer,
        },
        proof: vec![1],
        signature: None,
    };
    assert!(ledger.descriptor().check_payment_kind(&candidate).is_ok());
    candidate.body.kind = Kind::FeeContribution {
        target: [4; 32],
        exclusion: [5; 32],
    };
    candidate.body.outputs.clear();
    let contribution = candidate.encode().unwrap();
    assert!(matches!(
        ledger.verify_payment(&crypto, &contribution),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.verify_payment_admission(&crypto, &contribution),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.validate_retained_payment(&crypto, &contribution),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    candidate.body.nullifiers.clear();
    candidate.body.fee = 0;
    candidate.body.root = FieldBytes::new([0; 32]).unwrap();
    candidate.body.kind = Kind::Register {
        asset: [6; 32],
        precision: 0,
        policy: cec_nam::supply::SupplyPolicy::IssuerManaged,
        issuer: SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes(),
        nonce: 0,
    };
    candidate.proof.clear();
    candidate.signature = Some([0; 64]);
    let control = candidate.encode().unwrap();
    assert!(matches!(
        ledger.verify_payment(&crypto, &control),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.verify_payment_admission(&crypto, &control),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    assert!(matches!(
        ledger.descriptor().payment_id(&control),
        Err(crate::LedgerError::UnsupportedKind)
    ));
}

fn ledger_p6() -> crate::Ledger {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p6-local-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(DposP6Local::identity()));
    let bytes = cec_core::cj::encode(&value).unwrap();
    crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap()
}

#[test]
fn p6_has_distinct_native_profile_and_transfer_only_evaluator() {
    use cec_nam::operation::{Body, Candidate, Kind};
    for other in [
        DposI5Local::identity(),
        DposP3Local::identity(),
        DposP5Local::identity(),
        commission_core_profile(),
        financial_handover_core_profile(),
    ] {
        assert_ne!(DposP6Local::identity(), other);
    }
    assert_eq!(
        hex::encode(DposP6Local::identity()),
        "842cdcaa196b43e8866dd0b2db1cb65c3021d8105d04d1bb2b452f27c1c1976e"
    );
    let ledger = ledger_p6();
    let d = ledger.descriptor();
    assert!(d.dpos_owner_transfer() && d.dpos_native_financial() && d.financial_handover_enabled());
    assert!(!d.network_admission_allowed());
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: d.nam_context().clone(),
            root: scalar(1),
            nullifiers: vec![scalar(2)],
            outputs: vec![scalar(3)],
            fee: 7,
            kind: Kind::Transfer,
        },
        proof: vec![1],
        signature: None,
    };
    assert!(d.check_payment_kind(&candidate).is_ok());
    candidate.body.nullifiers.clear();
    assert!(matches!(
        d.check_payment_kind(&candidate),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    candidate.body.nullifiers.push(scalar(2));
    // Rejected before decoding a staking statement or attempting any proof.
    candidate.body.kind = Kind::DposClaim { statement: vec![1] };
    assert!(matches!(
        d.check_payment_kind(&candidate),
        Err(crate::LedgerError::UnsupportedKind)
    ));
    candidate.body.kind = Kind::FeeContribution {
        target: [4; 32],
        exclusion: [5; 32],
    };
    candidate.body.outputs.clear();
    let raw = candidate.encode().unwrap();
    for result in [
        ledger.verify_payment(&crate::NativeCrypto::new(), &raw),
        ledger.verify_payment_admission(&crate::NativeCrypto::new(), &raw),
    ] {
        assert!(matches!(result, Err(crate::LedgerError::UnsupportedKind)));
    }
    assert!(matches!(
        ledger.validate_retained_payment(&crate::NativeCrypto::new(), &raw),
        Err(crate::LedgerError::UnsupportedKind)
    ));
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p6_refuses_p5_permit_and_missing_original_service_binding() {
    let ledger = ledger_p6();
    let mut permit = manifest(&ledger);
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    permit["local_profile_hex"] = json!(hex::encode(DposP5Local::identity()));
    permit["native_artifacts"] = json!({"engine_sha256_hex":hex::encode([6;32]), "guard_sha256_hex":hex::encode([7;32]), "observer_sha256_hex":hex::encode([8;32])});
    let raw = cec_core::cj::encode(&permit).unwrap();
    assert!(
        ledger
            .clone()
            .authorize_dpos_p5_local(&raw, [3; 32])
            .is_err()
    );
    assert!(
        ledger
            .clone()
            .authorize_dpos_p6_local(&raw, [3; 32])
            .is_err()
    );
    permit["schema_version"] = json!("cec-dpos-s05-p6-local-network-authorization-v1");
    permit["local_profile_hex"] = json!(hex::encode(DposP6Local::identity()));
    assert!(
        ledger
            .clone()
            .authorize_dpos_p6_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
    permit["pndr_binding"] = json!({});
    assert!(
        ledger
            .clone()
            .authorize_dpos_p6_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p6_permit_binds_native_context_members_owners_and_worker_abi() {
    use cec_core::pndr_p6_binding::{ROLES, RUN_ROOT, abi};
    let mut ledger = ledger_p6();
    let root = std::path::Path::new(RUN_ROOT);
    let owners = [
        ("s", "sender", "p"),
        ("r", "recipient", "q"),
        ("q", "onward", "r"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (owner, private, endpoint))| {
        json!({
            "owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),
            "owner_root":root.join("w").join(private),"endpoint_root":root.join(endpoint),
        })
    })
    .collect::<Vec<_>>();
    let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
        "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role),
    }))).collect::<serde_json::Map<_,_>>();
    let mut permit = manifest(&ledger);
    permit["schema_version"] = json!("cec-dpos-s05-p6-local-network-authorization-v1");
    permit["local_profile_hex"] = json!(hex::encode(DposP6Local::identity()));
    permit["native_artifacts"] = json!({"engine_sha256_hex":hex::encode([6;32]), "guard_sha256_hex":hex::encode([7;32]), "observer_sha256_hex":hex::encode([8;32])});
    permit["pndr_binding"] = json!({"capacity_id_hex":hex::encode(DposI5Local::identity()),"owners":owners,"workers":workers});
    // Keep the setup fixture aligned with the independently maintained owner contract.
    assert!(cec_core::pndr_p6_binding::verify(&permit["pndr_binding"]).is_ok());
    for field in [
        "network_id_hex",
        "config_hash_hex",
        "genesis_hash_hex",
        "engine_genesis_sha256_hex",
        "proof_profile_id_hex",
        "genesis_artifact_hex",
        "resource_policy_id_hex",
        "descriptor_id_hex",
    ] {
        let mut wrong = permit.clone();
        wrong[field] = json!(hex::encode([0; 32]));
        assert!(
            ledger
                .clone()
                .authorize_dpos_p6_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{field}"
        );
    }
    for (pointer, value) in [
        (
            "/schema_version",
            json!("cec-dpos-s05-p5-local-network-authorization-v1"),
        ),
        (
            "/local_profile_hex",
            json!(hex::encode(DposP5Local::identity())),
        ),
        (
            "/nodes/3/cec_public_key_hex",
            permit["nodes"][0]["cec_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/comet_public_key_hex",
            permit["nodes"][0]["comet_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/pool_id_hex",
            permit["nodes"][0]["pool_id_hex"].clone(),
        ),
        (
            "/nodes/3/operator_public_key_hex",
            permit["nodes"][0]["operator_public_key_hex"].clone(),
        ),
        ("/nodes/3/initial_power", json!(0)),
        ("/nodes/3/api_address", json!("192.0.2.1:41234")),
        (
            "/native_artifacts/guard_sha256_hex",
            json!(hex::encode([0; 32])),
        ),
        (
            "/pndr_binding/capacity_id_hex",
            json!(hex::encode(DposP6Local::identity())),
        ),
        (
            "/pndr_binding/owners/1/owner_key_hex",
            permit["pndr_binding"]["owners"][0]["owner_key_hex"].clone(),
        ),
        ("/pndr_binding/workers/seal/abi", json!(abi("envelope"))),
    ] {
        let mut wrong = permit.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert!(
            ledger
                .clone()
                .authorize_dpos_p6_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{pointer}"
        );
    }
    ledger
        .authorize_dpos_p6_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
        .unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    assert!(
        ledger
            .authorize_dpos_p5_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
}

#[test]
fn p7_p11_are_distinct_share_only_and_preserve_closed_profiles() {
    check_share_only_profile(
        "cec-network-dpos-s05-p7-local-v1",
        cec_core::pndr_s28_capacity::DposP7Local::identity(),
    );
    check_share_only_profile(
        "cec-network-dpos-s05-p11-local-v1",
        cec_core::pndr_s28_capacity::DposP11Local::identity(),
    );
}
fn check_share_only_profile(schema: &str, profile: Id) {
    use cec_nam::operation::{Body, Candidate, Kind};
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!(schema);
    value["staking"]["local_profile_hex"] = json!(hex::encode(profile));
    let bytes = cec_core::cj::encode(&value).unwrap();
    let ledger = crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap();
    let d = ledger.descriptor();
    assert!(
        d.dpos_commission_share() && d.dpos_native_financial() && d.financial_handover_enabled()
    );
    assert!(!d.network_admission_allowed());
    for identity in [
        DposI5Local::identity(),
        DposP3Local::identity(),
        DposP5Local::identity(),
        DposP6Local::identity(),
    ] {
        assert_ne!(identity, profile);
    }
    // This test exercises the structural local-class gate, before proof or
    // economic verification. Construct canonical selected-share data directly;
    // genuine funded-prefix eligibility is covered by the joined core/store case.
    let state = ledger.staking().unwrap();
    let pool = state.pool_ids()[0];
    let quote = [29; 32];
    let units = Units::new(1).unwrap();
    let metadata = Metadata {
        pool,
        role: Role::SelfBond,
        class: Class::Active,
        units: units.into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![cec_nam::dpos::Exposure::new(quote, units)],
    };
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        quote,
        scalar(77).field(),
        metadata,
        state.genesis.context().identity(),
        state.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(cec_nam::dpos::CommissionSelection {
        predecessor: 0,
        through_height: 1,
    })
    .unwrap();
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: d.nam_context().clone(),
            root: state.genesis.root(),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: Kind::DposClaim {
                statement: witness.statement.encode().unwrap(),
            },
        },
        proof: vec![1],
        signature: None,
    };
    assert!(d.check_payment_kind(&candidate).is_ok());
    for variant in 0..5 {
        let mut bad = candidate.clone();
        let mut statement = witness.statement.clone();
        match variant {
            0 => bad.body.fee = 1,
            1 => statement.action = Action::AdoptCommission,
            2 => statement.commission_selection = None,
            3 => {
                statement.commission_selection = None;
                statement.outputs[0].1.class = Class::BondedReserve;
            }
            4 => statement.outputs[0].1.role = Role::Delegation,
            _ => unreachable!(),
        }
        if let Ok(bytes) = statement.encode() {
            bad.body.kind = Kind::DposClaim { statement: bytes };
            assert!(d.check_payment_kind(&bad).is_err(), "variant {variant}");
        }
    }
    candidate.body.kind = Kind::Transfer;
    candidate.body.nullifiers = vec![scalar(2)];
    candidate.body.outputs = vec![scalar(3)];
    assert!(d.check_payment_kind(&candidate).is_err());
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        let mut mutable = ledger;
        assert!(mutable.authorize_dpos_p5_local(&[], [1; 32]).is_err());
        assert!(mutable.authorize_dpos_p6_local(&[], [1; 32]).is_err());
        assert!(mutable.authorize_dpos_p3_local(&[], [1; 32]).is_err());
        assert!(mutable.authorize_dpos_i5_local(&[], [1; 32]).is_err());
    }
}

#[test]
fn s05_p8_profile_reserves_all_pool_completion_and_closes_old_shapes() {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p8-core-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(reserve_core_profile()));
    let parse = |v: &Value| {
        let bytes = cec_core::cj::encode(v).unwrap();
        crate::NetworkDescriptor::parse_nam(
            &bytes,
            &f.state.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&bytes),
        )
    };
    let descriptor = parse(&value).unwrap();
    assert!(descriptor.financial_handover_enabled());
    assert!(!descriptor.network_admission_allowed());
    let state = State::initialize(
        &f.state.genesis,
        &f.trust,
        descriptor.staking_config().unwrap(),
    )
    .unwrap();
    let witness = Witness::reserve_capture(
        state.binding(),
        state.checkpoint(),
        state.reserve_selection(state.pool_ids()[0]).unwrap(),
        scalar(77).field(),
        f.state.genesis.context().identity(),
        f.state.genesis.root(),
    )
    .unwrap();
    // Structural admission test; genuine valid proof success is established by
    // the separate maintained-proof and four-store joined tests.
    let mut candidate = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: f.state.genesis.context().clone(),
            root: f.state.genesis.root(),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: cec_nam::operation::Kind::DposClaim {
                statement: witness.statement.encode().unwrap(),
            },
        },
        proof: vec![1; 64],
        signature: None,
    };
    descriptor.check_payment_kind(&candidate).unwrap();
    candidate.proof = vec![1; crate::descriptor::P8_OWNER_CANDIDATE_BYTES];
    assert!(matches!(
        descriptor.check_payment_kind(&candidate),
        Err(crate::LedgerError::ResourceLimit)
    ));
    candidate.proof = vec![1; 64];
    for (schema, profile) in [
        ("cec-network-dpos-s05-p2-core-v1", commission_core_profile()),
        (
            "cec-network-dpos-s05-p4-core-v1",
            financial_handover_core_profile(),
        ),
        ("cec-network-dpos-s05-p3-local-v1", DposP3Local::identity()),
        ("cec-network-dpos-s05-p5-local-v1", DposP5Local::identity()),
        ("cec-network-dpos-s05-p6-local-v1", DposP6Local::identity()),
        (
            "cec-network-dpos-s05-p7-local-v1",
            cec_core::pndr_s28_capacity::DposP7Local::identity(),
        ),
    ] {
        let mut old = value.clone();
        old["schema_version"] = json!(schema);
        old["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(matches!(
            parse(&old).unwrap().check_payment_kind(&candidate),
            Err(crate::LedgerError::UnsupportedKind)
        ));
    }
    let mut too_few = value.clone();
    too_few["consensus_limits"]["max_checkpoint_transactions"] = json!(11);
    assert!(parse(&too_few).is_err());
    let mut too_small = value;
    too_small["consensus_limits"]["max_checkpoint_bytes"] =
        json!(cec_nam::operation::MAX_CANDIDATE * 9);
    assert!(parse(&too_small).is_err());
}

#[test]
fn p9_preflight_uses_maintained_allocation_and_commission_arithmetic() {
    // Prospective fixture inputs, before any owner enrollment/native startup.
    // This calls the execution arithmetic; it is not another reward accountant.
    let atoms = [4_000_000u64, 3_000_000, 2_000_000, 1_000_000];
    let rates = [0, 333_333, 500_000, 1_000_000];
    let mut pools = atoms
        .map(|n| Pool::new(Units::from_atoms(n).unwrap(), Units::from_atoms(n).unwrap()).unwrap());
    let mut reserves = [Units::ZERO; 4];
    let mut carries = [0; 4];
    let powers_for = |pools: &[Pool; 4]| {
        pools
            .iter()
            .enumerate()
            .map(|(i, p)| {
                registry::select([i as u8 + 1; 32], [i as u8 + 11; 32], *p, p.supply, 1).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let mut powers = powers_for(&pools);
    let mut scheduled = None;
    let mut funded = [0u128; 4];
    let (mut positive, mut empty, mut minimum, mut maximum) = (0u64, 0u64, u64::MAX, 0u64);
    for height in 1..=1808u64 {
        if scheduled
            .as_ref()
            .is_some_and(|(effective, _)| *effective == height)
        {
            powers = scheduled.take().unwrap().1;
        }
        let allocation = registry::allocate(4_000_000, &powers).unwrap();
        assert_eq!(allocation.values().sum::<u64>(), 4_000_000);
        for i in 0..4 {
            let gross = allocation[&[i as u8 + 1; 32]];
            let a = rewards::accrue(
                pools[i],
                reserves[i],
                Units::from_atoms(gross).unwrap(),
                rates[i],
                carries[i],
            )
            .unwrap();
            pools[i] = a.pool;
            reserves[i] = a.reserve;
            carries[i] = a.rate_carry;
            funded[i] += u128::from(gross) * u128::from(cec_nam::dpos::Q);
            assert_eq!(
                u128::from(pools[i].backing.get()) + u128::from(reserves[i].get()),
                u128::from(atoms[i]) * u128::from(cec_nam::dpos::Q) + funded[i]
            );
            assert!(pools[i].backing >= pools[i].supply);
        }
        if height >= 16 {
            let q = reserves[1].get();
            if q == 0 {
                empty += 1;
            } else {
                positive += 1;
                minimum = minimum.min(q);
                maximum = maximum.max(q);
            }
        }
        if height % EPOCH == 0 {
            scheduled = Some((height + 2, powers_for(&pools)));
        }
    }
    assert!(positive > 1600, "positive={positive} empty={empty}");
    println!(
        "P9 prospective maintained arithmetic PASS: bonds={atoms:?} rates={rates:?}; B non-first index1; heights16..1808; positive={positive} EMPTY={empty}; positive_reserve_quanta_min={minimum} max={maximum}; 4M/block; all-pool conservation; epoch H+2 powers, floor=1; no proofs, enrollment or native execution"
    );
}

#[test]
#[ignore = "genuine capture/realization proofs, focused native profile proposal join"]
fn p9_genuine_capture_and_realization_both_proposals() {
    use cec_core::{
        certificate::{Certificate, Receipt, ReceiptProfile, Vote},
        wire::{Phase, put_bytes},
    };
    use cec_nam::operation::{Body, Candidate, Kind};
    // The old P3 fixture puts a trillion delegated atoms in one pool and
    // starves this tiny positive-rate pool of whole-atom rewards at h1..3.
    // Select the maintained genuinely funded small partition prospectively;
    // never assign a reserve or alter the execution arithmetic.
    let f = build_fixture_count(100_000, true, 4);
    let mut value = descriptor_value(&f);
    value["schema_version"] = json!("cec-network-dpos-s05-p9-local-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::DposP9Local::identity()
    ));
    let bytes = cec_core::cj::encode(&value).unwrap();
    let crypto = crate::NativeCrypto::new();
    let mut ledger = crate::Ledger::initialize_nam(
        &crypto,
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap();
    let pool = ledger
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .find(|p| ledger.staking().unwrap().commission_rate(*p).unwrap() == 100_000)
        .unwrap();
    let ctx = |height| crate::BlockContext {
        height,
        engine_hash: Some([height as u8; 32]),
        time: Some(crate::ConsensusTime {
            seconds: height as i64,
            nanos: 0,
        }),
    };
    let apply = |ledger: &mut crate::Ledger, entries: &[Vec<u8>]| {
        let height = ledger.height() + 1;
        let state = ledger.staking().unwrap();
        let native = crate::NativeBlockInput {
            current: scheduler::native_powers(state.authority_at(height).unwrap()),
            next: scheduler::native_powers(state.authority_at(height + 1).unwrap()),
            evidence_hash: [72; 32],
            evidence: vec![],
        };
        let next = ledger
            .prepare_with_native_context(&crypto, ctx(height), entries, &native)
            .unwrap();
        ledger.activate(&next).unwrap();
    };
    let refuse_consumed = |ledger: &crate::Ledger,
                           bytes: &[u8],
                           entry: &[u8],
                           statement: &cec_nam::dpos::Statement| {
        let before = ledger.state_hash();
        // Public proof/readback may authenticate exact already-committed bytes.
        // Current-source eligibility and application own the no-second-effect refusal.
        ledger.verify_payment(&crypto, bytes).unwrap();
        assert!(ledger.validate_retained_payment(&crypto, bytes).is_err());
        assert!(ledger.staking().unwrap().check(statement).is_err());
        let h = ledger.height() + 1;
        assert!(
            ledger
                .prepare_with_context(&crypto, ctx(h), &[entry.to_vec()])
                .is_err()
        );
        assert!(
            ledger
                .proposal_candidates_with_context(
                    &crypto,
                    crate::BlockContext {
                        engine_hash: None,
                        ..ctx(h)
                    },
                    vec![entry.to_vec()]
                )
                .prepare_selected(&[0])
                .is_err()
        );
        let state = ledger.staking().unwrap();
        let native = crate::NativeBlockInput {
            current: scheduler::native_powers(state.authority_at(h).unwrap()),
            next: scheduler::native_powers(state.authority_at(h + 1).unwrap()),
            evidence_hash: [72; 32],
            evidence: vec![],
        };
        assert!(
            ledger
                .prepare_with_native_context(&crypto, ctx(h), &[entry.to_vec()], &native)
                .is_err()
        );
        assert_eq!(ledger.state_hash(), before);
    };
    for _ in 0..3 {
        apply(&mut ledger, &[]);
    }
    assert!(
        ledger
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .commission_reserve
            > Units::ZERO
    );
    let artifacts = Artifacts::derive().unwrap();
    let encode = |ledger: &crate::Ledger, witness: &Witness| {
        let evidence = artifacts.prove(witness).unwrap();
        artifacts.verify(&evidence).unwrap();
        Candidate {
            body: Body {
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                context: ledger.descriptor().nam_context().clone(),
                root: witness.statement.native_root,
                nullifiers: witness.statement.nullifiers.clone(),
                outputs: witness.statement.payout_commitment.into_iter().collect(),
                fee: 0,
                kind: Kind::DposClaim {
                    statement: witness.statement.encode().unwrap(),
                },
            },
            proof: evidence.proof,
            signature: None,
        }
        .encode()
        .unwrap()
    };
    let entry = |ledger: &crate::Ledger, bytes: &[u8]| {
        let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
        let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
        let cert = |phase| {
            let votes = roster
                .keys()
                .enumerate()
                .map(|(i, public)| {
                    let key = (0..4)
                        .map(|j| SigningKey::from_bytes(&[100 + j; 32]))
                        .find(|k| k.verifying_key().to_bytes() == public)
                        .unwrap();
                    Vote {
                        phase,
                        tx,
                        signer: i as u32,
                        signature: key
                            .sign(&roster.statement(&ledger.context(), phase, tx))
                            .to_bytes(),
                    }
                })
                .collect::<Vec<_>>();
            Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
        };
        let mut result = vec![];
        put_bytes(
            &mut result,
            &Receipt::encode_selected(
                bytes,
                &cert(Phase::Reserve),
                &cert(Phase::Publish),
                ReceiptProfile::Nam,
            )
            .unwrap(),
        )
        .unwrap();
        result
    };
    let proposal = |ledger: &crate::Ledger, entry: &[u8]| {
        let h = ledger.height() + 1;
        let prepared = ledger
            .proposal_candidates_with_context(
                &crypto,
                crate::BlockContext {
                    engine_hash: None,
                    ..ctx(h)
                },
                vec![entry.to_vec()],
            )
            .prepare_selected(&[0])
            .unwrap();
        let processed = ledger
            .prepare_with_context(&crypto, ctx(h), &[entry.to_vec()])
            .unwrap();
        for preview in [prepared, processed] {
            assert!(!preview.native_authenticated());
            assert!(preview.staking().unwrap().encode().is_err());
            let mut copy = ledger.clone();
            assert!(copy.activate(&preview).is_err());
        }
        assert!(
            ledger
                .prepare_with_context(&crypto, ctx(h), &[entry.to_vec(), entry.to_vec()])
                .is_err()
        );
        assert!(
            ledger
                .proposal_candidates_with_context(
                    &crypto,
                    crate::BlockContext {
                        engine_hash: None,
                        ..ctx(h)
                    },
                    vec![entry.to_vec(), entry.to_vec()]
                )
                .prepare_selected(&[0, 1])
                .is_err()
        );
    };
    let state = ledger.staking().unwrap();
    let capture = Witness::reserve_capture(
        state.binding(),
        state.checkpoint(),
        state.reserve_selection(pool).unwrap(),
        scalar(77).field(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let source = capture.statement.entitlement;
    let captured = encode(&ledger, &capture);
    ledger.verify_payment(&crypto, &captured).unwrap();
    assert!(
        Candidate::decode(&captured)
            .unwrap()
            .body
            .outputs
            .is_empty()
    );
    apply(&mut ledger, &[]); // Quote changes through normal reward execution.
    ledger.verify_payment(&crypto, &captured).unwrap();
    let capture_entry = entry(&ledger, &captured);
    proposal(&ledger, &capture_entry);
    apply(&mut ledger, std::slice::from_ref(&capture_entry));
    let result = ledger
        .staking()
        .unwrap()
        .reserve_result(pool, source)
        .unwrap()
        .clone();
    assert!(result.amount > Units::ZERO);
    assert_ne!(
        ledger.staking().unwrap().reserve_source(pool).unwrap(),
        source
    );
    refuse_consumed(&ledger, &captured, &capture_entry, &capture.statement);
    apply(&mut ledger, &[]);
    let state = ledger.staking().unwrap();
    let held = state.diagnostics_for(pool).unwrap().held_reserve;
    let realize = Witness::reserve_realization(
        state.binding(),
        state.checkpoint(),
        result.identity,
        scalar(77).field(),
        state.reserve_realization_metadata(result.identity).unwrap(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let realized = encode(&ledger, &realize);
    ledger.verify_payment(&crypto, &realized).unwrap();
    let realization_entry = entry(&ledger, &realized);
    proposal(&ledger, &realization_entry);
    apply(&mut ledger, std::slice::from_ref(&realization_entry));
    assert_eq!(
        ledger
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .held_reserve,
        held
    );
    refuse_consumed(&ledger, &realized, &realization_entry, &realize.statement);
    assert_eq!(
        ledger
            .staking()
            .unwrap()
            .reserve_results(pool)
            .unwrap()
            .len(),
        1
    );
    assert!(
        ledger
            .staking()
            .unwrap()
            .reserve_result(pool, source)
            .unwrap()
            .realized_height
            .is_some()
    );
    assert_eq!(ledger.fees(), 0);
    println!(
        "P9 genuine common proposal join PASS: two owner proofs; signed capture after intervening reward and committed-result realization; PrepareProposal/ProcessProposal both accept; duplicate sources refuse; transient preview cannot encode/install; consumed resubmission refuses; held is unchanged at realization, fee/payout zero. Synthetic native block evidence, not a native run."
    );
}
#[test]
fn p9_profile_reserves_all_pool_completion_and_closes_other_actions() {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p9-local-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::DposP9Local::identity()
    ));
    let parse = |v: &Value| {
        let bytes = cec_core::cj::encode(v).unwrap();
        crate::NetworkDescriptor::parse_nam(
            &bytes,
            &f.state.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&bytes),
        )
    };
    let descriptor = parse(&value).unwrap();
    assert!(descriptor.financial_handover_enabled());
    assert!(!descriptor.network_admission_allowed());
    let state = State::initialize(
        &f.state.genesis,
        &f.trust,
        descriptor.staking_config().unwrap(),
    )
    .unwrap();
    let witness = Witness::reserve_capture(
        state.binding(),
        state.checkpoint(),
        state.reserve_selection(state.pool_ids()[0]).unwrap(),
        scalar(77).field(),
        f.state.genesis.context().identity(),
        f.state.genesis.root(),
    )
    .unwrap();
    // Structural admission test; genuine valid proof success is established by
    // the separate maintained-proof and four-store joined tests.
    let mut candidate = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: f.state.genesis.context().clone(),
            root: f.state.genesis.root(),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: cec_nam::operation::Kind::DposClaim {
                statement: witness.statement.encode().unwrap(),
            },
        },
        proof: vec![1; 64],
        signature: None,
    };
    descriptor.check_payment_kind(&candidate).unwrap();
    assert!(descriptor.dpos_reserve_capture() && descriptor.dpos_native_financial());
    assert!(!descriptor.dpos_commission_share() && !descriptor.dpos_owner_transfer());
    let mut transfer = candidate.clone();
    transfer.body.kind = cec_nam::operation::Kind::Transfer;
    transfer.body.nullifiers = vec![scalar(9)];
    transfer.body.outputs = vec![scalar(10)];
    assert!(descriptor.check_payment_kind(&transfer).is_err());
    let mut fee = candidate.clone();
    fee.body.fee = 1;
    assert!(descriptor.check_payment_kind(&fee).is_err());
    candidate.proof = vec![1; crate::descriptor::P8_OWNER_CANDIDATE_BYTES];
    assert!(matches!(
        descriptor.check_payment_kind(&candidate),
        Err(crate::LedgerError::ResourceLimit)
    ));
    candidate.proof = vec![1; 64];
    for (schema, profile) in [
        ("cec-network-dpos-s05-p2-core-v1", commission_core_profile()),
        (
            "cec-network-dpos-s05-p4-core-v1",
            financial_handover_core_profile(),
        ),
        ("cec-network-dpos-s05-p3-local-v1", DposP3Local::identity()),
        ("cec-network-dpos-s05-p5-local-v1", DposP5Local::identity()),
        ("cec-network-dpos-s05-p6-local-v1", DposP6Local::identity()),
        (
            "cec-network-dpos-s05-p7-local-v1",
            cec_core::pndr_s28_capacity::DposP7Local::identity(),
        ),
    ] {
        let mut old = value.clone();
        old["schema_version"] = json!(schema);
        old["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(matches!(
            parse(&old).unwrap().check_payment_kind(&candidate),
            Err(crate::LedgerError::UnsupportedKind)
        ));
    }
    let mut too_few = value.clone();
    too_few["consensus_limits"]["max_checkpoint_transactions"] = json!(11);
    assert!(parse(&too_few).is_err());
    let mut too_small = value;
    too_small["consensus_limits"]["max_checkpoint_bytes"] =
        json!(cec_nam::operation::MAX_CANDIDATE * 9);
    assert!(parse(&too_small).is_err());
}

#[cfg(feature = "pndr-local-network-candidate")]
fn ledger_recovery(p11: bool) -> crate::Ledger {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!(if p11 {
        "cec-network-dpos-s05-p11-local-v1"
    } else {
        "cec-network-dpos-s05-p10-local-v1"
    });
    value["staking"]["local_profile_hex"] = json!(hex::encode(if p11 {
        cec_core::pndr_s28_capacity::DposP11Local::identity()
    } else {
        cec_core::pndr_s28_capacity::DposP10Local::identity()
    }));
    let bytes = cec_core::cj::encode(&value).unwrap();
    crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap()
}
#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p10_p11_permits_bind_native_context_members_owners_and_worker_abi() {
    check_recovery_permit(false);
    check_recovery_permit(true);
}
#[cfg(feature = "pndr-local-network-candidate")]
fn check_recovery_permit(p11: bool) {
    use cec_core::pndr_p10_binding::{ROLES, RUN_ROOT, abi};
    let authorize = if p11 {
        crate::Ledger::authorize_dpos_p11_local
            as fn(&mut crate::Ledger, &[u8], Id) -> crate::Result<()>
    } else {
        crate::Ledger::authorize_dpos_p10_local
    };
    let verify = if p11 {
        cec_core::pndr_p11_binding::verify
    } else {
        cec_core::pndr_p10_binding::verify
    };
    let run_root = if p11 {
        cec_core::pndr_p11_binding::RUN_ROOT
    } else {
        RUN_ROOT
    };
    let restored_root = if p11 {
        cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT
    } else {
        cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT
    };
    let mut ledger = ledger_recovery(p11);
    let root = std::path::Path::new(run_root);
    let owners = [("o", "operator", "p")]
        .into_iter()
        .enumerate()
        .map(|(i, (owner, private, endpoint))| {
            json!({
                "owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),
                "owner_root":root.join("w").join(private),"endpoint_root":root.join(endpoint),
            })
        })
        .collect::<Vec<_>>();
    let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
    "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role),
}))).collect::<serde_json::Map<_,_>>();
    let mut permit = manifest(&ledger);
    permit["schema_version"] = json!(if p11 {
        "cec-dpos-s05-p11-local-network-authorization-v1"
    } else {
        "cec-dpos-s05-p10-local-network-authorization-v1"
    });
    permit["local_profile_hex"] = json!(hex::encode(if p11 {
        cec_core::pndr_s28_capacity::DposP11Local::identity()
    } else {
        cec_core::pndr_s28_capacity::DposP10Local::identity()
    }));
    permit["native_artifacts"] = json!({"engine_sha256_hex":hex::encode([6;32]), "guard_sha256_hex":hex::encode([7;32]), "observer_sha256_hex":hex::encode([8;32])});
    permit["pndr_binding"] = json!({"capacity_id_hex":hex::encode(DposI5Local::identity()),"owners":owners,"workers":workers,"restored_owner_root":restored_root});
    // Keep the setup fixture aligned with the independently maintained owner contract.
    assert!(verify(&permit["pndr_binding"]).is_ok());
    for field in [
        "network_id_hex",
        "config_hash_hex",
        "genesis_hash_hex",
        "engine_genesis_sha256_hex",
        "proof_profile_id_hex",
        "genesis_artifact_hex",
        "resource_policy_id_hex",
        "descriptor_id_hex",
    ] {
        let mut wrong = permit.clone();
        wrong[field] = json!(hex::encode([0; 32]));
        assert!(
            authorize(
                &mut ledger.clone(),
                &cec_core::cj::encode(&wrong).unwrap(),
                [3; 32]
            )
            .is_err(),
            "{field}"
        );
    }
    for (pointer, value) in [
        (
            "/schema_version",
            json!("cec-dpos-s05-p5-local-network-authorization-v1"),
        ),
        (
            "/local_profile_hex",
            json!(hex::encode(DposP5Local::identity())),
        ),
        (
            "/nodes/3/cec_public_key_hex",
            permit["nodes"][0]["cec_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/comet_public_key_hex",
            permit["nodes"][0]["comet_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/pool_id_hex",
            permit["nodes"][0]["pool_id_hex"].clone(),
        ),
        (
            "/nodes/3/operator_public_key_hex",
            permit["nodes"][0]["operator_public_key_hex"].clone(),
        ),
        ("/nodes/3/initial_power", json!(0)),
        ("/nodes/3/api_address", json!("192.0.2.1:41234")),
        (
            "/native_artifacts/guard_sha256_hex",
            json!(hex::encode([0; 32])),
        ),
        (
            "/pndr_binding/capacity_id_hex",
            json!(hex::encode(if p11 {
                cec_core::pndr_s28_capacity::DposP11Local::identity()
            } else {
                cec_core::pndr_s28_capacity::DposP10Local::identity()
            })),
        ),
        (
            "/pndr_binding/owners/0/owner_root",
            json!(format!(
                "{}/w/operator",
                cec_core::pndr_p7_binding::RUN_ROOT
            )),
        ),
        ("/pndr_binding/workers/seal/abi", json!(abi("envelope"))),
    ] {
        let mut wrong = permit.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert!(
            authorize(
                &mut ledger.clone(),
                &cec_core::cj::encode(&wrong).unwrap(),
                [3; 32]
            )
            .is_err(),
            "{pointer}"
        );
    }
    // Valid recovery permits cannot authorize another profile loader.
    assert!(
        ledger
            .clone()
            .authorize_dpos_p9_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
    for schema in [
        "cec-dpos-i5-local-network-authorization-v1",
        "cec-dpos-s05-p9-local-network-authorization-v1",
        "cec-dpos-s05-p7-local-network-authorization-v1",
        if p11 {
            "cec-dpos-s05-p10-local-network-authorization-v1"
        } else {
            "cec-dpos-s05-p11-local-network-authorization-v1"
        },
    ] {
        let mut old = permit.clone();
        old["schema_version"] = json!(schema);
        assert!(
            authorize(
                &mut ledger.clone(),
                &cec_core::cj::encode(&old).unwrap(),
                [3; 32]
            )
            .is_err()
        );
    }
    let mut relocated = permit.clone();
    relocated["pndr_binding"]["restored_owner_root"] = json!(root.join("w/operator"));
    assert!(
        authorize(
            &mut ledger.clone(),
            &cec_core::cj::encode(&relocated).unwrap(),
            [3; 32]
        )
        .is_err()
    );
    authorize(
        &mut ledger,
        &cec_core::cj::encode(&permit).unwrap(),
        [3; 32],
    )
    .unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    assert!(
        ledger
            .authorize_dpos_p7_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
    assert!(
        ledger
            .authorize_dpos_p5_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
}
#[cfg(feature = "pndr-local-network-candidate")]
fn ledger_p9() -> crate::Ledger {
    let f = fixture_p3();
    let mut value = descriptor_value(f);
    value["schema_version"] = json!("cec-network-dpos-s05-p9-local-v1");
    value["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::DposP9Local::identity()
    ));
    let bytes = cec_core::cj::encode(&value).unwrap();
    crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&bytes),
        },
    )
    .unwrap()
}
#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn p9_permit_binds_native_context_members_owners_and_worker_abi() {
    use cec_core::pndr_p9_binding::{ROLES, RUN_ROOT, abi};
    let mut ledger = ledger_p9();
    let root = std::path::Path::new(RUN_ROOT);
    let owners = [("o", "operator", "p")]
        .into_iter()
        .enumerate()
        .map(|(i, (owner, private, endpoint))| {
            json!({
                "owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),
                "owner_root":root.join("w").join(private),"endpoint_root":root.join(endpoint),
            })
        })
        .collect::<Vec<_>>();
    let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
        "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role),
    }))).collect::<serde_json::Map<_,_>>();
    let mut permit = manifest(&ledger);
    permit["schema_version"] = json!("cec-dpos-s05-p9-local-network-authorization-v1");
    permit["local_profile_hex"] = json!(hex::encode(DposP9Local::identity()));
    permit["native_artifacts"] = json!({"engine_sha256_hex":hex::encode([6;32]), "guard_sha256_hex":hex::encode([7;32]), "observer_sha256_hex":hex::encode([8;32])});
    permit["pndr_binding"] = json!({"capacity_id_hex":hex::encode(DposI5Local::identity()),"owners":owners,"workers":workers});
    // Keep the setup fixture aligned with the independently maintained owner contract.
    assert!(cec_core::pndr_p9_binding::verify(&permit["pndr_binding"]).is_ok());
    for field in [
        "network_id_hex",
        "config_hash_hex",
        "genesis_hash_hex",
        "engine_genesis_sha256_hex",
        "proof_profile_id_hex",
        "genesis_artifact_hex",
        "resource_policy_id_hex",
        "descriptor_id_hex",
    ] {
        let mut wrong = permit.clone();
        wrong[field] = json!(hex::encode([0; 32]));
        assert!(
            ledger
                .clone()
                .authorize_dpos_p9_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{field}"
        );
    }
    for (pointer, value) in [
        (
            "/schema_version",
            json!("cec-dpos-s05-p5-local-network-authorization-v1"),
        ),
        (
            "/local_profile_hex",
            json!(hex::encode(DposP5Local::identity())),
        ),
        (
            "/nodes/3/cec_public_key_hex",
            permit["nodes"][0]["cec_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/comet_public_key_hex",
            permit["nodes"][0]["comet_public_key_hex"].clone(),
        ),
        (
            "/nodes/3/pool_id_hex",
            permit["nodes"][0]["pool_id_hex"].clone(),
        ),
        (
            "/nodes/3/operator_public_key_hex",
            permit["nodes"][0]["operator_public_key_hex"].clone(),
        ),
        ("/nodes/3/initial_power", json!(0)),
        ("/nodes/3/api_address", json!("192.0.2.1:41234")),
        (
            "/native_artifacts/guard_sha256_hex",
            json!(hex::encode([0; 32])),
        ),
        (
            "/pndr_binding/capacity_id_hex",
            json!(hex::encode(DposP9Local::identity())),
        ),
        (
            "/pndr_binding/owners/0/owner_root",
            json!(format!(
                "{}/w/operator",
                cec_core::pndr_p7_binding::RUN_ROOT
            )),
        ),
        ("/pndr_binding/workers/seal/abi", json!(abi("envelope"))),
    ] {
        let mut wrong = permit.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert!(
            ledger
                .clone()
                .authorize_dpos_p9_local(&cec_core::cj::encode(&wrong).unwrap(), [3; 32])
                .is_err(),
            "{pointer}"
        );
    }
    ledger
        .authorize_dpos_p9_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
        .unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    assert!(
        ledger
            .authorize_dpos_p5_local(&cec_core::cj::encode(&permit).unwrap(), [3; 32])
            .is_err()
    );
}
