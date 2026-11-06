//! Five authenticated accounts, fixed-four authority. Monetary owner completion
//! is exercised separately by the guarded wallet journey.
use super::*;
use serde_json::{Value, json};

pub(super) fn fixture_p8() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| build_fixture_count_mode(100_000, true, 5, true))
}

fn descriptor_value(f: &Fixture) -> Value {
    // Reverse selected order deliberately: descriptor signer position and
    // registration position have no common indexing contract.
    let roster = f.state.genesis.partition().pools().iter().filter(|p| p.selected).rev().enumerate().map(|(i,p)| json!({
        "cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[100+i as u8;32]).verifying_key().to_bytes()),
        "comet_public_key_hex":hex::encode(p.registration.consensus),
        "transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()
    })).collect::<Vec<_>>();
    let c = f.state.config;
    json!({"schema_version":"cec-network-dpos-s05-p8-core-v1",
        "genesis_artifact":hex::encode(f.trust.artifact),"profile_id":hex::encode(f.trust.proof),"roster":roster,
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":2*1024*1024,"max_checkpoint_bytes":8*1024*1024,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":resource_policy().max_public_bytes,"max_work":resource_policy().max_work.to_string()},
        "staking":{"initial_height":c.initial_height,"protocol_minimum":c.protocol_minimum,"trust_seconds":c.trust_seconds,"evidence_seconds":c.evidence_seconds,"unbonding_seconds":c.unbonding_seconds,"local_profile_hex":hex::encode(c.local_profile)}})
}

#[test]
fn s06_p8_registered_accounts_do_not_appoint_financial_members() {
    let f = fixture_p8();
    let s = &f.state;
    let pools = s.genesis.partition().pools();
    assert_eq!(pools.len(), 5);
    assert_eq!(s.current().len(), 4);
    let paused = pools.iter().find(|p| p.registration.paused).unwrap();
    assert!(!paused.selected);
    assert!(paused.self_bond > 0 && paused.delegation > 0 && paused.power > 0);
    assert!(
        s.current()
            .iter()
            .all(|p| p.pool != paused.registration.pool)
    );
    let value = descriptor_value(f);
    let parse = |v: &Value| {
        let raw = cec_core::cj::encode(v).unwrap();
        crate::NetworkDescriptor::parse_nam(
            &raw,
            &s.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&raw),
        )
    };
    let descriptor = parse(&value).unwrap();
    assert!(!descriptor.network_admission_allowed());
    let roster = crate::cec_roster(&descriptor, Some(s), 1).unwrap();
    assert_eq!(roster.keys().count(), 4);
    for (i, member) in descriptor.members().iter().enumerate() {
        let power = s
            .current()
            .into_iter()
            .find(|p| p.consensus == member.comet_public_key)
            .unwrap();
        assert_eq!(roster.power(i as u32), power.power);
    }
    let raw = cec_core::cj::encode(&value).unwrap();
    let ledger = crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &raw,
        s.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: f.trust,
            descriptor: crate::descriptor_digest(&raw),
        },
    )
    .unwrap();
    // The fifth registration has a genuinely authenticated consensus PoP.
    // Valid Ed25519 signatures by that same key still cannot sign as any
    // financial member, appoint a fifth member or replace a quorum participant.
    let paused_key = SigningKey::from_bytes(&[61; 32]);
    assert_eq!(
        paused_key.verifying_key().to_bytes(),
        paused.registration.consensus
    );
    for phase in [
        cec_core::wire::Phase::Reserve,
        cec_core::wire::Phase::Publish,
    ] {
        let tx = [171; 32];
        let message = roster.statement(&ledger.context(), phase, tx);
        let votes = (0..4)
            .map(|i| cec_core::certificate::Vote {
                phase,
                tx,
                signer: i,
                signature: SigningKey::from_bytes(&[100 + i as u8; 32])
                    .sign(&message)
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        let certificate = cec_core::certificate::Certificate::collect(
            &ledger.context(),
            &roster,
            phase,
            tx,
            &votes,
        )
        .unwrap();
        certificate.verify(&ledger.context(), &roster).unwrap();
        let signature = paused_key.sign(&message);
        paused_key
            .verifying_key()
            .verify_strict(&message, &signature)
            .unwrap();
        for signer in [0, 4] {
            let unauthorized = cec_core::certificate::Vote {
                phase,
                tx,
                signer,
                signature: signature.to_bytes(),
            };
            assert!(
                roster
                    .verify_vote(&ledger.context(), &unauthorized)
                    .is_err()
            );
            let mut substituted = votes.clone();
            substituted[0] = unauthorized;
            assert!(
                cec_core::certificate::Certificate::collect(
                    &ledger.context(),
                    &roster,
                    phase,
                    tx,
                    &substituted,
                )
                .is_err()
            );
        }
    }
    let mut wrong = value.clone();
    wrong["roster"][0]["comet_public_key_hex"] = json!(hex::encode(paused.registration.consensus));
    assert!(parse(&wrong).is_err());
    let mut wrong = value.clone();
    wrong["roster"][0]["cec_public_key_hex"] = json!(hex::encode(paused.registration.consensus));
    assert!(parse(&wrong).is_err());
    let mut wrong = value.clone();
    let mut extra = wrong["roster"][0].clone();
    extra["comet_public_key_hex"] = json!(hex::encode(paused.registration.consensus));
    extra["cec_public_key_hex"] = json!(hex::encode(
        SigningKey::from_bytes(&[110; 32])
            .verifying_key()
            .to_bytes()
    ));
    extra["transport_peer_id"] = json!(
        libp2p_identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string()
    );
    wrong["roster"].as_array_mut().unwrap().push(extra);
    assert!(parse(&wrong).is_err());
    let mut wrong = value.clone();
    wrong["roster"].as_array_mut().unwrap().pop();
    assert!(parse(&wrong).is_err());

    for (schema, profile) in [
        ("cec-network-dpos-s05-p2-core-v1", commission_core_profile()),
        (
            "cec-network-dpos-s05-p4-core-v1",
            financial_handover_core_profile(),
        ),
        (
            "cec-network-dpos-s05-p3-local-v1",
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p5-local-v1",
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p6-local-v1",
            cec_core::pndr_s28_capacity::DposP6Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p7-local-v1",
            cec_core::pndr_s28_capacity::DposP7Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p9-local-v1",
            cec_core::pndr_s28_capacity::DposP9Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p10-local-v1",
            cec_core::pndr_s28_capacity::DposP10Local::identity(),
        ),
        (
            "cec-network-dpos-s05-p11-local-v1",
            cec_core::pndr_s28_capacity::DposP11Local::identity(),
        ),
    ] {
        let mut live = value.clone();
        live["schema_version"] = json!(schema);
        live["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(parse(&live).is_err(), "extra pool accepted by {schema}");
        if profile != commission_core_profile() {
            let mut config = s.config;
            config.local_profile = profile;
            assert!(State::initialize(&s.genesis, &f.trust, config).is_err());
        }
    }

    // State snapshots independently enforce original selected IDs and key
    // bindings; descriptor validity alone cannot substitute the paused key.
    let mut wrong = s.clone();
    wrong.current[0].pool = paused.registration.pool;
    wrong.current[0].consensus = paused.registration.consensus;
    wrong.current.sort_by_key(|p| p.pool);
    assert!(wrong.validate().is_err());
    let mut wrong = s.clone();
    wrong.current.push(Power {
        pool: paused.registration.pool,
        consensus: paused.registration.consensus,
        power: 1,
    });
    wrong.current.sort_by_key(|p| p.pool);
    assert!(wrong.validate().is_err());
    let mut wrong = s.clone();
    wrong.history.get_mut(&1).unwrap().pop();
    assert!(wrong.validate().is_err());
    let bytes = s.encode().unwrap();
    let reopened = State::decode(&s.genesis, &f.trust, s.config, &bytes).unwrap();
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert_eq!(reopened.pool_ids().len(), 5);
    assert_eq!(reopened.current(), s.current());

    let mut s = s.clone();
    block(&mut s, 1, 4_000_000);
    assert_eq!(s.funding_record(1).unwrap().allocations.len(), 4);
    assert!(
        !s.funding_record(1)
            .unwrap()
            .allocations
            .contains_key(&paused.registration.pool)
    );
    assert_eq!(
        s.diagnostics_for(paused.registration.pool)
            .unwrap()
            .funded_rewards,
        0
    );
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
}

#[test]
fn s06_p8_capacity_counts_accounts_separately_from_four_authorities() {
    let f = fixture_p8();
    let s = &f.state;
    let entitlements = s.genesis.partition().entitlements().len();
    let bound = codec::capacity_bytes(5, entitlements, 4, s.config.epoch_blocks()).unwrap();
    assert_eq!(s.maximum_encoded_bytes().unwrap(), bound);
    assert_eq!(
        bound - codec::capacity_bytes(4, entitlements, 4, s.config.epoch_blocks()).unwrap(),
        268
    );
    assert!(bound < codec::capacity_bytes(5, entitlements, 5, s.config.epoch_blocks()).unwrap());
    assert!(bound <= MAX_STATE_BYTES);
    assert!(codec::capacity_bytes(5, entitlements, 6, s.config.epoch_blocks()).is_err());
    assert!(
        codec::capacity_bytes(MAX_CLAIMS + 1, entitlements, 4, s.config.epoch_blocks()).is_err()
    );
    assert!(codec::capacity_bytes(5, MAX_CLAIMS + 1, 4, s.config.epoch_blocks()).is_err());
    assert!(codec::capacity_bytes(5, entitlements, 0, s.config.epoch_blocks()).is_err());
    eprintln!("S06-P8 capacity: registered=5 effective=4 staking_bound={bound}");
}
