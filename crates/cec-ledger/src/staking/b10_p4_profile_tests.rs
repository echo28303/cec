//! Source-independent creation/restore/permit checks; no native or financial signing.
use super::*;
use cec_core::{cj, pndr_dpos_b10_p4_binding as selected};
use serde_json::json;

#[test]
fn b10_p4_profile_creation_restore_and_crossed_selection_refusal() {
    let fixture = build_fixture_count(0, false, selected::MEMBERS);
    let mut config = fixture.state.config;
    config.local_profile = selected::profile();
    config.trust_seconds = TRUST_SECONDS;
    config.evidence_seconds = EVIDENCE_SECONDS;
    config.unbonding_seconds = UNBONDING_SECONDS;
    let state = State::initialize(&fixture.state.genesis, &fixture.trust, config).unwrap();
    assert!(config.admission_deadlines_p4());
    assert_eq!(config.epoch_blocks(), selected::EPOCH_BLOCKS);
    assert_eq!(
        config.admission_marker_limit(),
        selected::MAX_ADMISSION_MARKERS
    );
    assert_eq!(state.max_native_height(), selected::MAX_NATIVE_HEIGHT);
    let bytes = state.encode().unwrap();
    let restored = State::decode(&state.genesis, &fixture.trust, config, &bytes).unwrap();
    assert_eq!(restored.encode().unwrap(), bytes);
    for profile in [
        cec_core::pndr_dpos_b10_binding::profile(),
        cec_core::pndr_dpos_b10_p2_binding::profile(),
        cec_core::pndr_dpos_b10_p3_binding::profile(),
        cec_core::pndr_dpos_b10_p3_f1_binding::profile(),
    ] {
        let mut crossed = config;
        crossed.local_profile = profile;
        assert!(State::decode(&state.genesis, &fixture.trust, crossed, &bytes).is_err());
    }

    let artifacts = nam_artifacts();
    let roster = state.genesis.partition().pools().iter().enumerate().map(|(index, pool)| {
        let key = SigningKey::from_bytes(&[81 + index as u8; 32]);
        json!({"cec_public_key_hex":hex::encode(key.verifying_key().as_bytes()),
            "comet_public_key_hex":hex::encode(pool.registration.consensus),
            "transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()})
    }).collect::<Vec<_>>();
    let mut descriptor = json!({"schema_version":selected::DESCRIPTOR_SCHEMA,
        "genesis_artifact":hex::encode(state.genesis.artifact_identity()),
        "profile_id":hex::encode(artifacts.identity()),"roster":roster,
        "staking":{"initial_height":1,"protocol_minimum":config.protocol_minimum,
            "trust_seconds":TRUST_SECONDS,"evidence_seconds":EVIDENCE_SECONDS,
            "unbonding_seconds":UNBONDING_SECONDS,"local_profile_hex":hex::encode(selected::profile())},
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,
            "max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":16*1024*1024,"max_work":"33554432"}});
    let crypto = cec_crypto::NativeCrypto::new();
    let initialize = |value: &serde_json::Value| {
        let raw = cj::encode(value).unwrap();
        crate::Ledger::initialize_nam(
            &crypto,
            artifacts.clone(),
            &raw,
            state.genesis.bytes(),
            &crate::InitializationTrust {
                genesis: fixture.trust.clone(),
                descriptor: crate::descriptor_digest(&raw),
            },
        )
    };
    let mut ledger = initialize(&descriptor).unwrap();
    assert!(ledger.descriptor().dpos_b10_conditional_local());
    assert!(ledger.descriptor().dpos_b10_owner_caller());
    assert!(ledger.descriptor().nam_fee_local());
    assert!(!ledger.descriptor().network_admission_allowed());
    let permit = json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,
        "local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),"proof_profile_id_hex":hex::encode(artifacts.identity()),
        "genesis_artifact_hex":hex::encode(state.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(ledger.descriptor().nam_context().policy),
        "descriptor_id_hex":hex::encode(crate::descriptor_digest(ledger.descriptor().bytes())),
        "owner_root":format!("{}/owner",selected::RUN_ROOT),"owner_key_hex":hex::encode([11;32]),
        "nodes":[{"api_address":"127.0.0.1:41001"}]});
    for (field, value) in [
        (
            "schema_version",
            json!(cec_core::pndr_dpos_b10_p3_binding::AUTHORIZATION_SCHEMA),
        ),
        (
            "run_root",
            json!(cec_core::pndr_dpos_b10_p3_binding::RUN_ROOT),
        ),
        (
            "local_profile_hex",
            json!(hex::encode(cec_core::pndr_dpos_b10_p3_binding::profile())),
        ),
        (
            "owner_root",
            json!(format!(
                "{}/owner",
                cec_core::pndr_dpos_b10_p3_binding::RUN_ROOT
            )),
        ),
    ] {
        let mut crossed = permit.clone();
        crossed[field] = value;
        assert!(
            ledger
                .authorize_dpos_b10_conditional_local(&cj::encode(&crossed).unwrap())
                .is_err()
        );
    }
    ledger
        .authorize_dpos_b10_conditional_local(&cj::encode(&permit).unwrap())
        .unwrap();
    #[cfg(feature = "pndr-local-network-candidate")]
    assert!(ledger.descriptor().network_admission_allowed());
    // Parsing and independent restore do not inherit operational authorization.
    let recreated = initialize(&descriptor).unwrap();
    assert!(!recreated.descriptor().network_admission_allowed());
    for (schema, profile) in [
        (
            selected::DESCRIPTOR_SCHEMA,
            cec_core::pndr_dpos_b10_p3_binding::profile(),
        ),
        (
            cec_core::pndr_dpos_b10_p3_binding::DESCRIPTOR_SCHEMA,
            selected::profile(),
        ),
    ] {
        descriptor["schema_version"] = json!(schema);
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(initialize(&descriptor).is_err());
    }
}
