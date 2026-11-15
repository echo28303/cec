//! Source-independent creation/restore/permit checks; no native or financial signing.
use super::*;
use cec_core::{cj, pndr_dpos_b10_p5_binding as selected};
use serde_json::json;

#[test]
fn b10_p5_profile_creation_restore_and_crossed_selection_refusal() {
    let fixture = build_fixture_count(0, false, selected::MEMBERS);
    let mut config = fixture.state.config;
    config.local_profile = selected::profile();
    config.trust_seconds = TRUST_SECONDS;
    config.evidence_seconds = EVIDENCE_SECONDS;
    config.unbonding_seconds = UNBONDING_SECONDS;
    let state = State::initialize(&fixture.state.genesis, &fixture.trust, config).unwrap();
    assert!(config.admission_deadlines_p5());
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
        cec_core::pndr_dpos_b10_p4_binding::profile(),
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
    assert!(ledger.descriptor().dpos_b10_swap_local());
    assert!(ledger.descriptor().dpos_b10_owner_caller());
    assert!(ledger.descriptor().swaps_enabled());
    assert!(!ledger.descriptor().nam_fee_local());
    assert!(!ledger.descriptor().network_admission_allowed());
    // Selection is intentionally narrower than prior B10 families. Neither
    // explicit policy authorizes an ordinary transfer on the native-Swap lane.
    for admission in [
        cec_nam::operation::AdmissionPolicy::NoExpiration,
        cec_nam::operation::AdmissionPolicy::ThroughHeight(7),
    ] {
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            cec_nam::note::FieldBytes::new(bytes).unwrap()
        };
        let candidate = cec_nam::operation::Candidate {
            body: cec_nam::operation::Body {
                context: ledger.descriptor().nam_context().clone(),
                admission,
                root: field(1),
                nullifiers: vec![field(2)],
                outputs: vec![field(3)],
                fee: 1,
                kind: cec_nam::operation::Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        };
        assert!(matches!(
            ledger.descriptor().check_payment_kind(&candidate),
            Err(crate::LedgerError::UnsupportedKind)
        ));
    }
    let permit = json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,
        "local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),"proof_profile_id_hex":hex::encode(artifacts.identity()),
        "genesis_artifact_hex":hex::encode(state.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(ledger.descriptor().nam_context().policy),
        "descriptor_id_hex":hex::encode(crate::descriptor_digest(ledger.descriptor().bytes())),
        "owner_root":format!("{}/owner",selected::RUN_ROOT),"owner_key_hex":hex::encode([11;32]),
        "claimant_root":format!("{}/claimant",selected::RUN_ROOT),"claimant_key_hex":hex::encode([12;32]),
        "nodes":[{"api_address":"127.0.0.1:41001"}]});
    for field in ["claimant_root", "claimant_key_hex"] {
        let mut missing = permit.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            ledger
                .authorize_dpos_b10_swap_local(&cj::encode(&missing).unwrap())
                .is_err()
        );
    }
    for (field, value) in [
        (
            "claimant_root",
            json!(format!("{}/owner", selected::RUN_ROOT)),
        ),
        (
            "claimant_root",
            json!(format!(
                "{}/claimant",
                cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT
            )),
        ),
        ("claimant_key_hex", json!(hex::encode([0; 32]))),
        ("claimant_key_hex", json!(hex::encode([11; 32]))),
        ("owner_key_hex", json!(hex::encode([12; 32]))),
        (
            "schema_version",
            json!(cec_core::pndr_dpos_b10_p4_binding::AUTHORIZATION_SCHEMA),
        ),
        (
            "run_root",
            json!(cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT),
        ),
        (
            "local_profile_hex",
            json!(hex::encode(cec_core::pndr_dpos_b10_p4_binding::profile())),
        ),
        (
            "owner_root",
            json!(format!(
                "{}/owner",
                cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT
            )),
        ),
    ] {
        let mut crossed = permit.clone();
        crossed[field] = value;
        assert!(
            ledger
                .authorize_dpos_b10_swap_local(&cj::encode(&crossed).unwrap())
                .is_err()
        );
    }
    assert!(
        ledger
            .authorize_dpos_b10_conditional_local(&cj::encode(&permit).unwrap())
            .is_err()
    );
    ledger
        .authorize_dpos_b10_swap_local(&cj::encode(&permit).unwrap())
        .unwrap();
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        assert!(ledger.descriptor().network_admission_allowed());
        let authorization = ledger.descriptor().local_pndr_authorization().unwrap();
        assert_eq!(
            authorization.b10_owner(),
            Some(([11; 32], format!("{}/owner", selected::RUN_ROOT).as_str()))
        );
        assert_eq!(
            authorization.b10_swap_owner([11; 32]),
            Some(format!("{}/owner", selected::RUN_ROOT).as_str())
        );
        assert_eq!(
            authorization.b10_swap_owner([12; 32]),
            Some(format!("{}/claimant", selected::RUN_ROOT).as_str())
        );
        assert_eq!(authorization.b10_swap_owner([13; 32]), None);
        assert_eq!(authorization.b10_swap_owner([0; 32]), None);
    }
    // Parsing and independent restore do not inherit operational authorization.
    let recreated = initialize(&descriptor).unwrap();
    assert!(!recreated.descriptor().network_admission_allowed());
    for (schema, profile) in [
        (
            selected::DESCRIPTOR_SCHEMA,
            cec_core::pndr_dpos_b10_p4_binding::profile(),
        ),
        (
            cec_core::pndr_dpos_b10_p4_binding::DESCRIPTOR_SCHEMA,
            selected::profile(),
        ),
    ] {
        descriptor["schema_version"] = json!(schema);
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(initialize(&descriptor).is_err());
    }
}

/// Regression against the original public H0 retained before native genesis.
/// This reads existing public bytes only; it creates no genesis/proof/signature,
/// wallet, writer, network service or local authorization.
#[test]
#[ignore = "read-only exact retained P5 H0 public genesis; no fixture generation"]
fn b10_p5_retained_token_genesis_keeps_other_operation_families_closed() {
    use cec_nam::operation::{AdmissionPolicy, Body, Candidate, Kind};
    let root = std::path::Path::new(selected::RUN_ROOT);
    let raw = std::fs::read(root.join("nam-genesis.bin")).unwrap();
    let descriptor = std::fs::read(root.join("descriptor.json")).unwrap();
    let trust: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("initialization-trust.json")).unwrap())
            .unwrap();
    let id = |name: &str| crate::descriptor::hex_id(&trust[name]).unwrap();
    let trust = crate::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id("genesis_artifact"),
            proof: id("proof"),
            policy: id("policy"),
        },
        descriptor: id("descriptor"),
    };
    // The correction changes source acceptance, never the original public bytes.
    assert_eq!(
        hex::encode(trust.descriptor),
        "ca3603ed3947e94a6e1fe18c536c33deb0bef54a524134475a3fe877e98b0ec4"
    );
    assert_eq!(
        hex::encode(trust.genesis.artifact),
        "124ace81f66decb114bce631ed89a7573910998b4655a20c1e9d6647fd5df11d"
    );
    let ledger = crate::Ledger::initialize_nam(
        &cec_crypto::NativeCrypto::new(),
        nam_artifacts(),
        &descriptor,
        &raw,
        &trust,
    )
    .unwrap();
    assert_eq!(ledger.height(), 0);
    let selected = ledger.descriptor();
    assert!(selected.dpos_b10_swap_local());
    assert!(!selected.nam_fee_local());
    assert!(!selected.network_admission_allowed());
    let genesis = selected.nam_genesis();
    assert_eq!(genesis.allocations().tokens().len(), 2);
    assert!(
        genesis
            .allocations()
            .allocations()
            .iter()
            .any(|a| a.asset != cec_nam::note::NATIVE)
    );
    let issuer = SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes();
    let field = |n: u8| {
        let mut bytes = [0; 32];
        bytes[0] = n;
        cec_nam::note::FieldBytes::new(bytes).unwrap()
    };
    // DATA-only family controls. The genuine positive above authenticates the
    // complete saved genesis; these candidates test only the descriptor allowlist.
    for kind in [
        Kind::Transfer,
        Kind::FeeContribution {
            target: [5; 32],
            exclusion: [6; 32],
        },
        Kind::Register {
            asset: [7; 32],
            precision: 0,
            policy: cec_nam::supply::SupplyPolicy::IssuerManaged,
            issuer,
            nonce: 0,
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
            new_issuer: issuer,
            nonce: 1,
        },
    ] {
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(7),
        ] {
            let candidate = Candidate {
                body: Body {
                    context: selected.nam_context().clone(),
                    admission,
                    root: field(1),
                    nullifiers: vec![field(2)],
                    outputs: vec![field(3)],
                    fee: 1,
                    kind: kind.clone(),
                },
                proof: vec![1],
                signature: None,
            };
            assert!(matches!(
                selected.check_payment_kind(&candidate),
                Err(crate::LedgerError::UnsupportedKind)
            ));
        }
    }
}
