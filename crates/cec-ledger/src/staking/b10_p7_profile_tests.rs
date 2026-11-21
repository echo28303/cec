//! Source-independent creation/restore/permit checks; no native or financial signing.
use super::*;
use cec_core::{cj, pndr_dpos_b10_p7_binding as selected};
use serde_json::json;

#[test]
fn b10_p7_current_selection_dispatch_and_independent_permit() {
    let fixture = build_fixture_schedule_policy(
        0,
        false,
        selected::MEMBERS,
        false,
        2,
        gp::Schedule {
            origin_height: 10,
            interval_blocks: 172800,
        },
        cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage::from_terms(selected::RESOURCE_WEIGHTS),
            max_public_bytes: selected::MAX_PUBLIC_BYTES,
            max_work: selected::MAX_WORK,
        },
    );
    let mut config = fixture.state.config;
    config.local_profile = selected::profile();
    config.trust_seconds = TRUST_SECONDS;
    config.evidence_seconds = EVIDENCE_SECONDS;
    config.unbonding_seconds = UNBONDING_SECONDS;
    let state = State::initialize(&fixture.state.genesis, &fixture.trust, config).unwrap();
    assert!(config.integrated_admission());
    assert!(!config.admission_deadlines_p2());
    assert!(!config.admission_deadlines_p3());
    assert!(!config.admission_deadlines_p4());
    assert!(!config.admission_deadlines_p5());
    assert_eq!(config.epoch_blocks(), selected::EPOCH_BLOCKS);
    assert_eq!(
        config.admission_marker_limit(),
        selected::MAX_ADMISSION_MARKERS
    );
    assert_eq!(state.max_native_height(), selected::FIRST_WINDOW_MAX_HEIGHT);
    assert_eq!(state.lifetime_native_height(), selected::MAX_NATIVE_HEIGHT);
    let bytes = state.encode().unwrap();
    let restored = State::decode(&state.genesis, &fixture.trust, config, &bytes).unwrap();
    assert_eq!(restored.encode().unwrap(), bytes);
    for profile in [
        cec_core::pndr_dpos_b10_p6_binding::profile(),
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
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":selected::MAX_PUBLIC_BYTES,"max_work":selected::MAX_WORK.to_string()}});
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
    for name in descriptor.as_object().unwrap().keys() {
        let mut missing = descriptor.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(initialize(&missing).is_err());
    }
    let mut unknown = descriptor.clone();
    unknown["allowed"] = json!(true);
    assert!(initialize(&unknown).is_err());
    let mut unsupported = descriptor.clone();
    unsupported["schema_version"] = json!("cec-network-dpos-b10-lifetime-inactive-v2");
    assert!(initialize(&unsupported).is_err());
    for (field, value) in [
        ("max_transaction_bytes", selected::MAX_TRANSACTION_BYTES),
        ("max_frame_bytes", selected::MAX_FRAME_BYTES),
        ("max_checkpoint_bytes", selected::MAX_CHECKPOINT_BYTES),
        (
            "max_checkpoint_transactions",
            selected::MAX_CHECKPOINT_TRANSACTIONS,
        ),
    ] {
        for changed in [value - 1, value + 1] {
            let mut crossed = descriptor.clone();
            crossed["consensus_limits"][field] = json!(changed);
            assert!(initialize(&crossed).is_err());
        }
    }
    let mut stranded = descriptor.clone();
    stranded["consensus_limits"]["max_checkpoint_transactions"] = json!(1);
    assert!(initialize(&stranded).is_err());
    for (name, value) in [
        ("max_public_bytes", json!(selected::MAX_PUBLIC_BYTES - 1)),
        ("max_public_bytes", json!(selected::MAX_PUBLIC_BYTES + 1)),
        ("max_work", json!((selected::MAX_WORK - 1).to_string())),
        ("max_work", json!((selected::MAX_WORK + 1).to_string())),
        ("weights", json!([1, 1, 1, 1, 1, 1, 2])),
    ] {
        let mut crossed = descriptor.clone();
        crossed["resource_policy"][name] = value;
        assert!(initialize(&crossed).is_err());
    }
    // Exercise the closed selection independently of genesis-policy mismatch,
    // so a generic context refusal cannot conceal a weakened resource check.
    let limits = crate::descriptor::Limits {
        max_transaction_bytes: selected::MAX_TRANSACTION_BYTES,
        max_frame_bytes: selected::MAX_FRAME_BYTES,
        max_checkpoint_bytes: selected::MAX_CHECKPOINT_BYTES,
        max_checkpoint_transactions: selected::MAX_CHECKPOINT_TRANSACTIONS,
    };
    let policy = cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage::from_terms(selected::RESOURCE_WEIGHTS),
        max_public_bytes: selected::MAX_PUBLIC_BYTES,
        max_work: selected::MAX_WORK,
    };
    assert_eq!(policy.id().unwrap(), selected::RESOURCE_POLICY_ID);
    crate::descriptor::check_integrated_resources(limits, policy).unwrap();
    for delta in [-1_i64, 1] {
        let mut changed = policy;
        changed.max_public_bytes = (policy.max_public_bytes as i64 + delta) as u64;
        assert!(crate::descriptor::check_integrated_resources(limits, changed).is_err());
        let mut changed = policy;
        changed.max_work = (policy.max_work as i128 + delta as i128) as u128;
        assert!(crate::descriptor::check_integrated_resources(limits, changed).is_err());
    }
    let mut changed = policy;
    changed.weights.output_appends += 1;
    assert!(crate::descriptor::check_integrated_resources(limits, changed).is_err());
    let mut ledger = initialize(&descriptor).unwrap();
    // Read-only checks and retained snapshots share the exact selected state.
    // A hypothetical mutable overlay must detach before changing its phase;
    // it cannot alter the selected ledger or another retained snapshot.
    {
        use crate::state_view::{MemoryView, StateView};
        let retained = ledger.clone();
        assert!(std::ptr::eq(
            StateView::staking(&MemoryView { ledger: &ledger }).unwrap(),
            retained.staking().unwrap(),
        ));
        let before = retained.staking().unwrap().encode().unwrap();
        let mut overlay = ledger.clone();
        std::sync::Arc::make_mut(overlay.state.staking.as_mut().unwrap())
            .begin_commission_proposal(1)
            .unwrap();
        assert_eq!(overlay.staking().unwrap().height(), 1);
        assert_eq!(ledger.staking().unwrap().height(), 0);
        assert_eq!(retained.staking().unwrap().encode().unwrap(), before);
        assert!(!std::ptr::eq(
            overlay.staking().unwrap(),
            ledger.staking().unwrap(),
        ));
    }
    assert!(ledger.descriptor().dpos_b10_lifetime_local());
    assert!(!ledger.descriptor().dpos_b10_integrated_local());
    assert!(ledger.descriptor().dpos_b10_unified_local());
    assert!(config.bounded_lifetime());
    assert!(!ledger.descriptor().dpos_b10_local());
    assert!(!ledger.descriptor().dpos_b10_owner_local());
    assert!(!ledger.descriptor().dpos_b10_conditional_local());
    assert!(!ledger.descriptor().dpos_b10_swap_local());
    assert!(!ledger.descriptor().dpos_b10_supply_vesting_local());
    assert!(ledger.descriptor().dpos_b10_owner_caller());
    assert!(ledger.descriptor().swaps_enabled());
    assert!(ledger.descriptor().nam_fee_local());
    assert!(!ledger.descriptor().network_admission_allowed());
    assert_eq!(
        ledger.descriptor().dpos_b10_integrated_fresh_work_limit(),
        None
    );
    assert_eq!(
        ledger.descriptor().dpos_b10_unified_fresh_work_limit(),
        Some(2)
    );
    use cec_nam::operation::{AdmissionPolicy, Body, Candidate, Kind};
    {
        use cec_core::pndr_dpos_b10_a7_binding as a7;
        let parse = |value: &serde_json::Value| {
            let raw = cj::encode(value).unwrap();
            crate::NetworkDescriptor::parse_nam(
                &raw,
                &state.genesis,
                artifacts.clone(),
                crate::descriptor_digest(&raw),
            )
        };
        let mut live = descriptor.clone();
        live["schema_version"] = json!(a7::DESCRIPTOR_SCHEMA);
        assert!(parse(&live).is_err());
        live["staking"]["local_profile_hex"] = json!(hex::encode(a7::profile()));
        let a7_descriptor = parse(&live).unwrap();
        assert!(a7_descriptor.dpos_b10_a7_live_local());
        assert!(a7_descriptor.dpos_b10_retained_frontier_local());
        assert!(!a7_descriptor.network_admission_allowed());
        assert_eq!(a7_descriptor.staking_config().unwrap().epoch_blocks(), 5);
        live["schema_version"] =
            json!(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_DESCRIPTOR_SCHEMA);
        assert!(parse(&live).is_err());

        use cec_core::pndr_dpos_b10_a8_binding as a8;
        live["schema_version"] = json!(a8::DESCRIPTOR_SCHEMA);
        assert!(parse(&live).is_err());
        live["staking"]["local_profile_hex"] = json!(hex::encode(a8::profile()));
        let a8_descriptor = parse(&live).unwrap();
        assert!(a8_descriptor.dpos_b10_a8_live_local());
        assert!(!a8_descriptor.dpos_b10_a7_live_local());
        assert!(a8_descriptor.dpos_b10_retained_frontier_local());
        assert!(!a8_descriptor.network_admission_allowed());
        assert_eq!(a8_descriptor.staking_config().unwrap().epoch_blocks(), 5);
        assert_eq!(a8_descriptor.members().len(), 4);
        live["schema_version"] = json!(a7::DESCRIPTOR_SCHEMA);
        assert!(parse(&live).is_err());

        use cec_core::dpos_s01_candidate as s01;
        live["schema_version"] = json!(s01::DESCRIPTOR_SCHEMA);
        assert!(parse(&live).is_err());
        live["staking"]["local_profile_hex"] = json!(hex::encode(s01::profile()));
        assert!(parse(&live).is_err());
        let [entrant, financial, successor, operator] =
            [173, 174, 175, 176].map(|seed| SigningKey::from_bytes(&[seed; 32]));
        live["s01_membership"] = json!({
            "entrant_consensus_key_hex": hex::encode(entrant.verifying_key().as_bytes()),
            "financial_key_hex": hex::encode(financial.verifying_key().as_bytes()),
            "successor_consensus_key_hex": hex::encode(successor.verifying_key().as_bytes()),
            "operator_key_hex": hex::encode(operator.verifying_key().as_bytes()),
        });
        let s01_descriptor = parse(&live).unwrap();
        let genesis_pool = &state.genesis.partition().pools()[0].registration;
        for invalid in [
            json!(hex::encode([0; 32])),
            live["s01_membership"]["entrant_consensus_key_hex"].clone(),
            live["roster"][0]["cec_public_key_hex"].clone(),
            json!(hex::encode(genesis_pool.consensus)),
            json!(hex::encode(genesis_pool.operator)),
            json!(hex::encode(
                state.genesis.allocations().bootstrap().admission_key
            )),
        ] {
            let mut crossed = live.clone();
            crossed["s01_membership"]["financial_key_hex"] = invalid;
            assert!(parse(&crossed).is_err());
        }
        let mut crossed = live.clone();
        crossed["s01_membership"]["extra"] = json!(false);
        assert!(parse(&crossed).is_err());
        crossed = live.clone();
        let different_operator = SigningKey::from_bytes(&[177; 32]);
        crossed["s01_membership"]["operator_key_hex"] =
            json!(hex::encode(different_operator.verifying_key().as_bytes()));
        assert_ne!(
            parse(&crossed).unwrap().configuration_id(),
            s01_descriptor.configuration_id()
        );
        crossed = live.clone();
        crossed["schema_version"] = json!(a8::DESCRIPTOR_SCHEMA);
        crossed["staking"]["local_profile_hex"] = json!(hex::encode(a8::profile()));
        assert!(parse(&crossed).is_err());
        assert!(s01_descriptor.dpos_s01_candidate());
        assert!(s01_descriptor.dpos_b10_live_membership_local());
        assert!(s01_descriptor.dpos_b10_retained_frontier_local());
        assert!(!s01_descriptor.dpos_b10_a8_live_local());
        assert!(!s01_descriptor.network_admission_allowed());
        assert_eq!(s01_descriptor.retained_evaluation_height_limit(), None);
        assert_eq!(s01_descriptor.staking_config().unwrap().epoch_blocks(), 5);
        assert!(s01_descriptor.nam_fee_local());
        assert!(s01_descriptor.admission_kind_supported(&Kind::Transfer));
        assert!(!s01_descriptor.conditional_admission());
        assert!(a8_descriptor.conditional_admission());
        assert!(a8_descriptor.s01_membership().is_none());
        crate::fee_market::assert_s01_acceleration_group_refusal(
            &ledger,
            &s01_descriptor,
            &a8_descriptor,
            &crypto,
        );
        assert_synthetic_selected_membership(
            &ledger,
            &s01_descriptor,
            &crypto,
            [&entrant, &financial, &successor, &operator],
        );

        use cec_core::dpos_s02_candidate as s02;
        let mut successor_descriptor = live.clone();
        successor_descriptor["schema_version"] = json!(s02::DESCRIPTOR_SCHEMA);
        assert!(parse(&successor_descriptor).is_err());
        successor_descriptor["staking"]["local_profile_hex"] = json!(hex::encode(s02::profile()));
        assert!(parse(&successor_descriptor).is_err());
        let membership = successor_descriptor.as_object_mut().unwrap().remove("s01_membership").unwrap();
        successor_descriptor["s02_membership"] = membership;
        let s02_descriptor = parse(&successor_descriptor).unwrap();
        assert!(s02_descriptor.dpos_s02_candidate());
        assert!(!s02_descriptor.dpos_s01_candidate());
        assert!(s02_descriptor.dpos_b10_live_membership_local());
        assert!(s02_descriptor.dpos_b10_retained_frontier_local());
        assert!(!s02_descriptor.network_admission_allowed());
        assert_eq!(s02_descriptor.staking_config().unwrap().epoch_blocks(), 5);
        assert_ne!(s02_descriptor.configuration_id(), s01_descriptor.configuration_id());
        assert!(s02_descriptor.s01_membership().is_none());
        assert!(s02_descriptor.fee_acceleration_allowed());
        assert!(s02_descriptor.conditional_admission());
        assert!(s02_descriptor.admission_kind_supported(&Kind::FeeContribution {
            target: [1; 32],
            exclusion: [2; 32],
        }));
        assert_eq!(s02_descriptor.retained_evaluation_height_limit(), None);
        assert_synthetic_selected_membership(
            &ledger,
            &s02_descriptor,
            &crypto,
            [&entrant, &financial, &successor, &operator],
        );

        let mut control = Candidate {
            body: Body {
                context: a7_descriptor.nam_context().clone(),
                admission: AdmissionPolicy::HistoricalNam2,
                root: FieldBytes::new([0; 32]).unwrap(),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::DposAdmin { statement: vec![] },
            },
            proof: vec![1],
            signature: None,
        };
        assert!(matches!(
            a7_descriptor.check_payment_kind(&control),
            Err(crate::LedgerError::UnsupportedKind)
        ));
        for policy in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(7),
        ] {
            control.body.admission = policy;
            // Both NAM3 forms reach the owning admin decoder, which rejects
            // the deliberately malformed statement before any effect.
            assert!(matches!(
                a7_descriptor.check_payment_kind(&control),
                Err(crate::LedgerError::Nam(_))
            ));
        }
    }
    // DATA dispatch checks deliberately retain malformed statements: reaching
    // their real decoder proves selection does not bypass grammar or proofs.
    let kinds = vec![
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
    for kind in &kinds {
        assert!(ledger.descriptor().admission_kind_supported(kind));
        let field = |n| {
            let mut b = [0; 32];
            b[0] = n;
            FieldBytes::new(b).unwrap()
        };
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(7),
        ] {
            let candidate = Candidate {
                body: Body {
                    context: ledger.descriptor().nam_context().clone(),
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
            let result = ledger.descriptor().check_payment_kind(&candidate);
            assert!(!matches!(result, Err(crate::LedgerError::UnsupportedKind)));
            // Every current family rejects the old implicit grammar before decoding.
            let mut old = candidate.clone();
            old.body.admission = AdmissionPolicy::HistoricalNam2;
            assert!(matches!(
                ledger.descriptor().check_payment_kind(&old),
                Err(crate::LedgerError::UnsupportedKind)
            ));
            // Syntactic dispatch alone cannot establish a genuine payment.
            assert!(
                ledger
                    .verify_payment_admission(&crypto, &candidate.encode().unwrap_or_default())
                    .is_err()
            );
        }
    }
    let reward = Kind::NativeReward {
        eligible_index: 1,
        amount: 1,
    };
    assert!(!ledger.descriptor().admission_kind_supported(&reward));
    let area = std::env::temp_dir().join(format!(
        "cec-b10-p7-selection-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&area).unwrap();
    let area = std::fs::canonicalize(area).unwrap();
    let root = area.to_str().unwrap();
    let permit = json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":root,
        "local_profile_hex":hex::encode(selected::profile()),"network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),"proof_profile_id_hex":hex::encode(artifacts.identity()),"genesis_artifact_hex":hex::encode(state.genesis.artifact_identity()),"resource_policy_id_hex":hex::encode(ledger.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(crate::descriptor_digest(ledger.descriptor().bytes())),"owner_root":format!("{root}/owner"),"owner_key_hex":hex::encode([11;32]),"claimant_root":format!("{root}/claimant"),"claimant_key_hex":hex::encode([12;32]),"nodes":[{"api_address":"127.0.0.1:41001"}]});
    for name in permit.as_object().unwrap().keys() {
        let mut missing = permit.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(
            ledger
                .authorize_dpos_b10_lifetime_local(&cj::encode(&missing).unwrap(), &area)
                .is_err()
        );
    }
    for (name, value) in [
        (
            "schema_version",
            json!(cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA),
        ),
        (
            "local_profile_hex",
            json!(hex::encode(cec_core::pndr_dpos_b10_p5_binding::profile())),
        ),
        ("run_root", json!(selected::RUN_ROOT)),
        ("claimant_key_hex", json!(hex::encode([11; 32]))),
        ("claimant_root", json!(format!("{root}/owner"))),
        ("network_id_hex", json!(hex::encode([0; 32]))),
        ("nodes", json!([{"api_address":"0.0.0.0:41001"}])),
    ] {
        let mut crossed = permit.clone();
        crossed[name] = value;
        assert!(
            ledger
                .authorize_dpos_b10_lifetime_local(&cj::encode(&crossed).unwrap(), &area)
                .is_err()
        );
    }
    let mut unknown = permit.clone();
    unknown["verified"] = json!(true);
    assert!(
        ledger
            .authorize_dpos_b10_lifetime_local(&cj::encode(&unknown).unwrap(), &area)
            .is_err()
    );
    let canonical = cj::encode(&permit).unwrap();
    assert!(ledger.authorize_dpos_b10_swap_local(&canonical).is_err());
    assert!(
        ledger
            .authorize_dpos_b10_integrated_local(&canonical, &area)
            .is_err()
    );
    let mut noncanonical = canonical.clone();
    noncanonical.push(b' ');
    assert!(
        ledger
            .authorize_dpos_b10_lifetime_local(&noncanonical, &area)
            .is_err()
    );
    let duplicate = String::from_utf8(canonical.clone()).unwrap().replacen(
        "{",
        "{\"run_root\":\"/crossed\",",
        1,
    );
    assert!(
        ledger
            .authorize_dpos_b10_lifetime_local(duplicate.as_bytes(), &area)
            .is_err()
    );
    ledger
        .authorize_dpos_b10_lifetime_local(&canonical, &area)
        .unwrap();
    assert!(ledger.descriptor().network_admission_allowed());
    let a = ledger.descriptor().local_pndr_authorization().unwrap();
    assert_eq!(
        a.b10_swap_owner([12; 32]),
        Some(format!("{root}/claimant").as_str())
    );
    assert_eq!(a.b10_swap_owner([13; 32]), None);
    assert!(
        !initialize(&descriptor)
            .unwrap()
            .descriptor()
            .network_admission_allowed()
    );
    // An independently selected second unsigned root changes no semantic identity.
    let second = area.join("second");
    std::fs::create_dir(&second).unwrap();
    assert!(
        ledger
            .authorize_dpos_b10_lifetime_local(&canonical, &second)
            .is_err()
    );
    let mut second_permit = permit.clone();
    let second_root = second.to_str().unwrap();
    for (name, value) in [
        ("run_root", second_root.to_owned()),
        ("owner_root", format!("{second_root}/owner")),
        ("claimant_root", format!("{second_root}/claimant")),
    ] {
        second_permit[name] = json!(value);
    }
    let mut second_ledger = initialize(&descriptor).unwrap();
    second_ledger
        .authorize_dpos_b10_lifetime_local(&cj::encode(&second_permit).unwrap(), &second)
        .unwrap();
    assert_eq!(second_ledger.context(), ledger.context());
    for (schema, profile) in [
        (
            selected::DESCRIPTOR_SCHEMA,
            cec_core::pndr_dpos_b10_p6_binding::profile(),
        ),
        (
            cec_core::pndr_dpos_b10_p6_binding::DESCRIPTOR_SCHEMA,
            selected::profile(),
        ),
        (
            selected::DESCRIPTOR_SCHEMA,
            cec_core::pndr_dpos_b10_p5_binding::profile(),
        ),
        (
            cec_core::pndr_dpos_b10_p5_binding::DESCRIPTOR_SCHEMA,
            selected::profile(),
        ),
    ] {
        descriptor["schema_version"] = json!(schema);
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        assert!(initialize(&descriptor).is_err());
    }
    std::fs::remove_dir_all(&area).unwrap();
}

fn assert_synthetic_selected_membership(
    ledger: &crate::Ledger,
    descriptor: &crate::NetworkDescriptor,
    crypto: &cec_crypto::NativeCrypto,
    [entrant, financial, successor, operator]: [&SigningKey; 4],
) {
    use cec_nam::{
        dpos::admin::{ControlAction, ControlRequest},
        operation::{AdmissionPolicy, Body, Candidate, Kind},
    };
    let key = |signer: &SigningKey| signer.verifying_key().to_bytes();
    let unrelated = SigningKey::from_bytes(&[177; 32]);
    let context = descriptor.retirement_context(ledger.staking().unwrap());
    let pool = |admin| gp::stable_pool_id(context.network, admin);
    let selected = descriptor.synthetic_membership().unwrap();
    assert_eq!(selected.entrant_consensus_key, key(entrant));
    assert_eq!(selected.financial_key, key(financial));
    assert_eq!(selected.successor_consensus_key, key(successor));
    assert_eq!(selected.operator_key, key(operator));
    assert_eq!(selected.pool, pool(key(operator)));

    let registration = |admin, native| gp::Registration {
        pool: pool(admin),
        operator: admin,
        consensus: native,
        financial_owner: scalar(9),
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: 2,
        metadata: String::new(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let selected_origin = registration(key(operator), key(entrant));
    let other_origin = registration(key(&unrelated), key(entrant));
    let register = |registration| ControlAction::Register {
        registration,
        consensus_pop: [0; 64],
    };
    let enroll = |financial_key| ControlAction::FinancialEnroll {
        financial_key,
        possession: [0; 64],
    };
    let rotate = |old_key, new_key| ControlAction::RotateConsensus {
        old_key,
        new_key,
        possession: [0; 64],
    };
    let mut view = crate::state_view::MemoryView { ledger };
    let mut evaluator = crate::state_view::Evaluator::new(&mut view, descriptor, ledger.context());
    let mut check = |admin: &SigningKey,
                     pop: &SigningKey,
                     origin: &gp::Registration,
                     sequence,
                     action,
                     allowed: bool| {
        let mut request = ControlRequest {
            context,
            nam_context: descriptor.nam_context().identity(),
            pool: origin.pool,
            request_id: [13; 32],
            sequence,
            action,
        };
        let message = if sequence == 1 {
            request.registration_pop_message().unwrap()
        } else {
            request.possession_message().unwrap()
        };
        let signed = pop.sign(&message).to_bytes();
        match &mut request.action {
            ControlAction::Register { consensus_pop, .. } => *consensus_pop = signed,
            ControlAction::FinancialEnroll { possession, .. }
            | ControlAction::RotateConsensus { possession, .. } => *possession = signed,
            _ => unreachable!(),
        }
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(7),
        ] {
            let mut candidate = Candidate {
                body: Body {
                    admission,
                    context: descriptor.nam_context().clone(),
                    root: scalar(0),
                    nullifiers: vec![],
                    outputs: vec![],
                    fee: 0,
                    kind: Kind::DposAdmin {
                        statement: request.encode().unwrap(),
                    },
                },
                proof: vec![],
                signature: None,
            };
            candidate.signature = Some(
                admin
                    .sign(&candidate.authorization_message().unwrap())
                    .to_bytes(),
            );
            assert!(
                request
                    .verify_candidate(
                        &candidate,
                        context,
                        (sequence != 1).then_some(origin),
                        sequence
                    )
                    .is_ok()
            );
            assert_eq!(descriptor.check_payment_kind(&candidate).is_ok(), allowed);
            if !allowed {
                let bytes = candidate.encode().unwrap();
                assert!(matches!(
                    evaluator.verify(crypto, &bytes),
                    Err(crate::LedgerError::UnsupportedKind)
                ));
                if matches!(admission, AdmissionPolicy::ThroughHeight(_)) {
                    let marker = crate::admission::encode(&bytes).unwrap();
                    assert!(matches!(
                        evaluator.validate_checkpoint_entry(crypto, &marker),
                        Err(crate::LedgerError::UnsupportedKind)
                    ));
                }
            }
        }
    };
    check(
        operator,
        entrant,
        &selected_origin,
        1,
        register(selected_origin.clone()),
        true,
    );
    check(
        operator,
        &unrelated,
        &selected_origin,
        1,
        register(registration(key(operator), key(&unrelated))),
        false,
    );
    check(
        &unrelated,
        entrant,
        &other_origin,
        1,
        register(other_origin.clone()),
        false,
    );
    check(
        operator,
        financial,
        &selected_origin,
        2,
        enroll(key(financial)),
        true,
    );
    check(
        operator,
        &unrelated,
        &selected_origin,
        2,
        enroll(key(&unrelated)),
        false,
    );
    check(
        &unrelated,
        financial,
        &other_origin,
        2,
        enroll(key(financial)),
        false,
    );
    check(
        operator,
        successor,
        &selected_origin,
        3,
        rotate(key(entrant), key(successor)),
        true,
    );
    check(
        operator,
        successor,
        &selected_origin,
        3,
        rotate(key(&unrelated), key(successor)),
        false,
    );
    check(
        operator,
        &unrelated,
        &selected_origin,
        3,
        rotate(key(entrant), key(&unrelated)),
        false,
    );
    check(
        &unrelated,
        successor,
        &other_origin,
        3,
        rotate(key(entrant), key(successor)),
        false,
    );
}
