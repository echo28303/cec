//! Genuine owner proof-dispatch component cases. Synthetic independent prestates,
//! real current monetary proofs and signatures; these do not claim native finality.
use super::*;
use cec_nam::{
    note::{self, FieldBytes, Opening},
    operation::Context,
    proof::{Artifacts, NoteTree, SpendWitness},
};
use ed25519_dalek::SigningKey;

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
#[ignore = "actual retained S10 target/Reserve verification; no new proof or financial dispatch"]
fn retained_reserve_reuse_validates_original_bytes_without_recollection() {
    use std::{cell::Cell, path::PathBuf};
    let root = PathBuf::from(
        std::env::var("CEC_S10_RESERVE_READBACK_ROOT").expect("explicit retained root"),
    );
    assert_eq!(
        root,
        std::path::Path::new(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
    );
    let read =
        |name: &str| crate::pndr_owner_setup::read(&root.join(name), 3 * 1024 * 1024).unwrap();
    let snapshot: serde_json::Value =
        serde_json::from_slice(&read("fee-t-captured-snapshot.json")).unwrap();
    let payment = cec_api::decode(
        snapshot["candidate_b64"].as_str().unwrap(),
        cec_nam::operation::MAX_CANDIDATE,
    )
    .unwrap();
    let response: crate::pndr_api::Response =
        serde_json::from_slice(&read("fee-t-reserved.json")).unwrap();
    let crate::pndr_api::Response::FeeEvidence { evidence, .. } = response else {
        panic!("S10_ORIGINAL_RESERVE_EVIDENCE")
    };
    let original_rc = cec_api::decode(
        evidence.reserve_b64.as_ref().unwrap(),
        cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
    )
    .unwrap();
    let candidate = cec_nam::operation::Candidate::decode(&payment).unwrap();
    let tx = candidate.identity().unwrap();
    assert_eq!(evidence.transaction_id_hex, hex::encode(tx));
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("native/profile")).unwrap();
    let crypto = NativeCrypto::new();
    let ledger = cec_ledger::Ledger::initialize_nam(
        &crypto,
        profile.artifacts(),
        &read("native/network-descriptor.json"),
        &read("native/nam-genesis.bin"),
        profile.trust(),
    )
    .unwrap();
    // Genuine original public genesis, with the same unspent monetary root.
    // This component check creates no current-history lease or finality token.
    assert_eq!(candidate.body.root.bytes(), ledger.root());
    let validations = Cell::new(0);
    let rpc_calls = Cell::new(0);
    let validate = |payment: &[u8], rc: &[u8]| -> Result<Id> {
        validations.set(validations.get() + 1);
        let group = cec_core::conditional::FeeGroup {
            target: payment.to_vec(),
            reserve: rc.to_vec(),
            publish: None,
            additions: vec![],
        };
        let mut entry = Vec::new();
        cec_core::wire::put_bytes(
            &mut entry,
            &group.encode().map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        let checked = ledger
            .validate_checkpoint_entry(&crypto, &entry)
            .map_err(|_| WalletError::History)?;
        Ok(*checked
            .payments()
            .first()
            .ok_or(WalletError::History)?
            .tx_id())
    };
    // The fake callback is only a dispatch counter. The shared evaluator above
    // supplies real retained proof/signature verification, not this callback.
    let dispatch =
        |known: Option<&crate::pndr_api::FeeReleaseEvidence>| -> Result<cec_api::Response> {
            if let Some(known) = known {
                return retained_reserve_result(&payment, known, validate);
            }
            rpc_calls.set(rpc_calls.get() + 1);
            Err(WalletError::Io)
        };
    let reused = dispatch(Some(&evidence)).unwrap();
    let data = reused.data.unwrap();
    assert!(reused.ok);
    assert_eq!(data["tx_id_hex"], evidence.transaction_id_hex);
    assert_eq!(
        data["reserve_b64"],
        evidence.reserve_b64.as_ref().unwrap().as_str()
    );
    assert_eq!(data["status"], "RESERVED_NOT_PUBLISHED");
    assert_eq!(rpc_calls.get(), 0);
    for wrong_target in [true, false] {
        let mut bytes = original_rc.clone();
        let target_offset =
            1 + if cec_core::certificate::Certificate::authority_tag_from_bytes(&bytes)
                .unwrap()
                .is_some()
            {
                cec_core::certificate::AuthorityTag::SIZE
            } else {
                0
            };
        let offset = if wrong_target {
            target_offset
        } else {
            bytes.len() - 1
        };
        bytes[offset] ^= 1;
        let mut bad = evidence.clone();
        bad.reserve_b64 = Some(cec_api::encode(&bytes));
        assert!(matches!(dispatch(Some(&bad)), Err(WalletError::History)));
        assert_eq!(rpc_calls.get(), 0);
    }
    assert_eq!(validations.get(), 3);
    eprintln!(
        "S10 retained Reserve PASS_COMPONENT: actual original target/proof/Reserve verified at unchanged public genesis root; wrong target and corrupt signature refuse; zero financial RPC/proof/signature generation; current protected-view eligibility remains owned by ordinary continuation"
    );
}

fn quote(fee: u64) -> crate::pndr_api::Quote {
    crate::pndr_api::Quote {
        quote_id: "11".repeat(32),
        legs: vec![],
        sender_bundle_id_hex: "22".repeat(32),
        sender_policy_commitment_hex: "33".repeat(32),
        sender_bundle_generation: 1,
        network_hex: "44".repeat(32),
        config_hex: "55".repeat(32),
        profile_hex: "66".repeat(32),
        genesis_hex: "77".repeat(32),
        fee,
        memo: String::new(),
        request_id: None,
        valid_until: 100,
        service_allowance: crate::pndr_api::ServiceAllowance::Covered,
    }
}
fn field(n: u64) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(bytes).unwrap()
}
fn opening(asset: Id, amount: u64, tag: u64) -> Opening {
    Opening {
        asset,
        amount,
        owner: FieldBytes::from_field(note::owner(field(7).field()).unwrap()),
        rho: FieldBytes::from_field(field(tag).field()),
    }
}
fn dispatch(
    artifacts: std::sync::Arc<Artifacts>,
    request: crate::pndr_api::SupplyRequest,
    inputs: Vec<Opening>,
    outputs: Vec<Opening>,
) -> PndrProofResult {
    let fee = request.fee();
    let key = SigningKey::from_bytes(&[21; 32]);
    // Inputless issuance still binds a real nonzero accepted prestate root;
    // it does not acquire a fictitious spending input. Zero controls are
    // canonicalized to root0 by the shared constructor.
    let tree = if inputs.is_empty() {
        Some(NoteTree::new(&[opening(note::NATIVE, 1, 300).commitment().unwrap()]).unwrap())
    } else {
        Some(
            NoteTree::new(
                &inputs
                    .iter()
                    .map(|o| o.commitment().unwrap())
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        )
    };
    let mut witnesses = inputs
        .into_iter()
        .enumerate()
        .map(|(i, o)| {
            SpendWitness::new(
                o,
                field(7).field(),
                tree.as_ref().unwrap().membership(i as u32).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let root = tree
        .as_ref()
        .map(NoteTree::root)
        .unwrap_or(FieldBytes::from_field(field(0).field()));
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: artifacts.identity(),
        policy: [3; 32],
    };
    witnesses.sort_by_key(|w| w.nullifier().unwrap().bytes());
    let input_ids = witnesses
        .iter()
        .map(|w| w.nullifier().unwrap().bytes())
        .collect::<Vec<_>>();
    let nonce = if matches!(request, crate::pndr_api::SupplyRequest::Register { .. }) {
        0
    } else {
        1
    };
    let mut delivery = quote(fee);
    delivery.legs = request
        .payments()
        .into_iter()
        .map(|payment| crate::pndr_api::QuoteLeg {
            payment,
            bundle_id_hex: "88".repeat(32),
            policy_commitment_hex: "99".repeat(32),
            bundle_generation: 1,
        })
        .collect();
    let recipient_outputs = delivery.legs.len();
    let approval = crate::pndr_api::SupplyApproval {
        request,
        signer_hex: hex::encode(key.verifying_key().to_bytes()),
        nonce,
        delivery,
    };
    assert!(approval.valid());
    let label = match approval.request {
        crate::pndr_api::SupplyRequest::Register { .. } => "register",
        crate::pndr_api::SupplyRequest::Rotate { .. } => "rotate",
        crate::pndr_api::SupplyRequest::Mint { .. } => "mint",
        crate::pndr_api::SupplyRequest::Burn { .. } => "burn",
    };
    eprintln!("S10_OWNER_SUPPLY start kind={label} fee={fee}");
    let planned = outputs
        .into_iter()
        .enumerate()
        .map(|(index, o)| PlannedOutput {
            association: cec_nam::private::Association {
                recipient: o.owner.bytes(),
                delivery_key: [4; 32],
                recovery_key: [5; 32],
                generation: 1,
                purpose: cec_nam::private::KeyPurpose::Delivery,
            },
            opening: o,
            role: if index < recipient_outputs { 1 } else { 2 },
            leg: (index < recipient_outputs).then_some(index),
        })
        .collect::<Vec<_>>();
    let result = PndrProofIntent {
        request: IntentData {
            id: [9; 32],
            original: None,
            snapshot: CursorData {
                height: 0,
                state_hash: [8; 32],
            },
            anchor: root.bytes(),
            inputs: input_ids,
            receiver: vec![1; 32],
            amount: 1,
            change: 0,
            change_index: None,
            sequence: 1,
            witnesses: vec![],
            selection_hash: [10; 32],
        },
        inputs: witnesses,
        outputs: planned,
        context,
        artifacts,
        fee,
        genesis: [2; 32],
        signing_deadline: Some(std::time::Instant::now() + Duration::from_secs(600)),
        supply: Some(approval),
        contribution: None,
        authority_seed: Some(Zeroizing::new([21; 32])),
    }
    .prove_current(&NativeCrypto::new())
    .unwrap();
    eprintln!(
        "S10_OWNER_SUPPLY complete kind={label} fee={fee} proof={}",
        !cec_nam::operation::Candidate::decode(&result.row.bytes)
            .unwrap()
            .proof
            .is_empty()
    );
    result
}
#[test]
fn funded_supply_owner_dispatch_binds_real_cec_and_all_effects() {
    let artifacts = std::sync::Arc::new(Artifacts::derive().unwrap());
    let asset = [11; 32];
    let signer = hex::encode(SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes());
    let cases = vec![
        (
            crate::pndr_api::SupplyRequest::Register {
                asset_hex: hex::encode(asset),
                precision: 0,
                policy: crate::pndr_api::SupplyPolicy::LifetimeCap { cap: 100 },
                issuer_hex: signer.clone(),
                fee: 1,
            },
            vec![opening(note::NATIVE, 100, 1)],
            vec![opening(note::NATIVE, 99, 2)],
        ),
        (
            crate::pndr_api::SupplyRequest::Rotate {
                asset_hex: hex::encode(asset),
                new_issuer_hex: signer,
                fee: 2,
            },
            vec![opening(note::NATIVE, 100, 3)],
            vec![opening(note::NATIVE, 98, 4)],
        ),
        (
            crate::pndr_api::SupplyRequest::Mint {
                asset_hex: hex::encode(asset),
                legs: vec![crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: hex::encode(asset),
                    amount: 80,
                }],
                fee: 2,
            },
            vec![opening(note::NATIVE, 100, 5)],
            vec![opening(asset, 80, 6), opening(note::NATIVE, 98, 7)],
        ),
        (
            crate::pndr_api::SupplyRequest::Burn {
                asset_hex: hex::encode(asset),
                amount: 20,
                fee: 3,
            },
            vec![opening(asset, 20, 8), opening(note::NATIVE, 100, 9)],
            vec![opening(note::NATIVE, 97, 10)],
        ),
    ];
    for (request, inputs, outputs) in cases {
        let expected_fee = request.fee();
        let nonce = if matches!(request, crate::pndr_api::SupplyRequest::Register { .. }) {
            0
        } else {
            1
        };
        let expected_kind = request.kind(nonce).unwrap();
        let result = dispatch(artifacts.clone(), request, inputs, outputs.clone());
        let candidate = cec_nam::operation::Candidate::decode(&result.row.bytes).unwrap();
        let verifier =
            cec_nam::proof::Verifier::new(result.context.clone(), artifacts.clone()).unwrap();
        verifier.verify(&result.row.bytes).unwrap();
        assert!(candidate.body.kind == expected_kind);
        assert_eq!(candidate.body.fee, expected_fee);
        assert!(!candidate.proof.is_empty());
        assert_eq!(candidate.body.outputs.len(), outputs.len());
        candidate
            .check_signature(
                &result.context,
                SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes(),
            )
            .unwrap();
        for (index, row) in result.row.outputs.iter().enumerate() {
            let payload = cec_nam::private::Payload::decode(&row.payload).unwrap();
            assert_eq!(payload.transaction, result.row.tx);
            assert_eq!(payload.output_index as usize, index);
            assert!(payload.opening == outputs[index]);
        }
        let mut changed = candidate.clone();
        changed.body.fee += 1;
        assert!(verifier.verify(&changed.encode().unwrap()).is_err());
    }
    let signer = hex::encode(SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes());
    for request in [
        crate::pndr_api::SupplyRequest::Register {
            asset_hex: hex::encode(asset),
            precision: 0,
            policy: crate::pndr_api::SupplyPolicy::LifetimeCap { cap: 100 },
            issuer_hex: signer.clone(),
            fee: 0,
        },
        crate::pndr_api::SupplyRequest::Rotate {
            asset_hex: hex::encode(asset),
            new_issuer_hex: signer,
            fee: 0,
        },
    ] {
        let result = dispatch(artifacts.clone(), request, vec![], vec![]);
        let candidate = cec_nam::operation::Candidate::decode(&result.row.bytes).unwrap();
        assert!(
            candidate.proof.is_empty()
                && candidate.body.nullifiers.is_empty()
                && candidate.body.outputs.is_empty()
        );
        assert_eq!(candidate.body.fee, 0);
        candidate
            .check_signature(
                &result.context,
                SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes(),
            )
            .unwrap();
    }
    for (request, inputs, outputs) in [
        (
            crate::pndr_api::SupplyRequest::Mint {
                asset_hex: hex::encode(asset),
                legs: vec![crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: hex::encode(asset),
                    amount: 80,
                }],
                fee: 0,
            },
            vec![],
            vec![opening(asset, 80, 12)],
        ),
        (
            crate::pndr_api::SupplyRequest::Burn {
                asset_hex: hex::encode(asset),
                amount: 20,
                fee: 0,
            },
            vec![opening(asset, 20, 13)],
            vec![],
        ),
    ] {
        let result = dispatch(artifacts.clone(), request, inputs, outputs);
        let candidate = cec_nam::operation::Candidate::decode(&result.row.bytes).unwrap();
        cec_nam::proof::Verifier::new(result.context, artifacts.clone())
            .unwrap()
            .verify(&result.row.bytes)
            .unwrap();
        assert!(!candidate.proof.is_empty());
        assert_eq!(candidate.body.fee, 0);
    }
}
#[test]
fn fee_request_grammar_requires_explicit_offer_on_every_supply_kind() {
    let request = crate::pndr_api::SupplyRequest::Mint {
        asset_hex: "ab".repeat(32),
        legs: vec![crate::pndr_api::PaymentLeg {
            root_hex: "11".repeat(32),
            asset_hex: "ab".repeat(32),
            amount: 80,
        }],
        fee: 2,
    };
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["fee"], "2");
    for bad in [
        serde_json::json!(2),
        serde_json::json!("02"),
        serde_json::json!("-1"),
    ] {
        let mut changed = value.clone();
        changed["fee"] = bad;
        assert!(serde_json::from_value::<crate::pndr_api::SupplyRequest>(changed).is_err());
    }
    let mut missing = value;
    missing.as_object_mut().unwrap().remove("fee");
    assert!(serde_json::from_value::<crate::pndr_api::SupplyRequest>(missing).is_err());
}

#[test]
fn contribution_approval_retains_public_target_own_funding_and_exact_slot() {
    // Syntactic DTO test only: these placeholder proof/certificate bytes are
    // deliberately NOT cryptographic or live Reserve evidence.
    let target = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            context: Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            root: field(1),
            nullifiers: vec![field(2)],
            outputs: vec![field(3)],
            fee: 1,
            kind: cec_nam::operation::Kind::Transfer,
        },
        proof: vec![1],
        signature: None,
    };
    let request = crate::pndr_api::ContributionRequest {
        target_b64: cec_api::encode(&target.encode().unwrap()),
        reserve_b64: cec_api::encode(b"not-authenticated-quorum-evidence"),
        slot: 7,
        certify_only: true,
        funding: vec!["11".repeat(32)],
        fee: 9,
    };
    assert!(request.valid());
    let approval = crate::pndr_api::ContributionApproval {
        request: request.clone(),
        delivery: quote(9),
    };
    assert!(approval.valid());
    let original = serde_json::to_vec(&approval).unwrap();
    for field in 0..4 {
        let mut changed = approval.clone();
        match field {
            0 => changed.request.slot = 6,
            1 => changed.request.fee = 10,
            2 => changed.request.funding = vec!["22".repeat(32)],
            _ => changed.request.certify_only = false,
        }
        assert!(serde_json::to_vec(&changed).unwrap() != original);
    }
    let mut changed = request.clone();
    changed.fee = 0;
    assert!(!changed.valid());
    changed = request.clone();
    changed.slot = 8;
    assert!(!changed.valid());
    changed = request.clone();
    changed.funding.push(changed.funding[0].clone());
    assert!(!changed.valid());
    changed = request.clone();
    changed.funding = vec!["22".repeat(32), "11".repeat(32)];
    assert!(!changed.valid());
    let mut value = serde_json::to_value(&request).unwrap();
    value["target_owner_key"] = "not-required".into();
    assert!(serde_json::from_value::<crate::pndr_api::ContributionRequest>(value).is_err());
    let command = crate::pndr_api::Command::Contribute {
        command_id: "11".repeat(16),
        request,
    };
    let json = serde_json::to_vec(&command).unwrap();
    let decoded: crate::pndr_api::Command = serde_json::from_slice(&json).unwrap();
    assert!(decoded == command && decoded.valid());
}

#[test]
fn ordinary_reuse_and_administrative_funding_choose_the_prescribed_sources() {
    let small = [1; 32];
    let large = [2; 32];
    // Alice G/I preserve her small CEC10 U receipt while paying from the
    // original larger T-change and then its G-change.
    for large_amount in [899, 898] {
        let selected = choose_asset_funding(
            1,
            vec![(large_amount, large), (10, small)],
            Some((10, small)),
            false,
            false,
        )
        .unwrap();
        assert_eq!(selected, (vec![large], u128::from(large_amount)));
    }
    // Carol R selects the exact released CEC30, leaving collected C-change31.
    assert_eq!(
        choose_asset_funding(
            10,
            vec![(31, large), (30, small)],
            Some((30, small)),
            true,
            false
        )
        .unwrap(),
        (vec![small], 30)
    );
    // Explicit contribution funding never silently substitutes another note.
    assert_eq!(
        choose_asset_funding(9, vec![(40, large)], None, false, true).unwrap(),
        (vec![large], 40)
    );
}

#[test]
fn administrative_advice_binds_exact_request_without_authorizing_a_fee() {
    let policy = cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage::from_terms([1; 7]),
        max_public_bytes: 1_048_576,
        max_work: 1_000_000,
    };
    let request = crate::pndr_api::SupplyRequest::Burn {
        asset_hex: "ab".repeat(32),
        amount: 20,
        fee: 3,
    };
    // Synthetic advisory counts only. Canonical kind-specific budget counts are
    // covered by the common ledger bound tests; this checks the owner contract.
    let estimate = crate::fee_estimator::manual_current_for_usage(
        [4; 32],
        &policy,
        cec_nam::fees::ResourceUsage::from_terms([100, 4, 1, 3, 9, 1, 1]),
        request.estimate_amounts().unwrap(),
        100,
        300,
    )
    .unwrap();
    let response = crate::pndr_api::Response::SupplyEstimate {
        request: request.clone(),
        estimate,
    };
    let command = crate::pndr_api::Command::EstimateSupply {
        request: request.clone(),
        max_age_seconds: 300,
    };
    assert!(response.valid_for(&command));
    let mut changed = request;
    if let crate::pndr_api::SupplyRequest::Burn { fee, .. } = &mut changed {
        *fee = 4;
    }
    assert!(
        !response.valid_for(&crate::pndr_api::Command::EstimateSupply {
            request: changed,
            max_age_seconds: 300
        })
    );
    let encoded = serde_json::to_vec(&command).unwrap();
    let decoded: crate::pndr_api::Command = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded == command && decoded.valid());
}
