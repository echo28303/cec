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
        admission: None,
        quote_id: "11".repeat(32),
        legs: vec![],
        reviewed_changes: None,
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
    let admission = Some(request.admission());
    let mut delivery = quote(fee);
    delivery.admission = admission;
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
    delivery.quote_id = crate::pndr_contact_runtime::digest_quote(&delivery).unwrap();
    let recipient_outputs = delivery.legs.len();
    let approval = crate::pndr_api::SupplyApproval {
        format_version: 1,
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
            request_association: None,
            association: cec_nam::private::Association {
                recipient: o.owner.bytes(),
                delivery_key: [4; 32],
                recovery_key: [5; 32],
                generation: 1,
                purpose: cec_nam::private::KeyPurpose::Delivery,
            },
            opening: PlannedOpening::Ordinary(o),
            role: if index < recipient_outputs { 1 } else { 2 },
            leg: (index < recipient_outputs).then_some(index),
        })
        .collect::<Vec<_>>();
    let result = PndrProofIntent {
        request: IntentData {
            id: [9; 32],
            snapshot: CursorData {
                height: 0,
                state_hash: [8; 32],
            },
            anchor: root.bytes(),
            inputs: input_ids,
            receiver: vec![1; 32],
            sequence: 1,
            witnesses: vec![],
            selection_hash: [10; 32],
        },
        inputs: witnesses,
        outputs: planned,
        context,
        artifacts,
        fee,
        admission,
        genesis: [2; 32],
        signing_deadline: Some(std::time::Instant::now() + Duration::from_secs(600)),
        supply: Some(approval),
        contribution: None,
        authority_seed: Some(Zeroizing::new([21; 32])),
        swap: None,
        swap_recovery: None,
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: hex::encode(asset),
                new_issuer_hex: signer,
                fee: 2,
            },
            vec![opening(note::NATIVE, 100, 3)],
            vec![opening(note::NATIVE, 98, 4)],
        ),
        (
            crate::pndr_api::SupplyRequest::Mint {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
        for policy in [
            cec_nam::operation::AdmissionPolicy::ThroughHeight(7),
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
        ] {
            let mut changed = candidate.clone();
            changed.body.admission = policy;
            // Re-encoding recomputes all public framing/identity. Both actual
            // issuer authorization and the funded monetary proof bind policy.
            let bytes = changed.encode().unwrap();
            assert_ne!(changed.identity().unwrap(), candidate.identity().unwrap());
            assert!(
                changed
                    .check_signature(
                        &result.context,
                        SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes()
                    )
                    .is_err()
            );
            assert!(verifier.verify(&bytes).is_err());
        }
    }
    let signer = hex::encode(SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes());
    for request in [
        crate::pndr_api::SupplyRequest::Register {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            asset_hex: hex::encode(asset),
            precision: 0,
            policy: crate::pndr_api::SupplyPolicy::LifetimeCap { cap: 100 },
            issuer_hex: signer.clone(),
            fee: 0,
        },
        crate::pndr_api::SupplyRequest::Rotate {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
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
        let mut changed = candidate.clone();
        changed.body.admission = cec_nam::operation::AdmissionPolicy::ThroughHeight(7);
        assert_ne!(changed.identity().unwrap(), candidate.identity().unwrap());
        assert!(
            changed
                .check_signature(
                    &result.context,
                    SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes()
                )
                .is_err()
        );
    }
    for (request, inputs, outputs) in [
        (
            crate::pndr_api::SupplyRequest::Mint {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
        admission: crate::WalletAdmissionPolicy::NoExpiration,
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
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            kind: cec_nam::operation::Kind::Transfer,
        },
        proof: vec![1],
        signature: None,
    };
    let request = crate::pndr_api::ContributionRequest {
        review: None,
        admission: crate::WalletAdmissionPolicy::NoExpiration,
        target_b64: cec_api::encode(&target.encode().unwrap()),
        reserve_b64: cec_api::encode(b"not-authenticated-quorum-evidence"),
        slot: 7,
        certify_only: true,
        funding: vec!["11".repeat(32)],
        fee: 9,
    };
    assert!(request.valid());
    assert_eq!(
        request.target_id_hex().unwrap(),
        hex::encode(target.identity().unwrap())
    );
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
    // This is the normal external command decoder, including RawValue's
    // duplicate-field preservation. Shape checks establish no monetary claim.
    for admission in [
        crate::WalletAdmissionPolicy::ThroughHeight(9),
        crate::WalletAdmissionPolicy::NoExpiration,
    ] {
        let mut selected = request.clone();
        selected.admission = admission;
        for command in [
            crate::pndr_api::Command::Contribute {
                command_id: "11".repeat(16),
                request: selected.clone(),
            },
            crate::pndr_api::Command::EstimateContribution {
                request: selected.clone(),
                max_age_seconds: 30,
            },
        ] {
            let value = serde_json::to_value(&command).unwrap();
            let parse = |value: &serde_json::Value| {
                serde_json::from_slice::<crate::pndr_api::Command>(
                    &serde_json::to_vec(value).unwrap(),
                )
            };
            let restored = parse(&value).unwrap();
            assert!(restored == command && restored.valid());
            let mut absent = value.clone();
            absent["request"]
                .as_object_mut()
                .unwrap()
                .remove("admission");
            assert!(parse(&absent).is_err());
            for invalid in [
                serde_json::Value::Null,
                serde_json::json!({"policy":"through_height", "height":0}),
                serde_json::json!({"policy":"through_height", "height":"9"}),
                serde_json::json!({"policy":"through_height", "height":-1}),
                serde_json::json!({"policy":"no_expiration", "height":9}),
                serde_json::json!({"policy":"unknown"}),
            ] {
                let mut changed = value.clone();
                changed["request"]["admission"] = invalid;
                assert!(parse(&changed).is_err());
            }
            let json = serde_json::to_string(&command).unwrap();
            let duplicate = json.replacen(
                "\"admission\":",
                "\"admission\":{\"policy\":\"no_expiration\"},\"admission\":",
                1,
            );
            assert!(serde_json::from_str::<crate::pndr_api::Command>(&duplicate).is_err());
        }
        let mut approval = approval.clone();
        approval.request.admission = admission;
        approval.delivery = approval.delivery.with_admission_policy(admission).unwrap();
        assert!(approval.valid());
        let exact = serde_json::to_vec(&approval).unwrap();
        let alternate = match admission {
            crate::WalletAdmissionPolicy::ThroughHeight(_) => {
                crate::WalletAdmissionPolicy::NoExpiration
            }
            crate::WalletAdmissionPolicy::NoExpiration => {
                crate::WalletAdmissionPolicy::ThroughHeight(10)
            }
        };
        approval.request.admission = alternate;
        assert!(!approval.valid());
        approval.delivery = approval.delivery.with_admission_policy(alternate).unwrap();
        assert!(approval.valid());
        assert_ne!(exact, serde_json::to_vec(&approval).unwrap());
    }
    let contribution = |request| crate::pndr_api::Command::Contribute {
        command_id: "11".repeat(16),
        request,
    };
    let command = contribution(request.clone());
    let json = serde_json::to_vec(&command).unwrap();
    let decoded: crate::pndr_api::Command = serde_json::from_slice(&json).unwrap();
    assert!(decoded == command && decoded.valid());

    use crate::{interactive_authority::InteractiveAuthority, runtime_ipc::TypedRuntimeCommand};
    let runtime = |operation| TypedRuntimeCommand::ContactPayment { operation };
    let command = runtime(command);
    let gate = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
    let session = gate
        .open_session_if(&gate.authentication_stamp().unwrap())
        .unwrap();
    let terms = crate::pndr_api::ContributionTerms {
        target_id_hex: hex::encode(target.identity().unwrap()),
        added_fee_atoms: request.fee,
        profile_hex: hex::encode(target.body.context.proof),
    };
    assert!(gate.preview_runtime(&session, &command).is_err());
    let preview = gate
        .preview_contribution(&session, &command, terms.clone())
        .unwrap();
    assert_eq!(preview.contribution_terms(), Some(&terms));
    assert!(gate.approve_ordinary(&session, &preview).is_err());
    for changed in [
        crate::pndr_api::ContributionTerms {
            target_id_hex: "ab".repeat(32),
            ..terms.clone()
        },
        crate::pndr_api::ContributionTerms {
            added_fee_atoms: request.fee + 1,
            ..terms.clone()
        },
        crate::pndr_api::ContributionTerms {
            profile_hex: "cd".repeat(32),
            ..terms.clone()
        },
    ] {
        assert!(
            gate.preview_contribution(&session, &command, changed.clone())
                .is_err()
        );
        assert!(gate.approve_contribution(&session, &preview, &changed).is_err());
    }
    let grant = gate.approve_contribution(&session, &preview, &terms).unwrap();
    let binding = crate::pndr_api::ContributionReviewBinding {
        observed_height: 7,
        observed_state_hex: "22".repeat(32),
        valid_until: 30,
        receipt_hex: "33".repeat(32),
    };
    let mut reviewed = request.clone();
    reviewed.review = Some(binding.clone());
    let reviewed = runtime(contribution(reviewed));
    assert!(gate.preview_runtime(&session, &reviewed).is_err());
    assert!(
        gate.preview_contribution(&session, &reviewed, terms)
            .is_err()
    );
    assert!(
        gate.preview_reviewed_contribution(&session, &command, &binding)
            .is_err()
    );
    let mut other_binding = binding.clone();
    other_binding.valid_until += 1;
    assert!(
        gate.preview_reviewed_contribution(&session, &reviewed, &other_binding)
            .is_err()
    );
    let approved_review = gate
        .preview_reviewed_contribution(&session, &reviewed, &binding)
        .and_then(|preview| gate.approve_ordinary(&session, &preview))
        .unwrap();
    assert!(gate.check_runtime_grant(&approved_review, &command).is_err());
    gate.admit_runtime(Some(&approved_review), &reviewed).unwrap();
    assert!(gate.admit_runtime(Some(&approved_review), &reviewed).is_err());

    let mut changed_fee = request.clone();
    changed_fee.fee += 1;
    assert!(
        gate.check_runtime_grant(&grant, &runtime(contribution(changed_fee)))
            .is_err()
    );
    let mut other_target = target;
    other_target.body.fee += 1;
    let mut changed_target = request;
    changed_target.target_b64 = cec_api::encode(&other_target.encode().unwrap());
    assert!(
        gate.check_runtime_grant(&grant, &runtime(contribution(changed_target)))
            .is_err()
    );
    gate.admit_runtime(Some(&grant), &command).unwrap();
    assert!(gate.admit_runtime(Some(&grant), &command).is_err());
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
        assert_eq!(
            selected,
            (vec![(large_amount, large)], u128::from(large_amount))
        );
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
        (vec![(30, small)], 30)
    );
    // Explicit contribution funding never silently substitutes another note.
    assert_eq!(
        choose_asset_funding(9, vec![(40, large)], None, false, true).unwrap(),
        (vec![(40, large)], 40)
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
        admission: crate::WalletAdmissionPolicy::NoExpiration,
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

// This is an opaque-result DATA fixture, not a monetary proof acceptance test.
// The production result constructor remains private to the real prover, and
// adoption always invokes the existing genuine monetary verifier again.
fn contact_result_fixture() -> (ContactProofResultTicket, PndrProofResult) {
    let context = Context {
        bootstrap: [21; 32],
        genesis: [22; 32],
        proof: [23; 32],
        policy: [24; 32],
    };
    let native = [25; 32];
    let output = opening(note::NATIVE, 39, 91);
    let input = field(37).bytes();
    let anchor = field(38).bytes();
    let candidate = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            context: context.clone(),
            root: FieldBytes::new(anchor).unwrap(),
            nullifiers: vec![FieldBytes::new(input).unwrap()],
            outputs: vec![output.commitment().unwrap()],
            fee: 1,
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            kind: cec_nam::operation::Kind::Transfer,
        },
        proof: vec![7; cec_nam::operation::MAX_PROOF],
        signature: None,
    };
    let tx = candidate.identity().unwrap();
    let payload = cec_nam::private::Payload {
        request: None,
        context: context.identity(),
        transaction: tx,
        output_index: 0,
        opening: output,
        association: cec_nam::private::Association {
            recipient: [26; 32],
            delivery_key: [27; 32],
            recovery_key: [28; 32],
            generation: 1,
            purpose: cec_nam::private::KeyPurpose::Delivery,
        },
    };
    let snapshot = CursorData {
        height: 5,
        state_hash: [29; 32],
    };
    let selected = ContactResultSelection {
        version: 1,
        command: [30; 16],
        native,
        local: [31; 16],
        preparation: [32; 32],
        generation: 7,
        context: contact_result_context(&context),
        genesis: [33; 32],
        inputs: vec![input],
        snapshot: snapshot.clone(),
        anchor,
        fee: 1,
        outputs: vec![contact_result_output(&payload, 1, Some(0)).unwrap()],
        owner_amendment_sha256: hex::decode(
            crate::wallet_store::pndr_workflow_store::CONTACT_TRANSFER_OWNER_DECISION,
        )
        .unwrap()
        .try_into()
        .unwrap(),
    };
    let result = PndrProofResult {
        row: SignedOutboxData {
            command: native,
            tx,
            bytes: candidate.encode().unwrap(),
            outputs: vec![RetainedOutput {
                payload: payload.encode().unwrap().to_vec(),
                role: 1,
                leg: Some(0),
            }],
            exposure:
                crate::wallet_store::pndr_send_store::ExposurePresumption::PotentialExternalExposure,
        },
        context,
        genesis: [33; 32],
        inputs: vec![input],
        snapshot,
    };
    (ContactProofResultTicket { selected }, result)
}
#[test]
fn contact_result_codec_binds_original_outputs_and_bounds_encrypted_chunks() {
    let (ticket, result) = contact_result_fixture();
    check_contact_result(&ticket.selected, &result).unwrap();
    let raw = contact_result_encode(&result).unwrap();
    assert!(raw.len() > CONTACT_RESULT_CHUNK);
    check_contact_result(&ticket.selected, &contact_result_decode(&raw).unwrap()).unwrap();
    for chunk in raw.chunks(CONTACT_RESULT_CHUNK) {
        // Worst-case byte-array JSON expansion remains below the existing
        // encrypted JobEnvelope plaintext bound (128 KiB, including framing).
        let envelope = serde_json::json!({"schema":"cec-wallet-runtime-job-v1","wallet":([255u8;32].to_vec()),
            "context":([255u8;32].to_vec()),"id":([255u8;32].to_vec()),"payload":chunk.to_vec()});
        assert!(serde_json::to_vec(&envelope).unwrap().len() < 128 * 1024);
    }
    for fault in 0..8 {
        let mut bad = contact_result_decode(&raw).unwrap();
        match fault {
            0 => bad.row.command[0] ^= 1,
            1 => bad.row.tx[0] ^= 1,
            2 => bad.context.policy[0] ^= 1,
            3 => bad.inputs[0][0] ^= 1,
            4 => bad.snapshot.height += 1,
            5 => bad.genesis[0] ^= 1,
            6 => bad.row.outputs[0].role = 2,
            7 => bad.row.outputs[0].payload[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(
            check_contact_result(&ticket.selected, &bad).is_err(),
            "crossed result {fault}"
        );
    }
    let mut another = ticket.selected.clone();
    another.generation += 1;
    assert_ne!(ticket.selected.digest().unwrap(), another.digest().unwrap());
    another = ticket.selected.clone();
    another.local[0] ^= 1;
    assert_ne!(ticket.selected.digest().unwrap(), another.digest().unwrap());
    assert!(
        contact_result_decode(&vec![0; CONTACT_RESULT_CHUNK * CONTACT_RESULT_PARTS + 1]).is_err()
    );
}

#[test]
fn contact_result_manifest_requires_every_exact_chunk_and_selected_ticket() {
    let (ticket, result) = contact_result_fixture();
    let raw = contact_result_encode(&result).unwrap();
    let parts = raw
        .chunks(CONTACT_RESULT_CHUNK)
        .map(|part| part.to_vec())
        .collect::<Vec<_>>();
    let mut manifest = ContactResultManifest {
        version: 1,
        selection: ticket.selected.digest().unwrap(),
        bytes: raw.len() as u64,
        sha256: Sha256::digest(&raw).into(),
        chunks: parts
            .iter()
            .map(|part| Sha256::digest(part).into())
            .collect(),
    };
    let complete = decode_contact_result_parts(&ticket.selected, &manifest, |i| {
        Ok(Some(Zeroizing::new(parts[i].clone())))
    })
    .unwrap();
    assert!(matches!(complete, ContactRetainedProof::Complete(_)));
    for missing in 0..parts.len() {
        assert!(matches!(
            decode_contact_result_parts(&ticket.selected, &manifest, |i| {
                Ok((i != missing).then(|| Zeroizing::new(parts[i].clone())))
            })
            .unwrap(),
            ContactRetainedProof::Incomplete
        ));
    }
    assert!(
        decode_contact_result_parts(&ticket.selected, &manifest, |i| {
            let mut part = parts[i].clone();
            if i == 0 {
                part[0] ^= 1;
            }
            Ok(Some(Zeroizing::new(part)))
        })
        .is_err()
    );
    let mut crossed = ticket.selected.clone();
    crossed.generation += 1;
    assert!(
        decode_contact_result_parts(&crossed, &manifest, |i| Ok(Some(Zeroizing::new(
            parts[i].clone()
        ))))
        .is_err()
    );
    manifest.sha256[0] ^= 1;
    assert!(
        decode_contact_result_parts(&ticket.selected, &manifest, |i| Ok(Some(Zeroizing::new(
            parts[i].clone()
        ))))
        .is_err()
    );
    manifest.bytes = (CONTACT_RESULT_CHUNK * CONTACT_RESULT_PARTS + 1) as u64;
    assert!(
        decode_contact_result_parts(&ticket.selected, &manifest, |_| panic!(
            "oversize must refuse before read"
        ))
        .is_err()
    );
}

#[test]
fn contact_result_selected_ticket_refuses_late_original_generation_and_output() {
    // Exercise the exact retained-selector boundary used before any result
    // chunk write. This is DATA generation/association, not an actor or proof.
    let (old_ticket, old_result) = contact_result_fixture();
    let old_bytes = serde_json::to_vec(&old_ticket.selected).unwrap();
    check_contact_result_selected_ticket(&old_ticket.selected, &old_bytes).unwrap();
    let mut newly_selected = old_ticket.selected.clone();
    newly_selected.generation += 1;
    let selected_bytes = serde_json::to_vec(&newly_selected).unwrap();
    assert!(check_contact_result_selected_ticket(&old_ticket.selected, &selected_bytes).is_err());
    check_contact_result_selected_ticket(&newly_selected, &selected_bytes).unwrap();
    assert!(check_contact_result_selected_ticket(&newly_selected, &old_bytes).is_err());
    // Even with the native operation unchanged, a valid old output opening
    // cannot replace the independently selected reconstruction's opening.
    let mut other_payload =
        cec_nam::private::Payload::decode(&old_result.row.outputs[0].payload).unwrap();
    other_payload.opening = opening(note::NATIVE, 39, 92);
    newly_selected.outputs[0] = contact_result_output(&other_payload, 1, Some(0)).unwrap();
    assert!(check_contact_result(&newly_selected, &old_result).is_err());
    assert_eq!(old_bytes, serde_json::to_vec(&old_ticket.selected).unwrap());
}
