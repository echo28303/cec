//! Genuine current cryptographic component measurements, never native finality.
use cec_nam::{
    Id, dpos,
    genesis_partition::Role,
    note::{self, FieldBytes, Opening},
    operation::{Candidate, Context, Kind},
    proof::{
        Artifacts, NoteTree, Prover, SpendWitness, TransferKind, Verifier, decode_claim_proofs,
        encode_claim_proofs,
    },
    supply::SupplyPolicy,
};
use ed25519_dalek::{Signer, SigningKey};
use pasta_curves::Fp;
use std::{sync::Arc, time::Instant};
fn note(asset: Id, amount: u64, secret: u64) -> Opening {
    Opening::new(
        asset,
        amount,
        FieldBytes::from_field(note::owner(Fp::from(secret)).unwrap()),
    )
    .unwrap()
}
fn spend(
    notes: &[Opening],
    secrets: &[u64],
    tree: &NoteTree,
    indices: &[usize],
) -> Vec<SpendWitness> {
    indices
        .iter()
        .map(|&i| {
            SpendWitness::new(
                notes[i].clone(),
                Fp::from(secrets[i]),
                tree.membership(i as u32).unwrap(),
            )
            .unwrap()
        })
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn sign(mut candidate: Candidate, key: &SigningKey) -> Candidate {
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate
}
#[test]
#[ignore = "genuine proof generation; bounded S10 calibration in release"]
fn measured_funded_contract_and_refusals() {
    let started = Instant::now();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let derive_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let prover = Prover::new(artifacts.clone()).unwrap();
    let prover_setup_ns = started.elapsed().as_nanos();
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: artifacts.identity(),
        policy: [3; 32],
    };
    let verifier = Verifier::new(context.clone(), artifacts.clone()).unwrap();
    let key = SigningKey::from_bytes(&[11; 32]);
    let other = SigningKey::from_bytes(&[12; 32]);
    let cec = note::NATIVE;
    let a = [1; 32];
    let b = [2; 32];
    let x = [3; 32];
    let notes = vec![
        note(cec, 1000, 7),
        note(a, 700, 7),
        note(b, 900, 7),
        note(cec, 40, 9),
        note(cec, 30, 8),
        note(x, 50, 7),
    ];
    let secrets = [7, 7, 7, 9, 8, 7];
    let tree = NoteTree::new(
        &notes
            .iter()
            .map(|n| n.commitment().unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut cases = Vec::<(&str, Candidate, u128)>::new();
    let mut record = |name: &'static str, started: Instant, candidate: Candidate| {
        cases.push((name, candidate, started.elapsed().as_nanos()));
    };
    let started = Instant::now();
    let mixed = Candidate::decode(
        &prover
            .build(
                &context,
                TransferKind::Payment,
                spend(&notes, &secrets, &tree, &[0, 1, 2]),
                &[
                    note(cec, 100, 8),
                    note(a, 200, 8),
                    note(b, 100, 8),
                    note(cec, 899, 7),
                    note(a, 500, 7),
                    note(b, 800, 7),
                ],
                1,
            )
            .unwrap(),
    )
    .unwrap();
    record("mixed", started, mixed.clone());
    let started = Instant::now();
    record(
        "contribution",
        started,
        Candidate::decode(
            &prover
                .build(
                    &context,
                    TransferKind::Contribution {
                        target: mixed.identity().unwrap(),
                        exclusion: [8; 32],
                    },
                    spend(&notes, &secrets, &tree, &[3]),
                    &[note(cec, 31, 9)],
                    9,
                )
                .unwrap(),
        )
        .unwrap(),
    );
    let started = Instant::now();
    record(
        "zero",
        started,
        Candidate::decode(
            &prover
                .build(
                    &context,
                    TransferKind::Payment,
                    spend(&notes, &secrets, &tree, &[4]),
                    &[note(cec, 10, 8), note(cec, 20, 9)],
                    0,
                )
                .unwrap(),
        )
        .unwrap(),
    );
    let register = Kind::Register {
        asset: x,
        precision: 0,
        policy: SupplyPolicy::LifetimeCap(100),
        issuer: key.verifying_key().to_bytes(),
        nonce: 0,
    };
    for (name, kind, fee, inputs, outputs) in [
        (
            "register",
            register.clone(),
            1,
            vec![0],
            vec![note(cec, 999, 7)],
        ),
        (
            "rotate",
            Kind::Rotate {
                asset: x,
                new_issuer: other.verifying_key().to_bytes(),
                nonce: 1,
            },
            1,
            vec![0],
            vec![note(cec, 999, 7)],
        ),
        (
            "mint",
            Kind::Mint {
                asset: x,
                amount: 80,
                nonce: 1,
            },
            2,
            vec![0],
            vec![note(x, 80, 8), note(cec, 998, 7)],
        ),
        (
            "burn",
            Kind::Burn {
                asset: x,
                amount: 50,
                nonce: 1,
            },
            2,
            vec![0, 5],
            vec![note(cec, 998, 7)],
        ),
    ] {
        let started = Instant::now();
        record(
            name,
            started,
            sign(
                prover
                    .funded(
                        &context,
                        kind,
                        spend(&notes, &secrets, &tree, &inputs),
                        &outputs,
                        fee,
                        tree.root(),
                    )
                    .unwrap(),
                &key,
            ),
        );
    }
    // Zero controls require no fictitious CEC input, output, root or note proof.
    let zero_control = sign(
        prover
            .funded(&context, register, vec![], &[], 0, tree.root())
            .unwrap(),
        &key,
    );
    assert!(!zero_control.body.needs_proof());
    assert!(zero_control.proof.is_empty());
    assert!(
        zero_control.body.nullifiers.is_empty()
            && zero_control.body.outputs.is_empty()
            && zero_control.body.root.is_zero()
    );
    zero_control
        .check_signature(&context, key.verifying_key().to_bytes())
        .unwrap();
    assert!(
        zero_control
            .check_signature(&context, other.verifying_key().to_bytes())
            .is_err()
    );
    let started = Instant::now();
    let claim_artifacts = dpos::Artifacts::shared().unwrap();
    let claim_setup_ns = started.elapsed().as_nanos();
    let metadata = dpos::Metadata {
        pool: [9; 32],
        role: Role::Delegation,
        class: dpos::Class::Pending,
        units: dpos::Units::from_atoms(1).unwrap(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let claim = dpos::Witness::adoption(
        [5; 32],
        [6; 32],
        [7; 32],
        Fp::from(7),
        metadata,
        context.identity(),
        tree.root(),
    )
    .unwrap();
    let started = Instant::now();
    record(
        "claim_funding",
        started,
        prover
            .fund_claim(
                &context,
                &claim_artifacts,
                &claim,
                spend(&notes, &secrets, &tree, &[0]),
                &[note(cec, 999, 7)],
                1,
            )
            .unwrap(),
    );
    let started = Instant::now();
    let zero_claim = prover
        .fund_claim(&context, &claim_artifacts, &claim, vec![], &[], 0)
        .unwrap();
    record("claim_zero", started, zero_claim.clone());
    drop(record);
    let mut json = String::new();
    json.push_str(&format!("{{\"scope\":\"cryptographic component data\",\"source\":\"{}\",\"artifacts\":\"{}\",\"claim_profile\":\"{}\",\"derive_ns\":{},\"prover_setup_ns\":{},\"claim_setup_ns\":{},\"cases\":[",hex(&artifacts.source_identity()),hex(&artifacts.identity()),hex(&dpos::Artifacts::profile()),derive_ns,prover_setup_ns,claim_setup_ns));
    for (i, (name, candidate, prove_ns)) in cases.iter().enumerate() {
        let bytes = candidate.encode().unwrap();
        if let Ok(path) = std::env::var("CEC_FEE_MEASUREMENTS") {
            let directory = std::path::Path::new(&path)
                .parent()
                .unwrap()
                .join("fee-calibration-candidates");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(format!("{name}.bin")), &bytes).unwrap();
        }
        let mut verification_ns = vec![];
        for _ in 0..3 {
            let started = Instant::now();
            assert!(verifier.verify(&bytes).unwrap().bytes() == bytes);
            verification_ns.push(started.elapsed().as_nanos());
        }
        let started = Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(Candidate::decode(&bytes).unwrap());
        }
        let decode_ns = started.elapsed().as_nanos() / 1000;
        let auth_ns = if candidate.signature.is_some() {
            let started = Instant::now();
            for _ in 0..100 {
                candidate
                    .check_signature(&context, key.verifying_key().to_bytes())
                    .unwrap();
            }
            started.elapsed().as_nanos() / 100
        } else {
            0
        };
        let usage = cec_nam::fees::candidate_resources(candidate).unwrap();
        if i > 0 {
            json.push(',');
        }
        json.push_str(&format!("{{\"name\":\"{}\",\"prove_ns\":{},\"verify_ns\":{:?},\"decode_ns_per_sample\":{},\"decode_samples\":1000,\"auth_ns_per_sample\":{},\"auth_samples\":{},\"usage\":{:?}}}",name,prove_ns,verification_ns,decode_ns,auth_ns,if auth_ns>0 {100} else {0},usage.terms()));
        // Altered exact offer/context cannot be authorized by a valid retained proof.
        let mut wrong = candidate.clone();
        wrong.body.context.policy[0] ^= 1;
        if let Ok(bytes) = wrong.encode() {
            assert!(verifier.verify(&bytes).is_err());
        }
        if candidate.body.fee > 0 {
            let mut wrong = candidate.clone();
            wrong.body.fee += 1;
            assert!(verifier.verify(&wrong.encode().unwrap()).is_err());
        }
    }
    // Valid parts from independently authorized operations are not composable.
    let funded_claim = &cases
        .iter()
        .find(|(n, _, _)| *n == "claim_funding")
        .unwrap()
        .1;
    let (bound_claim, funding) = decode_claim_proofs(&funded_claim.proof).unwrap();
    let standalone = claim_artifacts.prove(&claim).unwrap();
    let mut swapped = funded_claim.clone();
    swapped.proof = encode_claim_proofs(&standalone.proof, &funding).unwrap();
    assert!(verifier.verify(&swapped.encode().unwrap()).is_err());
    let register = &cases.iter().find(|(n, _, _)| *n == "register").unwrap().1;
    let mut swapped = funded_claim.clone();
    swapped.proof = encode_claim_proofs(&bound_claim, &register.proof).unwrap();
    assert!(verifier.verify(&swapped.encode().unwrap()).is_err());
    let mut raw = zero_claim.clone();
    raw.proof = standalone.proof;
    assert!(verifier.verify(&raw.encode().unwrap()).is_err());
    let mut wrong = cases
        .iter()
        .find(|(n, _, _)| *n == "mint")
        .unwrap()
        .1
        .clone();
    wrong.proof = register.proof.clone();
    assert!(verifier.verify(&wrong.encode().unwrap()).is_err());
    assert!(
        prover
            .funded(
                &context,
                Kind::Mint {
                    asset: cec,
                    amount: 1,
                    nonce: 1
                },
                spend(&notes, &secrets, &tree, &[0]),
                &[note(cec, 1000, 7)],
                1,
                tree.root()
            )
            .is_err()
    );
    assert!(
        prover
            .funded(
                &context,
                Kind::Mint {
                    asset: x,
                    amount: 80,
                    nonce: 1
                },
                vec![],
                &[note(x, 79, 8)],
                1,
                tree.root()
            )
            .is_err()
    );
    json.push_str("],\"refusals\":\"altered offer/context, independent claim/funding parts, raw standalone claim, native mint, unfunded token deficit\"}\n");
    println!("{}", json);
    if let Ok(path) = std::env::var("CEC_FEE_MEASUREMENTS") {
        std::fs::write(path, json).unwrap();
    }
}
