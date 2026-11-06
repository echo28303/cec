//! Genuine current claim-class measurements over synthetic association data.
//! A proof verifies ownership/bindings; the common ledger independently decides
//! economic eligibility. No native finality or claim admission is asserted here.
use cec_nam::{
    dpos::{Action, Artifacts, Claim, Class, Metadata, Q, ReserveSelection, Units, Witness},
    genesis_partition::Role,
    note::{self, FieldBytes, Opening},
    proof::NoteTree,
};
use pasta_curves::Fp;
use std::{path::Path, time::Instant};
fn metadata(class: Class, units: u64) -> Metadata {
    Metadata {
        pool: [1; 32],
        role: Role::Delegation,
        class,
        units: Units::new(units).unwrap(),
        effective_height: 1,
        maturity_seconds: if matches!(class, Class::Exit | Class::Resolved) {
            9
        } else {
            0
        },
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    }
}
fn witness(shape: (usize, usize)) -> Witness {
    let secret = Fp::from(7);
    let binding = [3; 32];
    if shape == (0, 0) {
        return Witness::reserve_capture(
            binding,
            [8; 32],
            ReserveSelection {
                pool: [1; 32],
                predecessor: 0,
            },
            secret,
            [9; 32],
            FieldBytes::from_field(Fp::from(9)),
        )
        .unwrap();
    }
    let inputs = match shape {
        (1, 1) => vec![Claim::new(secret, [4; 32], metadata(Class::Resolved, 2 * Q + 3)).unwrap()],
        (1, 2) => vec![Claim::new(secret, [4; 32], metadata(Class::Active, 2 * Q)).unwrap()],
        (2, 1) => vec![
            Claim::new(secret, [4; 32], metadata(Class::Mature, 3000)).unwrap(),
            Claim::new(secret, [5; 32], metadata(Class::Mature, 2000)).unwrap(),
        ],
        _ => unreachable!(),
    };
    let mut inputs = inputs;
    inputs.sort_by_key(|claim| {
        claim
            .nullifier(binding, Artifacts::profile(), secret)
            .unwrap()
            .bytes()
    });
    let commitments = inputs
        .iter()
        .map(|claim| claim.commitment(binding, Artifacts::profile()).unwrap())
        .collect::<Vec<_>>();
    let tree = NoteTree::new(&commitments).unwrap();
    let (action, outputs, payout) = match shape {
        (1, 1) => (
            Action::Redeem,
            vec![metadata(Class::Mature, 3)],
            Some(Opening::new(note::NATIVE, 2, inputs[0].owner()).unwrap()),
        ),
        (1, 2) => (
            Action::Split,
            vec![metadata(Class::Active, Q), metadata(Class::Active, Q)],
            None,
        ),
        (2, 1) => (
            Action::Merge,
            vec![metadata(Class::Mature, 904)],
            Some(Opening::new(note::NATIVE, 1, inputs[0].owner()).unwrap()),
        ),
        _ => unreachable!(),
    };
    Witness::continuation(
        binding,
        [8; 32],
        tree.root(),
        &inputs,
        (0..inputs.len())
            .map(|i| tree.membership(i as u32).unwrap())
            .collect(),
        secret,
        outputs,
        action,
        payout,
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[test]
#[ignore = "genuine K12/K14/K15 class calibration; run bounded in release"]
fn measured_current_claim_proof_classes() {
    let started = Instant::now();
    let artifacts = Artifacts::shared().unwrap();
    // Historical S13 proof profile is intentionally unsupported after the
    // coordinated funded-entry format/relation cutover.
    assert_ne!(
        hex(&Artifacts::profile()),
        "a9d9d543849b61790c4536843236a7cf5107be32f8557d927087e501fab7d51b"
    );
    let setup_ns = started.elapsed().as_nanos();
    let authorization = [10; 32];
    let mut records = vec![];
    let mut maximum_verify_ns = 0;
    for (name, shape, k) in [
        ("reserve_capture_0_0", (0, 0), 12),
        ("continuation_1_1", (1, 1), 14),
        ("continuation_1_2", (1, 2), 14),
        ("merge_2_1", (2, 1), 15),
    ] {
        let witness = witness(shape);
        let started = Instant::now();
        let evidence = artifacts.prove_bound(&witness, authorization).unwrap();
        let prove_ns = started.elapsed().as_nanos();
        let mut verify_ns = vec![];
        for _ in 0..3 {
            let started = Instant::now();
            let checked = artifacts.verify_bound(&evidence, authorization).unwrap();
            verify_ns.push(started.elapsed().as_nanos());
            assert_eq!(checked.evidence_id(), evidence.identity().unwrap());
        }
        maximum_verify_ns = maximum_verify_ns.max(*verify_ns.iter().max().unwrap());
        assert!(artifacts.verify_bound(&evidence, [11; 32]).is_err());
        if let Ok(path) = std::env::var("CEC_FEE_CLAIM_MEASUREMENTS") {
            let directory = Path::new(&path)
                .parent()
                .unwrap()
                .join("fee-claim-class-candidates");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join(format!("{name}.bin")),
                evidence.encode().unwrap(),
            )
            .unwrap();
        }
        records.push(format!("{{\"name\":\"{}\",\"k\":{},\"inputs\":{},\"outputs\":{},\"payout_atoms\":{},\"proof_bytes\":{},\"statement_bytes\":{},\"prove_samples\":1,\"prove_ns\":{},\"verify_samples\":3,\"verify_ns\":{:?}}}", name,k,shape.0,shape.1,evidence.statement.payout_atoms,evidence.proof.len(),evidence.statement.encode().unwrap().len(),prove_ns,verify_ns));
    }
    let result = format!(
        "{{\"scope\":\"genuine current cryptographic claim classes; synthetic association data, no economic/native admission claim\",\"claim_profile\":\"{}\",\"shared_setup_ns\":{},\"classes\":[{}],\"maximum_verify_ns\":{},\"refusal\":\"valid retained proof under different completed authorization intent\"}}\n",
        hex(&Artifacts::profile()),
        setup_ns,
        records.join(","),
        maximum_verify_ns
    );
    println!("{}", result);
    if let Ok(path) = std::env::var("CEC_FEE_CLAIM_MEASUREMENTS") {
        std::fs::write(path, result).unwrap();
    }
}
