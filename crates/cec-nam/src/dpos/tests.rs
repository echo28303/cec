use super::*;
use crate::{
    genesis_partition::Role,
    note::{self, FieldBytes, Opening},
    proof::NoteTree,
};
use halo2_proofs::dev::MockProver;
use pasta_curves::Fp;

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
        exposures: vec![],
    }
}
fn payout_witness() -> Witness {
    let secret = Fp::from(7);
    let binding = [3; 32];
    let claim = Claim::new(secret, [4; 32], metadata(Class::Resolved, 2 * Q + 3)).unwrap();
    let tree = NoteTree::new(&[claim.commitment(binding, Artifacts::profile()).unwrap()]).unwrap();
    let payout = Opening::new(note::NATIVE, 2, claim.owner()).unwrap();
    Witness::continuation(
        binding,
        [8; 32],
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        secret,
        vec![metadata(Class::Mature, 3)],
        Action::Redeem,
        Some(payout),
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
}

#[test]
fn bounded_current_codecs_private_claim_and_action_independent_nullifier() {
    let witness = payout_witness();
    let s = &witness.statement;
    assert!(Statement::decode(&s.encode().unwrap()).unwrap() == *s);
    let claim = &witness.inputs[0];
    let bytes = claim.encode().unwrap();
    let decoded = Claim::decode(&bytes).unwrap();
    assert!(
        claim.commitment(s.binding, s.profile).unwrap()
            == decoded.commitment(s.binding, s.profile).unwrap()
    );
    let nf = claim.nullifier(s.binding, s.profile, Fp::from(7)).unwrap();
    assert!(nf == s.nullifiers[0]);
    assert!(claim.nullifier(s.binding, s.profile, Fp::from(8)).is_err());
    for action in [Action::Redeem, Action::Settle, Action::RequestExit] {
        let mut other = s.clone();
        other.action = action;
        assert!(other.nullifiers[0] == nf);
    }
    for cut in 0..bytes.len() {
        assert!(Claim::decode(&bytes[..cut]).is_err());
    }
    let mut bad = bytes.to_vec();
    bad.push(0);
    assert!(Claim::decode(&bad).is_err());
    let encoded = s.encode().unwrap();
    for cut in 0..encoded.len() {
        assert!(Statement::decode(&encoded[..cut]).is_err());
    }
    let mut bad = encoded.clone();
    bad[4] = 2;
    assert!(Statement::decode(&bad).is_err());
    let mut bad = encoded;
    bad.push(0);
    assert!(Statement::decode(&bad).is_err());
    let evidence = Evidence {
        statement: s.clone(),
        proof: vec![1; 64],
    };
    let encoded = evidence.encode().unwrap();
    assert!(Evidence::decode(&encoded).unwrap().encode().unwrap() == encoded);
    let mut bad = encoded.clone();
    bad.push(0);
    assert!(Evidence::decode(&bad).is_err());
    assert!(Evidence::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut no_commitment = s.clone();
    no_commitment.payout_commitment = None;
    assert!(no_commitment.encode().is_err());
    let mut unauthorized = s.clone();
    unauthorized.action = Action::Settle;
    assert!(unauthorized.encode().is_err());
    let mut wrong = s.clone();
    wrong.payout_atoms = 0;
    assert!(wrong.encode().is_err());
}

#[test]
fn maximal_bounded_merge_statement_and_exposure_split() {
    let mut input = metadata(Class::Active, 6);
    input.exposures = vec![
        Exposure::new([10; 32], Units::new(12).unwrap()),
        Exposure::new([11; 32], Units::new(18).unwrap()),
    ];
    let outputs = split_metadata(&input, Units::new(2).unwrap()).unwrap();
    for (old, (a, b)) in input
        .exposures
        .iter()
        .zip(outputs[0].exposures.iter().zip(&outputs[1].exposures))
    {
        assert_eq!(a.basis.checked_add(b.basis).unwrap(), old.basis);
    }
    assert!(split_metadata(&input, Units::new(1).unwrap()).is_ok());
    input.exposures[0].basis = Units::new(1).unwrap();
    assert!(split_metadata(&input, Units::new(2).unwrap()).is_err());
    let mut s = payout_witness().statement.clone();
    s.action = Action::Merge;
    s.nullifiers.push(FieldBytes::from_field(Fp::from(99)));
    s.inputs = vec![input.clone(), input.clone()];
    s.outputs[0].1 = input;
    let encoded = s.encode().unwrap();
    assert_eq!(encoded.len(), MAX_STATEMENT_BYTES);
    assert!(Statement::decode(&encoded).unwrap() == s);
}

#[test]
fn self_native_note_and_private_owner_constraints() {
    use super::proof::Relation;
    let witness = payout_witness();
    let circuit = Relation::<1, 1>::new(&witness).unwrap();
    assert!(
        MockProver::run(14, &circuit, vec![circuit.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    // Bypass constructor consistency checks in this unit to exercise the actual
    // verifier relation, as a malicious prover can supply arbitrary advice.
    let mut wrong_owner = circuit.clone();
    let payout = witness.payout_opening().unwrap();
    let mut substituted = payout.clone();
    substituted.owner = FieldBytes::from_field(note::owner(Fp::from(8)).unwrap());
    let last = wrong_owner.public.len() - 6;
    wrong_owner.public[last] = substituted.commitment().unwrap().field();
    assert!(
        MockProver::run(14, &wrong_owner, vec![wrong_owner.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    let mut wrong_asset = circuit.clone();
    substituted = payout.clone();
    substituted.asset = [12; 32];
    wrong_asset.public[last] = substituted.commitment().unwrap().field();
    assert!(
        MockProver::run(14, &wrong_asset, vec![wrong_asset.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    let mut wrong_amount = circuit.clone();
    wrong_amount.public[7] = Fp::from(3);
    assert!(
        MockProver::run(14, &wrong_amount, vec![wrong_amount.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    let mut wrong_secret = circuit.clone();
    wrong_secret.witness.secret = Fp::from(8);
    assert!(
        MockProver::run(14, &wrong_secret, vec![wrong_secret.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
}

#[test]
#[ignore = "genuine maintained K12/K14/K15 setup and claim proofs; primary owns bounded execution"]
fn genuine_adoption_self_redemption_and_public_substitution_refusal() {
    let artifacts = Artifacts::derive().unwrap();
    let adoption = Witness::adoption(
        [3; 32],
        [8; 32],
        [4; 32],
        Fp::from(7),
        metadata(Class::Active, 2 * Q + 3),
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap();
    let evidence = artifacts.prove(&adoption).unwrap();
    assert_eq!(
        artifacts.verify(&evidence).unwrap().profile(),
        Artifacts::profile()
    );
    let witness = payout_witness();
    let evidence = artifacts.prove(&witness).unwrap();
    let checked = artifacts.verify(&evidence).unwrap();
    assert_eq!(checked.evidence_id(), evidence.identity().unwrap());
    assert_eq!(checked.statement().payout_atoms, 2);
    assert!(
        checked.statement().payout_commitment
            == Some(witness.payout_opening().unwrap().commitment().unwrap())
    );
    let mut bad = evidence.clone();
    bad.statement.checkpoint[0] ^= 1;
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.native_root = FieldBytes::from_field(Fp::from(99));
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.nam_context[0] ^= 1;
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.payout_atoms = 3;
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.payout_commitment = Some(FieldBytes::from_field(Fp::from(123)));
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence;
    bad.proof.push(0);
    assert!(artifacts.verify(&bad).is_err());
}
