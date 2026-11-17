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
        units: Units::new(units).unwrap().into(),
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

/// Checks the new nonasset encoding/proof boundary, not a fabricated ledger
/// entitlement: authenticated issuance/prefix selection remains the reducer's job.
#[test]
#[ignore = "QN01 genuine wide private claim proof; primary owns execution"]
fn qn01_wide_private_claim_proof_and_asset_refusal() {
    let total = Shares::new(super::claim::MAX_CLAIM_SHARES);
    assert!(total.get() > u128::from(u64::MAX));
    let mut input = metadata(Class::Active, 1);
    input.units = total;
    input.exposures = vec![Exposure::new([12; 32], total)];
    let encoded = input.encode().unwrap();
    assert!(Metadata::decode(&encoded).unwrap() == input);
    let mut old = encoded;
    old[4] = 5;
    assert!(Metadata::decode(&old).is_err());
    let mut over = input.clone();
    over.units = Shares::new(total.get() + 1);
    assert!(over.encode().is_err());
    let mut asset = input.clone();
    asset.class = Class::Resolved;
    asset.maturity_seconds = 1;
    assert!(asset.encode().is_err());
    let outputs = split_metadata(&input, Shares::new(total.get() / 2)).unwrap();
    assert_eq!(
        outputs[0].units.checked_add(outputs[1].units).unwrap(),
        total
    );
    assert_eq!(
        outputs[0].exposures[0]
            .basis
            .checked_add(outputs[1].exposures[0].basis)
            .unwrap(),
        total
    );
    let secret = Fp::from(7);
    let binding = [3; 32];
    let claim = Claim::new(secret, [4; 32], input).unwrap();
    let tree = NoteTree::new(&[claim.commitment(binding, Artifacts::profile()).unwrap()]).unwrap();
    let witness = Witness::continuation(
        binding,
        [8; 32],
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        secret,
        outputs,
        Action::Split,
        None,
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap();
    let artifacts = Artifacts::shared().unwrap();
    let evidence = artifacts.prove(&witness).unwrap();
    artifacts.verify(&evidence).unwrap();
    let mut substituted = evidence;
    substituted.statement.outputs[0].1.units = Shares::new(total.get() / 2 + 1);
    assert!(artifacts.verify(&substituted).is_err());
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
    input.exposures[0].basis = Units::new(1).unwrap().into();
    assert!(split_metadata(&input, Units::new(2).unwrap()).is_err());
    let mut s = payout_witness().statement.clone();
    s.action = Action::Merge;
    s.nullifiers.push(FieldBytes::from_field(Fp::from(99)));
    s.inputs = vec![input.clone(), input.clone()];
    s.outputs[0].1 = input;
    let encoded = s.encode().unwrap();
    assert_eq!(encoded.len(), 1105 + 3 * (8 + 2 * 8));
    assert!(encoded.len() <= MAX_STATEMENT_BYTES);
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
    let last = wrong_owner.public.len() - 11;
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
fn merge_two_private_inputs_memberships_and_self_payout_constraints() {
    use super::proof::Relation;
    use crate::operation::{Body, Context, Kind};
    let secret = Fp::from(7);
    let binding = [3; 32];
    let context = Context {
        bootstrap: [10; 32],
        genesis: [11; 32],
        proof: [12; 32],
        policy: [13; 32],
    };
    let mut inputs = vec![
        Claim::new(secret, [4; 32], metadata(Class::Mature, 3000)).unwrap(),
        Claim::new(secret, [5; 32], metadata(Class::Mature, 2000)).unwrap(),
    ];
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
    let payout = Opening::new(note::NATIVE, 1, inputs[0].owner()).unwrap();
    let witness = Witness::continuation(
        binding,
        [8; 32],
        tree.root(),
        &inputs,
        vec![tree.membership(0).unwrap(), tree.membership(1).unwrap()],
        secret,
        vec![metadata(Class::Mature, 904)],
        Action::Merge,
        Some(payout),
        context.identity(),
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap();
    assert_ne!(inputs[0].origin(), inputs[1].origin());
    assert_eq!(witness.output_claims()[0].origin(), inputs[0].origin());
    let circuit = Relation::<2, 1>::new(&witness).unwrap();
    assert!(
        MockProver::run(15, &circuit, vec![circuit.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    let refuses = |bad: &Relation<2, 1>| match MockProver::run(15, bad, vec![bad.public.clone()]) {
        Ok(prover) => assert!(prover.verify().is_err()),
        Err(_) => (),
    };
    // Bypass constructor checks to exercise arbitrary malicious advice at the
    // real two-input relation, including the second branch independently.
    let mut wrong_second_owner = circuit.clone();
    wrong_second_owner.witness.inputs[1].owner =
        FieldBytes::from_field(note::owner(Fp::from(8)).unwrap());
    refuses(&wrong_second_owner);
    let mut wrong_second_secret = circuit.clone();
    wrong_second_secret.public[12] = note::hash([
        Fp::from(super::claim::NF_TAG),
        Fp::from(8),
        commitments[1].field(),
    ]);
    refuses(&wrong_second_secret);
    let mut wrong_second_path = circuit.clone();
    wrong_second_path.witness.memberships[1] = witness.memberships[0].clone();
    refuses(&wrong_second_path);
    let mut missing_second_path = circuit.clone();
    missing_second_path.witness.memberships.pop();
    assert!(Relation::<2, 1>::new(&missing_second_path.witness).is_err());
    refuses(&missing_second_path);
    let mut wrong_beneficiary = circuit.clone();
    let mut substituted = witness.payout_opening().unwrap().clone();
    substituted.owner = FieldBytes::from_field(note::owner(Fp::from(8)).unwrap());
    let payout_index = wrong_beneficiary.public.len() - 11;
    wrong_beneficiary.public[payout_index] = substituted.commitment().unwrap().field();
    refuses(&wrong_beneficiary);
    let mut wrong_amount = circuit.clone();
    wrong_amount.public[7] = Fp::from(2);
    refuses(&wrong_amount);

    // Duplicate inputs fail the claim constructor/codec. Reversed distinct
    // inputs are representable claim DATA, but fail the operation's ascending
    // nullifier grammar; neither refusal is presented as a proof attack.
    assert!(
        Witness::continuation(
            binding,
            [8; 32],
            tree.root(),
            &[inputs[0].clone(), inputs[0].clone()],
            vec![tree.membership(0).unwrap(), tree.membership(0).unwrap()],
            secret,
            vec![metadata(Class::Mature, 904)],
            Action::Merge,
            witness.payout_opening().cloned(),
            context.identity(),
            witness.statement.native_root,
        )
        .is_err()
    );
    let mut duplicate = witness.statement.clone();
    duplicate.nullifiers[1] = duplicate.nullifiers[0];
    assert!(duplicate.encode().is_err());
    let statement = &witness.statement;
    let body = Body {
        admission: crate::operation::AdmissionPolicy::HistoricalNam2,
        context,
        root: statement.native_root,
        nullifiers: statement.nullifiers.clone(),
        outputs: statement.payout_commitment.into_iter().collect(),
        fee: 0,
        kind: Kind::DposClaim {
            statement: statement.encode().unwrap(),
        },
    };
    body.validate().unwrap();
    let mut swapped = statement.clone();
    swapped.inputs.swap(0, 1);
    swapped.nullifiers.swap(0, 1);
    let mut reversed = body;
    reversed.nullifiers = swapped.nullifiers.clone();
    reversed.kind = Kind::DposClaim {
        statement: swapped.encode().unwrap(),
    };
    assert!(reversed.validate().is_err());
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

fn capture_witness() -> Witness {
    Witness::reserve_capture(
        [3; 32],
        [8; 32],
        ReserveSelection {
            pool: [1; 32],
            predecessor: 0,
        },
        Fp::from(7),
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
}

#[test]
fn reserve_request_has_no_quote_output_or_future_result_and_uses_current_codec() {
    let witness = capture_witness();
    let statement = &witness.statement;
    assert!(statement.inputs.is_empty() && statement.outputs.is_empty());
    assert!(statement.nullifiers.is_empty() && statement.root.is_zero());
    assert!(statement.payout_commitment.is_none() && statement.payout_atoms == 0);
    let selection = statement.reserve_selection.unwrap();
    assert_eq!(statement.entitlement, selection.source(statement.binding));
    assert_ne!(
        statement.entitlement,
        ReserveSelection {
            predecessor: 1,
            ..selection
        }
        .source(statement.binding)
    );
    assert_ne!(
        statement.entitlement,
        CommissionSelection {
            predecessor: 0,
            through_height: 1
        }
        .source(statement.binding, selection.pool)
    );
    let bytes = statement.encode().unwrap();
    assert_eq!(bytes.len(), 345);
    assert!(Statement::decode(&bytes).unwrap() == *statement);
    for end in 0..bytes.len() {
        assert!(Statement::decode(&bytes[..end]).is_err());
    }
    let mut old = bytes.clone();
    old[4] = 2;
    assert!(Statement::decode(&old).is_err());
    let mut bad = statement.clone();
    bad.action = Action::AdoptCommission;
    assert!(bad.encode().is_err());
    let mut bad = statement.clone();
    bad.reserve_selection = None;
    assert!(bad.encode().is_err());
    let mut bad = statement.clone();
    bad.reserve_selection.as_mut().unwrap().predecessor = 1;
    assert!(bad.encode().is_err());
    let mut bad = statement.clone();
    let impossible = ReserveSelection {
        pool: selection.pool,
        predecessor: u64::MAX,
    };
    bad.reserve_selection = Some(impossible);
    bad.entitlement = impossible.source(bad.binding);
    assert!(bad.encode().is_err());
    let mut bad = statement.clone();
    bad.payout_atoms = 1;
    bad.payout_commitment = Some(FieldBytes::from_field(Fp::from(99)));
    assert!(bad.encode().is_err());
    assert!(
        Witness::retained(statement.clone(), Fp::from(8), vec![], vec![], vec![], None,).is_err()
    );
}

#[test]
fn no_output_reserve_relation_still_requires_owner_secret() {
    use super::proof::Relation;
    let witness = capture_witness();
    let circuit = Relation::<0, 0>::new(&witness).unwrap();
    assert_eq!(circuit.public.len(), 24);
    assert!(
        MockProver::run(12, &circuit, vec![circuit.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    let mut bad = circuit.clone();
    bad.witness.secret = Fp::from(8);
    assert!(
        MockProver::run(12, &bad, vec![bad.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    assert!(Relation::<0, 1>::new(&witness).is_err());
}

#[test]
#[ignore = "genuine K12 no-output owner capture and exact reserve-result realization; primary owns execution"]
fn genuine_reserve_owner_capture_realization_and_public_substitution_refusal() {
    let artifacts = Artifacts::shared().unwrap();
    let capture = capture_witness();
    let capture_evidence = artifacts.prove(&capture).unwrap();
    let checked = artifacts.verify(&capture_evidence).unwrap();
    assert_eq!(checked.statement().action, Action::CaptureReserve);
    assert!(checked.statement().outputs.is_empty());
    let mut bad = capture_evidence.clone();
    let mut selection = bad.statement.reserve_selection.unwrap();
    selection.pool = [2; 32];
    bad.statement.reserve_selection = Some(selection);
    bad.statement.entitlement = selection.source(bad.statement.binding);
    assert!(bad.statement.encode().is_ok());
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = capture_evidence.clone();
    let mut selection = bad.statement.reserve_selection.unwrap();
    selection.predecessor += 1;
    bad.statement.reserve_selection = Some(selection);
    bad.statement.entitlement = selection.source(bad.statement.binding);
    assert!(bad.statement.encode().is_ok());
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = capture_evidence.clone();
    bad.statement.genesis_owner = FieldBytes::from_field(note::owner(Fp::from(8)).unwrap());
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = capture_evidence.clone();
    bad.statement.nam_context[0] ^= 1;
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = capture_evidence;
    bad.proof.push(0);
    assert!(artifacts.verify(&bad).is_err());

    let mut reserve = metadata(Class::BondedReserve, 17);
    reserve.role = Role::SelfBond;
    reserve.exposures = vec![Exposure::new([20; 32], reserve.units)];
    let realization = Witness::reserve_realization(
        [3; 32],
        [8; 32],
        [20; 32],
        Fp::from(7),
        reserve.clone(),
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap();
    let evidence = artifacts.prove(&realization).unwrap();
    assert_eq!(
        artifacts.verify(&evidence).unwrap().statement().action,
        Action::RealizeReserve
    );
    assert_eq!(realization.output_claims()[0].origin(), [20; 32]);
    let mut bad = evidence.clone();
    bad.statement.entitlement[0] ^= 1;
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.outputs[0].1.units = Units::new(18).unwrap().into();
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence.clone();
    bad.statement.outputs[0].1.pool = [2; 32];
    assert!(artifacts.verify(&bad).is_err());
    let mut bad = evidence;
    bad.statement.action = Action::Adopt;
    assert!(artifacts.verify(&bad).is_err());
    let mut zero = reserve.clone();
    zero.units = Units::ZERO.into();
    assert!(
        Witness::reserve_realization(
            [3; 32],
            [8; 32],
            [20; 32],
            Fp::from(7),
            zero,
            [9; 32],
            FieldBytes::from_field(Fp::from(9)),
        )
        .is_err()
    );
    let ordinary = Witness::adoption(
        [3; 32],
        [8; 32],
        [20; 32],
        Fp::from(7),
        reserve,
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
    .with_reserve_selection(ReserveSelection {
        pool: [1; 32],
        predecessor: 0,
    })
    .unwrap();
    assert!(ordinary.statement.encode().is_ok());
}

fn target_witness(target_atoms: u64) -> Witness {
    let secret = Fp::from(7);
    let binding = [3; 32];
    let claim = Claim::new(secret, [4; 32], metadata(Class::Active, 6 * Q)).unwrap();
    let tree = NoteTree::new(&[claim.commitment(binding, Artifacts::profile()).unwrap()]).unwrap();
    let mut reserved = claim.metadata.clone();
    reserved.class = Class::TargetReserved;
    reserved.reservation = [6; 32];
    Witness::target_request(
        binding,
        [8; 32],
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        secret,
        reserved,
        target_atoms,
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
}

#[test]
fn target_current_codec_exact_policy_and_completion_budget() {
    let witness = target_witness(2);
    let statement = &witness.statement;
    assert_eq!(statement.target_atoms, Some(2));
    assert_eq!(statement.inputs[0].units, statement.outputs[0].1.units);
    let bytes = statement.encode().unwrap();
    assert_eq!(&bytes[..6], b"DPCS\x09\x00");
    assert!(Statement::decode(&bytes).unwrap() == *statement);
    for end in 0..bytes.len() {
        assert!(Statement::decode(&bytes[..end]).is_err());
    }
    let mut old = bytes.clone();
    old[4] = 3;
    assert!(Statement::decode(&old).is_err());
    let mut missing = statement.clone();
    missing.target_atoms = None;
    assert!(missing.encode().is_err());
    let mut ordinary = statement.clone();
    ordinary.action = Action::RequestExit;
    assert!(ordinary.encode().is_err());
    ordinary.target_atoms = None;
    ordinary.encode().unwrap();
    assert!(ordinary.nullifiers == statement.nullifiers);
    let mut other_target = statement.clone();
    other_target.target_atoms = Some(0);
    assert!(other_target.nullifiers == statement.nullifiers);
    assert_ne!(other_target.encode().unwrap(), bytes);
    assert!(Statement::decode(&other_target.encode().unwrap()).unwrap() == other_target);
    let mut reserved = statement.outputs[0].1.clone();
    assert!(Metadata::decode(&reserved.encode().unwrap()).unwrap() == reserved);
    let ordinary_size = reserved.encode().unwrap().len();
    reserved.target_lineage = [31; 32];
    let lineage_bytes = reserved.encode().unwrap();
    assert_eq!(lineage_bytes.len(), ordinary_size + 32);
    assert_eq!(&lineage_bytes[..6], b"DPCM\x07\x01");
    assert!(Metadata::decode(&lineage_bytes).unwrap() == reserved);
    let mut noncanonical = lineage_bytes.clone();
    noncanonical[ordinary_size..].fill(0);
    assert!(Metadata::decode(&noncanonical).is_err());
    let mut old_metadata = lineage_bytes;
    old_metadata[4] = 1;
    assert!(Metadata::decode(&old_metadata).is_err());
    let mut active = reserved.clone();
    active.class = Class::Active;
    active.reservation = [0; 32];
    let exit = metadata(Class::Exit, Q);
    assert_eq!(
        reserved.reserved_slots(),
        2 + active.reserved_slots() + exit.reserved_slots()
    );
    reserved.reservation = [0; 32];
    assert!(reserved.encode().is_err());
    reserved.reservation = [6; 32];
    reserved.units = Units::ZERO.into();
    assert!(reserved.encode().is_err());
}

#[test]
fn target_public_instance_is_constrained_to_u64_and_owner_continues() {
    use super::proof::Relation;
    let witness = target_witness(u64::MAX);
    let circuit = Relation::<1, 1>::new(&witness).unwrap();
    let target_index = circuit.public.len() - 4;
    assert_eq!(circuit.public[target_index], Fp::from(u64::MAX));
    assert!(
        MockProver::run(14, &circuit, vec![circuit.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    // Bypass the Rust u64/codec envelope to exercise the actual range gadget.
    let mut oversized = circuit.clone();
    oversized.public[target_index] = Fp::from(u64::MAX) + Fp::from(1);
    assert!(
        MockProver::run(14, &oversized, vec![oversized.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    let mut wrong_owner = circuit;
    wrong_owner.witness.secret = Fp::from(8);
    assert!(
        MockProver::run(14, &wrong_owner, vec![wrong_owner.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
}

#[test]
#[ignore = "genuine current-profile target proof and public substitution refusal; primary owns execution"]
fn genuine_target_owner_proof_binds_exact_target_and_scope() {
    let artifacts = Artifacts::shared().unwrap();
    let witness = target_witness(2);
    let evidence = artifacts.prove(&witness).unwrap();
    assert_eq!(
        artifacts
            .verify(&evidence)
            .unwrap()
            .statement()
            .target_atoms,
        Some(2)
    );
    let mut other_target = evidence.clone();
    other_target.statement.target_atoms = Some(3);
    other_target.statement.encode().unwrap();
    assert_eq!(artifacts.verify(&other_target).err(), Some(Reject::Proof));
    let mut zero_target = evidence.clone();
    zero_target.statement.target_atoms = Some(0);
    assert_eq!(artifacts.verify(&zero_target).err(), Some(Reject::Proof));
    let mut ordinary = evidence.clone();
    ordinary.statement.action = Action::RequestExit;
    ordinary.statement.target_atoms = None;
    ordinary.statement.encode().unwrap();
    assert!(ordinary.statement.nullifiers == evidence.statement.nullifiers);
    assert_eq!(artifacts.verify(&ordinary).err(), Some(Reject::Proof));
    let mut wrong_context = evidence.clone();
    wrong_context.statement.nam_context[0] ^= 1;
    assert_eq!(artifacts.verify(&wrong_context).err(), Some(Reject::Proof));
    let mut wrong_scope = evidence;
    wrong_scope.statement.inputs[0].pool = [2; 32];
    assert_eq!(artifacts.verify(&wrong_scope).err(), Some(Reject::Proof));
}

#[test]
fn reserve_current_codec_asset_dimension_and_completion_budget() {
    // Public codec/resource facts only; joined ledger tests own acceptance.
    let mut statement = target_witness(0).statement.clone();
    statement.action = Action::RequestReserve;
    statement.target_atoms = None;
    let input = &mut statement.inputs[0];
    input.class = Class::BondedReserve;
    input.role = Role::SelfBond;
    input.target_lineage = [0; 32];
    let mut lock = input.clone();
    lock.class = Class::ReserveReserved;
    lock.reservation = statement.nullifiers[0].bytes();
    statement.outputs[0].1 = lock.clone();
    let bytes = statement.encode().unwrap();
    assert!(Statement::decode(&bytes).unwrap() == statement);
    assert_eq!(statement.inputs[0].reserved_slots(), 5);
    assert_eq!(lock.reserved_slots(), 4);
    assert!(!lock.class.is_shares() && lock.class.is_reserved());
    let mut old = bytes.clone();
    old[4] = 4;
    assert!(Statement::decode(&old).is_err());
    let mut wrong = statement.clone();
    wrong.target_atoms = Some(0);
    assert!(wrong.encode().is_err());
    wrong = statement.clone();
    wrong.outputs.push(wrong.outputs[0].clone());
    assert!(wrong.encode().is_err());
    for n in 0..4 {
        let mut malformed = lock.clone();
        match n {
            0 => malformed.units = Units::ZERO.into(),
            1 => malformed.role = Role::Delegation,
            2 => malformed.maturity_seconds = 1,
            _ => malformed.target_lineage = [8; 32],
        }
        assert!(malformed.encode().is_err());
    }
}

fn move_witness(partial: bool) -> Witness {
    let secret = Fp::from(7);
    let binding = [3; 32];
    let mut active = metadata(Class::Active, 6 * Q);
    active.exposures = vec![Exposure::new([10; 32], active.units)];
    let claim = Claim::new(secret, [4; 32], active).unwrap();
    let tree = NoteTree::new(&[claim.commitment(binding, Artifacts::profile()).unwrap()]).unwrap();
    let mut outputs = if partial {
        split_metadata(&claim.metadata, Units::new(4 * Q).unwrap()).unwrap()
    } else {
        vec![claim.metadata.clone()]
    };
    let pending = outputs.last_mut().unwrap();
    pending.class = Class::MoveReserved;
    pending.reservation = claim
        .nullifier(binding, Artifacts::profile(), secret)
        .unwrap()
        .bytes();
    Witness::move_request(
        binding,
        [8; 32],
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        secret,
        outputs,
        [2; 32],
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap()
}

#[test]
fn move_codec_binds_destination_units_lineage_and_bounded_shapes() {
    for partial in [false, true] {
        let witness = move_witness(partial);
        let statement = &witness.statement;
        assert_eq!(statement.action, Action::RequestMove);
        assert_eq!(statement.move_destination, Some([2; 32]));
        let lock = &statement.outputs.last().unwrap().1;
        assert_eq!(lock.class, Class::MoveReserved);
        assert!(lock.class.is_reserved());
        assert_eq!(lock.reserved_slots(), 11);
        assert_eq!(lock.units.get(), if partial { 2 * Q } else { 6 * Q }.into());
        let encoded = statement.encode().unwrap();
        assert_eq!(&encoded[..6], b"DPCS\x09\x00");
        assert!(Statement::decode(&encoded).unwrap() == *statement);
        for end in 0..encoded.len() {
            assert!(Statement::decode(&encoded[..end]).is_err());
        }
        let mut old = encoded;
        old[4] = 8;
        assert!(Statement::decode(&old).is_err());
        for destination in [None, Some([0; 32]), Some(statement.inputs[0].pool)] {
            let mut invalid = statement.clone();
            invalid.move_destination = destination;
            assert!(invalid.encode().is_err());
        }
        let mut competing = statement.clone();
        competing.move_destination = Some([12; 32]);
        assert!(competing.nullifiers == statement.nullifiers);
        assert_ne!(competing.encode().unwrap(), statement.encode().unwrap());
        let mut exit = statement.clone();
        exit.action = Action::RequestExit;
        assert!(exit.encode().is_err());
        exit.move_destination = None;
        exit.encode().unwrap();
        assert!(exit.nullifiers == statement.nullifiers);
    }
    let mut full = metadata(Class::Active, 6 * Q);
    full.target_lineage = [20; 32];
    full.move_lineage = [21; 32];
    full.exposures = vec![
        Exposure::new([10; 32], full.units),
        Exposure::new([11; 32], full.units),
    ];
    let encoded = full.encode().unwrap();
    assert_eq!(encoded.len(), MAX_METADATA_BYTES);
    assert_eq!(MAX_METADATA_BYTES, 321);
    assert_eq!(&encoded[..6], b"DPCM\x07\x03");
    assert!(Metadata::decode(&encoded).unwrap() == full);
    let split = split_metadata(&full, Units::new(2 * Q).unwrap()).unwrap();
    for output in split {
        assert_eq!(output.move_lineage, full.move_lineage);
        assert_eq!(output.target_lineage, full.target_lineage);
    }
    let claim = Claim::new(Fp::from(7), [4; 32], full.clone()).unwrap();
    let private = claim.encode().unwrap();
    assert_eq!(private.len(), MAX_CLAIM_BYTES);
    assert!(Claim::decode(&private).is_ok());
    let mut old = encoded.clone();
    old[4] = 6;
    assert!(Metadata::decode(&old).is_err());
    let mut zero_lineage = encoded;
    zero_lineage[MAX_METADATA_BYTES - 32..].fill(0);
    assert!(Metadata::decode(&zero_lineage).is_err());
    let mut largest = move_witness(true).statement.clone();
    largest.inputs[0] = full.clone();
    largest.outputs[0].1 = full.clone();
    full.class = Class::MoveReserved;
    full.reservation = [22; 32];
    largest.outputs[1].1 = full;
    let largest_bytes = largest.encode().unwrap();
    assert_eq!(largest_bytes.len(), MAX_STATEMENT_BYTES);
    assert_eq!(MAX_STATEMENT_BYTES, 1329 + 3 * (8 + 2 * 8));
    assert!(Statement::decode(&largest_bytes).unwrap() == largest);
}

#[test]
fn move_relation_constrains_five_bit_actions_and_destination_limbs() {
    use super::proof::Relation;
    let witness = move_witness(false);
    let circuit = Relation::<1, 1>::new(&witness).unwrap();
    assert!(
        MockProver::run(14, &circuit, vec![circuit.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    // A Move cannot consume the same authenticated input with another owner.
    let mut wrong_owner = circuit.clone();
    wrong_owner.witness.secret = Fp::from(8);
    assert!(
        MockProver::run(14, &wrong_owner, vec![wrong_owner.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    for tag in [0u64, 21, 31, 32] {
        let mut invalid = circuit.clone();
        invalid.public[6] = Fp::from(tag);
        assert!(
            MockProver::run(14, &invalid, vec![invalid.public.clone()])
                .unwrap()
                .verify()
                .is_err()
        );
    }
    let mut invalid = circuit;
    let last = invalid.public.len() - 2;
    invalid.public[last] = Fp::from(u64::MAX) * Fp::from(u64::MAX)
        + Fp::from(u64::MAX)
        + Fp::from(u64::MAX)
        + Fp::from(1);
    assert!(
        MockProver::run(14, &invalid, vec![invalid.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
}

#[test]
#[ignore = "genuine current-profile move proof and destination substitution refusal; primary owns execution"]
fn genuine_move_owner_proof_binds_destination_units_and_scope() {
    let artifacts = Artifacts::shared().unwrap();
    let witness = move_witness(true);
    let evidence = artifacts.prove(&witness).unwrap();
    assert_eq!(
        artifacts
            .verify(&evidence)
            .unwrap()
            .statement()
            .move_destination,
        Some([2; 32])
    );
    let mut destination = evidence.clone();
    destination.statement.move_destination = Some([12; 32]);
    destination.statement.encode().unwrap();
    assert_eq!(artifacts.verify(&destination).err(), Some(Reject::Proof));
    let mut quantity = evidence.clone();
    quantity.statement.outputs[1].1.units = Units::new(Q).unwrap().into();
    assert_eq!(artifacts.verify(&quantity).err(), Some(Reject::Proof));
    let mut lineage = evidence.clone();
    lineage.statement.outputs[0].1.move_lineage = [23; 32];
    assert_eq!(artifacts.verify(&lineage).err(), Some(Reject::Proof));
    let mut exit = evidence;
    exit.statement.action = Action::RequestExit;
    exit.statement.move_destination = None;
    assert!(exit.statement.nullifiers == witness.statement.nullifiers);
    assert_eq!(artifacts.verify(&exit).err(), Some(Reject::Proof));
}

#[test]
fn pending_entry_claim_binds_owned_principal_and_refuses_old_formats() {
    let source = [42; 32];
    let mut pending = metadata(Class::PendingEntry, 17 * Q);
    pending.reservation = source;
    pending.exposures = vec![Exposure::new(source, pending.units)];
    assert_eq!(pending.reserved_slots(), 11);
    let witness = Witness::deposit(
        [3; 32],
        [8; 32],
        source,
        Fp::from(7),
        pending.clone(),
        [9; 32],
        FieldBytes::from_field(Fp::from(9)),
    )
    .unwrap();
    assert_eq!(witness.statement.principal_atoms().unwrap(), 17);
    let bytes = witness.statement.encode().unwrap();
    assert!(Statement::decode(&bytes).unwrap() == witness.statement);
    let mut old = bytes;
    old[4] = 6;
    assert!(Statement::decode(&old).is_err());
    let mut old = pending.encode().unwrap();
    old[4] = 4;
    assert!(Metadata::decode(&old).is_err());
    let circuit = super::proof::Relation::<0, 1>::new(&witness).unwrap();
    MockProver::run(12, &circuit, vec![circuit.public.clone()])
        .unwrap()
        .assert_satisfied();
    let mut wrong_owner = circuit.clone();
    wrong_owner.witness.secret = Fp::from(8);
    assert!(
        MockProver::run(12, &wrong_owner, vec![wrong_owner.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    let mut changed = witness.statement.clone();
    changed.outputs[0].1.units = Units::new(16 * Q).unwrap().into();
    changed.outputs[0].1.exposures[0].basis = changed.outputs[0].1.units;
    let changed_fields = changed.fields().unwrap();
    assert!(
        MockProver::run(12, &circuit, vec![changed_fields])
            .unwrap()
            .verify()
            .is_err()
    );
    pending.units = Units::new(17 * Q + 1).unwrap().into();
    pending.exposures[0].basis = pending.units;
    assert!(
        Witness::deposit(
            [3; 32],
            [8; 32],
            source,
            Fp::from(7),
            pending,
            [9; 32],
            FieldBytes::from_field(Fp::from(9))
        )
        .is_err()
    );
}
