use super::*;
use cec_nam::proof::NoteTree;
use halo2_proofs::dev::MockProver;
fn mock_f(f: &Funding) -> bool {
    MockProver::run(K, f, vec![f.public.clone()])
        .unwrap()
        .verify()
        .is_ok()
}
fn mock_c(c: &Continuation) -> bool {
    MockProver::run(K, c, vec![c.public.clone()])
        .unwrap()
        .verify()
        .is_ok()
}
fn refresh_f(f: &mut Funding) {
    let b = binding();
    f.public[9] = f.change.cm();
    f.public[10] = f.claim.cm(&b);
}
fn refresh_c(c: &mut Continuation) {
    let b = binding();
    c.public[9] = c.retained.cm(&b);
    c.public[10] = c.exiting.cm(&b);
}
fn binding() -> Binding {
    Binding::synthetic(Artifacts::profile())
}
fn fixture() -> (
    FixtureState,
    FundingWitness,
    OwnedClaim,
    Opening,
    FieldBytes,
) {
    let b = binding();
    let secret = Fp::from(7);
    let own = FieldBytes::from_field(note::owner(secret).unwrap());
    let opening = Opening::new(note::NATIVE, 1000, own).unwrap();
    let nf = opening.nullifier(secret).unwrap();
    let t = NoteTree::new(&[
        FieldBytes::from_field(Fp::from(1234)),
        opening.commitment().unwrap(),
        FieldBytes::from_field(Fp::from(3456)),
    ])
    .unwrap();
    let s = FixtureState::new(b, t.root(), own);
    let (f, claim, change) = s
        .prepare_funding(opening, secret, t.membership(1).unwrap(), 7, true)
        .unwrap();
    (s, f, claim, change, nf)
}
#[test]
fn mock_contract_and_private_refusals() {
    let (f, c) = state::empty_circuits(Artifacts::profile());
    assert!(mock_f(&f));
    assert!(mock_c(&c));
    let mut zero = f.clone();
    zero.public[12] = Fp::ZERO;
    zero.change.amount = Fp::from(400);
    refresh_f(&mut zero);
    assert!(mock_f(&zero));
    for attack in 0..11 {
        let mut x = f.clone();
        match attack {
            0 => x.secret += Fp::ONE,
            1 => {
                x.change.owner = note::owner_hash(Fp::from(8));
                refresh_f(&mut x);
            }
            2 => {
                x.claim.0[0] = note::owner_hash(Fp::from(8));
                refresh_f(&mut x);
            }
            3 => {
                x.public[4] += Fp::ONE;
            }
            4 => {
                x.input.asset[1] = Fp::ONE;
                let cm = x.input.cm();
                x.public[7] = x.path.root(FieldBytes::from_field(cm)).field();
                x.public[8] = note::nullifier_hash(x.secret, cm);
            }
            5 => {
                x.change.amount += Fp::ONE;
                refresh_f(&mut x);
            }
            6 => x.public[8] += Fp::ONE,
            7 => x.path.siblings[17] = FieldBytes::from_field(Fp::from(444)),
            8 => {
                x.authority_salt += Fp::ONE;
            }
            9 => {
                x.claim.0[4] = Fp::ONE;
                refresh_f(&mut x);
            }
            10 => {
                let mut v = Fp::ONE;
                for _ in 0..128 {
                    v += v;
                }
                x.public[0] = v;
            }
            _ => unreachable!(),
        }
        assert!(!mock_f(&x), "funding attack {attack}");
    }
    // Another valid native owner cannot assert the registered operator's selfbond.
    let mut thief = f.clone();
    thief.secret = Fp::from(8);
    let owner = note::owner_hash(thief.secret);
    thief.input.owner = owner;
    thief.change.owner = owner;
    thief.claim.0[0] = owner;
    let cm = thief.input.cm();
    thief.public[7] = thief.path.root(FieldBytes::from_field(cm)).field();
    thief.public[8] = note::nullifier_hash(thief.secret, cm);
    refresh_f(&mut thief);
    assert!(!mock_f(&thief));
    thief.public[14] = Fp::ZERO;
    thief.claim.0[10] = Fp::ZERO;
    refresh_f(&mut thief);
    assert!(mock_f(&thief));
    // Padding cannot secretly authorize a second owner at another tree position.
    let mut padding = f.clone();
    padding.secret = Fp::from(991);
    let owner = note::owner_hash(padding.secret);
    padding.input.owner = owner;
    padding.change.owner = owner;
    padding.claim.0[0] = owner;
    let cm = padding.input.cm();
    padding.public[7] = padding.path.root(FieldBytes::from_field(cm)).field();
    padding.public[8] = note::nullifier_hash(padding.secret, cm);
    padding.authority_salt = Fp::from(99);
    padding.authority_position = 1;
    let pool = note::asset_limbs(binding().pool);
    padding.authority_siblings[0] = circuit::tagged(
        AUTH_TAG,
        &[pool[0], pool[1], f.input.owner, f.authority_salt],
    );
    refresh_f(&mut padding);
    assert!(!mock_f(&padding));
    for attack in 0..18 {
        let mut x = c.clone();
        match attack {
            0 => x.secret += Fp::ONE,
            1 => x.retained.0[0] = note::owner_hash(Fp::from(8)),
            2 => x.exiting.0[0] = note::owner_hash(Fp::from(8)),
            3 => x.retained.0[2] += Fp::ONE,
            4 => x.retained.0[3] = Fp::ZERO,
            5 => x.retained.0[3] = Fp::from(2),
            6 => x.retained.0[2] = Fp::from(1512), // denominator3 cannot encode an integer
            7 => x.retained.0[4] -= Fp::ONE,
            8 => x.exiting.0[4] += Fp::ONE,
            9 => x.retained.0[5] = Fp::ZERO,
            10 => x.exiting.0[7] -= Fp::ONE,
            11 => x.exiting.0[8] -= Fp::ONE,
            12 => x.retained.0[1] = Fp::from(3), // no unrestricted/redelegation class
            13 => x.retained.0[2] = -Fp::ONE,
            14 => {
                let mut v = Fp::ONE;
                for _ in 0..32 {
                    v += v;
                }
                x.retained.0[2] = v;
            }
            15 => x.exiting.0[11] = x.retained.0[11],
            16 => x.input.0[9] += Fp::ONE,
            17 => x.exiting.0[10] = Fp::ZERO,
            _ => unreachable!(),
        }
        refresh_c(&mut x);
        assert!(!mock_c(&x), "continuation attack {attack}");
    }
    println!(
        "MOCK_PASS funding+continuation valid; zero offered fee;11 funding mutations;18 continuation mutations; independently owned selfbond theft refused, delegation allowed"
    );
}
#[test]
fn genuine_joined_proofs_and_state_refusals() {
    let a = Artifacts::derive().unwrap();
    let (mut state, f, claim, change, nf) = fixture();
    assert_eq!(f.0.public[8], nf.field());
    assert_eq!(change.amount, 393);
    assert_eq!(f.0.input.amount, Fp::from(1000));
    let start = Instant::now();
    let fund = a.prove_funding(&f).unwrap();
    let fund_prove = start.elapsed();
    let start = Instant::now();
    a.verify(&fund).unwrap();
    let fund_verify = start.elapsed();
    let encoded = fund.statement.encode();
    assert!(Statement::decode(&encoded).unwrap() == fund.statement);
    // Ordinary NAM and staking funding share the exact canonical nullifier, both orders.
    let mut prior = state.clone();
    prior.record_verified_ordinary_conflict(nf).unwrap();
    let snapshot = prior.clone();
    assert_eq!(prior.admit(&a, &fund), Err(Reject::Conflict));
    assert!(prior == snapshot);
    state.admit(&a, &fund).unwrap();
    let snapshot = state.clone();
    assert_eq!(state.admit(&a, &fund), Err(Reject::Conflict));
    assert!(state == snapshot);
    assert_eq!(
        state.record_verified_ordinary_conflict(nf),
        Err(Reject::Conflict)
    );
    assert!(state == snapshot);
    state.activate_and_reward().unwrap();
    let (c, retained, exiting) = state.prepare_continuation(&claim, Fp::from(7)).unwrap();
    assert!(c.0.input.0 == claim.opening.0);
    assert_eq!(retained.opening.0[2], Fp::from(1510));
    assert_eq!(exiting.opening.0[2], Fp::from(302));
    assert_eq!(retained.opening.0[4] + exiting.opening.0[4], Fp::from(600));
    let start = Instant::now();
    let cont = a.prove_continuation(&c).unwrap();
    let cont_prove = start.elapsed();
    let start = Instant::now();
    a.verify(&cont).unwrap();
    let cont_verify = start.elapsed();
    for e in [&fund, &cont] {
        for i in 0..e.statement.values.len() {
            let mut bad = e.clone();
            bad.statement.values[i] += Fp::ONE;
            assert!(a.verify(&bad).is_err(), "altered public {i}");
        }
        let mut bad = e.clone();
        bad.proof.push(0);
        assert!(a.verify(&bad).is_err());
        let mut bad = e.clone();
        bad.proof.pop();
        assert!(a.verify(&bad).is_err());
        let mut bad = e.clone();
        bad.proof[0] ^= 1;
        assert!(a.verify(&bad).is_err());
    }
    let mut wrong_action = fund.clone();
    wrong_action.statement.action = Action::SplitExit;
    assert!(a.verify(&wrong_action).is_err());
    let snapshot = state.clone();
    assert!(state.admit(&a, &fund).is_err());
    assert!(state == snapshot);
    // Independently exercise EXACT component-fixture admission checks after the proof boundary;
    // these mutations are not claimed to be valid proofs.
    for i in [
        0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    ] {
        let mut bad = cont.statement.clone();
        bad.values[i] += Fp::ONE;
        assert!(state.admit_statement(&bad).is_err(), "state field {i}");
        assert!(state == snapshot);
    }
    state.admit(&a, &cont).unwrap();
    let snapshot = state.clone();
    assert_eq!(state.admit(&a, &cont), Err(Reject::Conflict));
    assert!(state == snapshot);
    a.verify(&cont).unwrap();
    // Claim NF is independent of successor randomness/action descriptor.
    let mut sibling = c.0.clone();
    sibling.exiting.0[11] += Fp::ONE;
    refresh_c(&mut sibling);
    assert_eq!(sibling.public[8], cont.statement.values[8]);
    assert!(mock_c(&sibling));
    let sibling_statement = Statement {
        action: Action::SplitExit,
        values: sibling.public,
    };
    assert_eq!(
        state.admit_statement(&sibling_statement),
        Err(Reject::Conflict)
    );
    assert!(state == snapshot);
    for cut in [0, 1, encoded.len() - 1] {
        assert!(Statement::decode(&encoded[..cut]).is_err());
    }
    let mut extra = encoded.clone();
    extra.push(0);
    assert!(Statement::decode(&extra).is_err());
    let mut noncanonical = encoded.clone();
    let start = b"CEC-DPoS-S02\x01".len() + 1;
    noncanonical[start..start + 32].fill(255);
    assert!(Statement::decode(&noncanonical).is_err());
    println!(
        "GENUINE_PASS samples=1/profile K={K} backend=Halo2-0.4-Pasta-Poseidon; funding_setup_s={:.6} continuation_setup_s={:.6} funding_prove_s={:.6} continuation_prove_s={:.6} funding_verify_s={:.6} continuation_verify_s={:.6} funding_proof_bytes={} continuation_proof_bytes={} funding_public_bytes={} continuation_public_bytes={}",
        a.observations.funding_setup.as_secs_f64(),
        a.observations.continuation_setup.as_secs_f64(),
        fund_prove.as_secs_f64(),
        cont_prove.as_secs_f64(),
        fund_verify.as_secs_f64(),
        cont_verify.as_secs_f64(),
        fund.proof.len(),
        cont.proof.len(),
        fund.statement.encode().len(),
        cont.statement.encode().len()
    );
}
