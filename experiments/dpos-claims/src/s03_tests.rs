use super::*;
use cec_nam::proof::NoteTree;
use ed25519_dalek::{Signer, SigningKey};
use registry::{FinancialMapping, Registry, Request, SignedRequest, stable_id};

#[test]
fn genuine_registry_to_funded_claim() {
    // Reproducible synthetic signing keys are test-only, never production keys.
    let admin = SigningKey::from_bytes(&[41; 32]);
    let consensus = SigningKey::from_bytes(&[42; 32]);
    let lifecycle = SigningKey::from_bytes(&[43; 32]);
    let mut b = Binding::synthetic(Artifacts::profile());
    b.pool = stable_id(b.network, admin.verifying_key().to_bytes());
    let mut registry = Registry::new(
        b.network,
        b.identity(),
        lifecycle.verifying_key().to_bytes(),
        1,
    )
    .unwrap();
    let secret = Fp::from(7);
    let owner = FieldBytes::from_field(note::owner(secret).unwrap());
    let mapping =
        FinancialMapping::new(b.pool, owner, FieldBytes::from_field(Fp::from(31337))).unwrap();
    let request = Request {
        network: b.network,
        context: b.identity(),
        pool: b.pool,
        operator: admin.verifying_key().to_bytes(),
        consensus_algorithm: 1,
        consensus: consensus.verifying_key().to_bytes(),
        financial: mapping,
        initial_commission: 100_000,
        commission: 100_000,
        maximum_commission: 100_000,
        self_bond_minimum: 1,
        metadata: "synthetic local fixture".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let signed = SignedRequest {
        admin_signature: admin.sign(&request.admin_message().unwrap()).to_bytes(),
        consensus_pop: consensus.sign(&request.pop_message().unwrap()).to_bytes(),
        request,
    };
    registry.apply(&signed).unwrap();
    let record = registry.get(&b.pool).unwrap();
    // Public registration serialization commits the salted root, not the owner.
    assert!(
        !signed
            .request
            .bytes()
            .unwrap()
            .windows(32)
            .any(|x| x == owner.bytes())
    );
    let opening = Opening::new(note::NATIVE, 1000, owner).unwrap();
    let nf = opening.nullifier(secret).unwrap();
    let tree = NoteTree::new(&[opening.commitment().unwrap()]).unwrap();
    let mut state = FixtureState::from_registry(&registry, b.clone(), tree.root()).unwrap();
    let (w, _, change) = state
        .prepare_funding(opening, secret, tree.membership(0).unwrap(), 7, true)
        .unwrap();
    assert_eq!(w.0.public[15], record.financial_root().unwrap().field());
    assert_eq!(change.amount, 393);
    assert_eq!(w.0.public[8], nf.field());
    let other_secret = Fp::from(8);
    let other_owner = FieldBytes::from_field(note::owner(other_secret).unwrap());
    let other_note = Opening::new(note::NATIVE, 1000, other_owner).unwrap();
    let other_tree = NoteTree::new(&[other_note.commitment().unwrap()]).unwrap();
    let other_state = FixtureState::from_registry(&registry, b.clone(), other_tree.root()).unwrap();
    assert!(
        other_state
            .prepare_funding(
                other_note.clone(),
                other_secret,
                other_tree.membership(0).unwrap(),
                7,
                true
            )
            .is_err()
    );
    let (delegate, _, _) = other_state
        .prepare_funding(
            other_note,
            other_secret,
            other_tree.membership(0).unwrap(),
            7,
            false,
        )
        .unwrap();
    assert!(
        halo2_proofs::dev::MockProver::run(K, &delegate.0, vec![delegate.0.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );
    // Producer bypassing the builder still cannot claim self-bond attribution.
    let mut theft = delegate.0.clone();
    theft.public[14] = Fp::ONE;
    theft.claim.0[10] = Fp::ONE;
    theft.public[10] = theft.claim.cm(&b);
    assert!(
        halo2_proofs::dev::MockProver::run(K, &theft, vec![theft.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    for attack in 0..3 {
        let mut changed = b.clone();
        match attack {
            0 => changed.context.policy[0] ^= 1,
            1 => changed.pool[0] ^= 1,
            _ => changed.network[0] ^= 1,
        }
        assert!(FixtureState::from_registry(&registry, changed, tree.root()).is_err());
    }
    // New funding snapshots cannot be constructed after permanent closure.
    let mut retired = registry.clone();
    let mut retirement = signed.request.clone();
    retirement.sequence = 1;
    retirement.retired = true;
    let retirement = SignedRequest {
        admin_signature: admin.sign(&retirement.admin_message().unwrap()).to_bytes(),
        consensus_pop: consensus
            .sign(&retirement.pop_message().unwrap())
            .to_bytes(),
        request: retirement,
    };
    retired.apply(&retirement).unwrap();
    let snapshot = retired.clone();
    assert!(FixtureState::from_registry(&retired, b.clone(), tree.root()).is_err());
    assert!(retired == snapshot);
    let mut tombstoned = registry.clone();
    let mut event = registry::Lifecycle {
        network: b.network,
        context: b.identity(),
        pool: b.pool,
        sequence: 1,
        tombstone: true,
        signature: [0; 64],
    };
    event.signature = lifecycle.sign(&event.message()).to_bytes();
    tombstoned.lifecycle(&event).unwrap();
    let snapshot = tombstoned.clone();
    assert!(FixtureState::from_registry(&tombstoned, b.clone(), tree.root()).is_err());
    assert!(tombstoned == snapshot);
    let a = Artifacts::derive().unwrap();
    let evidence = a.prove_funding(&w).unwrap();
    a.verify(&evidence).unwrap();
    let snapshot = state.clone();
    assert_eq!(state.admit(&a, &evidence), Err(Reject::State));
    assert!(state == snapshot);
    for changed in [&retired, &tombstoned] {
        assert!(state.admit_from_registry(changed, &a, &evidence).is_err());
        assert!(state == snapshot);
    }
    for i in [0, 4, 14, 15] {
        let mut attack = evidence.clone();
        attack.statement.values[i] += Fp::ONE;
        assert!(a.verify(&attack).is_err());
    }
    let mut ordinary_first = state.clone();
    ordinary_first
        .record_verified_ordinary_conflict(nf)
        .unwrap();
    let before = ordinary_first.clone();
    assert_eq!(
        ordinary_first.admit_from_registry(&registry, &a, &evidence),
        Err(Reject::Conflict)
    );
    assert!(ordinary_first == before);
    state.admit_from_registry(&registry, &a, &evidence).unwrap();
    let before = state.clone();
    assert_eq!(
        state.admit_from_registry(&registry, &a, &evidence),
        Err(Reject::Conflict)
    );
    assert_eq!(
        state.record_verified_ordinary_conflict(nf),
        Err(Reject::Conflict)
    );
    assert!(state == before);
    println!(
        "S03_JOIN_PASS genuine_funding_proofs=1 registry_checked_root=true amount=1000->600+393+7; unauthorized selfbond refused, ordinary delegation constraint-valid; shared native nullifier both orders refused"
    );
}
