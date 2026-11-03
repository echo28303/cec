//! Checked dispatch, immutable proof cache and live-root boundary for claims.
use super::*;
use crate::NativeCrypto;
use cec_nam::{
    dpos::{self, Class, Metadata, Units},
    genesis_partition::Role,
    note::FieldBytes,
    operation::{Body, Candidate, Context, Kind},
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};

fn field(value: u8) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[0] = value;
    FieldBytes::new(bytes).unwrap()
}
#[test]
fn claim_cache_binding_separates_compiled_profile_exact_bytes_and_context() {
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 0,
    };
    let artifact = |profile: [u8; 32]| {
        cec_nam::digest(
            b"CEC/checked-DPoS-artifact-binding/v1",
            &[&[4; 32], &profile],
        )
    };
    let binding = EvidenceBinding::Nam {
        policy: [5; 32],
        artifacts: artifact([6; 32]),
    };
    let bytes = b"canonical-claim-candidate";
    let (index, header) = Key::identity(bytes, &context, binding).unwrap();
    let key = Key {
        index,
        binding,
        context: header,
        bytes: Arc::from(bytes.as_slice()),
    };
    assert!(key.matches(&index, &header, binding, bytes));
    let other_binding = EvidenceBinding::Nam {
        policy: [5; 32],
        artifacts: artifact([7; 32]),
    };
    assert_ne!(
        Key::identity(bytes, &context, other_binding).unwrap().0,
        index
    );
    assert!(!key.matches(&index, &header, other_binding, bytes));
    assert!(!key.matches(&index, &header, binding, b"substituted-claim-candidate"));
    let mut other = context.clone();
    other.config_hash[0] ^= 1;
    assert_ne!(Key::identity(bytes, &other, binding).unwrap().0, index);
}

#[test]
#[ignore = "genuine maintained claim proof plus normal checked dispatch; primary owns bounded execution"]
fn genuine_claim_dispatch_cache_and_context_rebinding_refusals() {
    let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
    let issuer: [u8; 32] =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .unwrap()
            .try_into()
            .unwrap();
    let bootstrap = Bootstrap {
        network: [1; 32],
        native_precision: 0,
        admission_key: issuer,
    };
    let context = Context {
        bootstrap: bootstrap.identity().unwrap(),
        genesis: [2; 32],
        proof: artifacts.identity(),
        policy: [3; 32],
    };
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let bootstrap_bytes = bootstrap.encode().unwrap();
    let records = supply::encode_registry(&native, &[]).unwrap();
    let allocations = supply::encode_allocations(&[Allocation {
        ordinal: 0,
        asset: [0; 32],
        owner: field(7),
        amount: supply::GENESIS_CEC as u64,
    }])
    .unwrap();
    let declarations = GenesisConfig {
        bootstrap: &bootstrap_bytes,
        registry: &records,
        allocations: &allocations,
    };
    let mut registry = AllocationState::initialize(&declarations, &declarations)
        .unwrap()
        .registry(context.clone())
        .unwrap();
    let metadata = Metadata {
        pool: [4; 32],
        role: Role::Delegation,
        class: Class::Active,
        units: Units::from_atoms(1).unwrap(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let witness = dpos::Witness::adoption(
        [5; 32],
        [6; 32],
        [7; 32],
        field(8).field(),
        metadata,
        context.identity(),
        field(9),
    )
    .unwrap();
    let claim_artifacts = dpos::Artifacts::shared().unwrap();
    let evidence = claim_artifacts.prove(&witness).unwrap();
    assert!(Arc::ptr_eq(
        &claim_artifacts,
        &dpos::Artifacts::shared().unwrap()
    ));
    let root = field(9).bytes();
    let candidate = Candidate {
        body: Body {
            context: context.clone(),
            root: field(9),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: Kind::DposClaim {
                statement: evidence.statement.encode().unwrap(),
            },
        },
        proof: evidence.proof,
        signature: None,
    };
    let bytes = candidate.encode().unwrap();
    let crypto = NativeCrypto::new();
    let first = crypto
        .verify_nam_operation(&bytes, &context, artifacts.clone(), &[root], &registry)
        .unwrap();
    assert!(first.nam().unwrap().dpos_claim().is_some());
    assert!(matches!(
        first.nam().unwrap().effects(),
        cec_nam::proof::Effects::DposClaim { payout: None, .. }
    ));
    let before = registry.encode().unwrap();
    assert_eq!(
        registry.apply(&candidate, None),
        Err(cec_nam::Reject::Proof)
    );
    registry.apply(&candidate, first.nam()).unwrap();
    assert_eq!(registry.encode().unwrap(), before);
    let second = crypto
        .verify_nam_operation(&bytes, &context, artifacts.clone(), &[root], &registry)
        .unwrap();
    assert_eq!(first.tx_id(), second.tx_id());
    assert_eq!(crypto.verification_stats().proof_checks, 1);
    assert!(matches!(
        crypto.verify_nam_operation(
            &bytes,
            &context,
            artifacts.clone(),
            &[] as &[[u8; 32]],
            &registry
        ),
        Err(crate::CryptoError::UnknownAnchor)
    ));
    let mut rebound_root = candidate.clone();
    let mut root_statement = evidence.statement.clone();
    root_statement.native_root = field(10);
    rebound_root.body.root = field(10);
    rebound_root.body.kind = Kind::DposClaim {
        statement: root_statement.encode().unwrap(),
    };
    let verifier = cec_nam::proof::Verifier::new(context.clone(), artifacts.clone()).unwrap();
    assert!(verifier.verify(&rebound_root.encode().unwrap()).is_err());
    let mut changed = candidate.clone();
    changed.body.context.genesis[0] ^= 1;
    assert!(changed.encode().is_err());
    // Even changing BOTH outer context and the canonical public claim context
    // cannot reuse proof bytes under another authenticated verifier context.
    let mut statement = evidence.statement;
    statement.nam_context = changed.body.context.identity();
    changed.body.kind = Kind::DposClaim {
        statement: statement.encode().unwrap(),
    };
    let forged = changed.encode().unwrap();
    let verifier = cec_nam::proof::Verifier::new(changed.body.context.clone(), artifacts).unwrap();
    assert!(verifier.verify(&forged).is_err());
    let mut changed = candidate;
    changed.body.kind = Kind::Transfer;
    assert!(changed.encode().is_err());
    assert_eq!(registry.encode().unwrap(), before);
}
