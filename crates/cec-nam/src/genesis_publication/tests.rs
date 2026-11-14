use super::*;
use crate::genesis_partition::{Role, TRILLION};
// Use the same maintained synthetic input as the offline command, without a
// second fixture implementation. `crate` aliases the library in unit tests.
use crate as nam;
#[path = "synthetic.rs"]
mod synthetic;
use ed25519_dalek::Signer;

#[test]
fn genuine_revisions_freeze_independent_reconstruction_and_refusals() {
    let mut draft = synthetic::draft().unwrap();
    let artifacts = OwnerArtifacts::derive().unwrap();
    let first = synthetic::instruction(draft.instruction_context(), 1, 3, &artifacts).unwrap();
    let later = synthetic::instruction(draft.instruction_context(), 2, 5, &artifacts).unwrap();
    assert_eq!(draft.submit(first.clone()).unwrap(), Disposition::Selected);
    assert_eq!(draft.submit(later.clone()).unwrap(), Disposition::Selected);
    assert_eq!(draft.receipts()[0].disposition, Disposition::Superseded);
    assert_eq!(
        draft.submit(first.clone()).unwrap(),
        Disposition::Rejected(Reject::Authorization)
    );
    assert_eq!(
        draft.submit(later.clone()).unwrap(),
        Disposition::Rejected(Reject::Authorization)
    );

    // Genuine revision-2 control above establishes the owner relation. Change
    // only the signed statement/owner context to reach that authorization guard.
    let mut changed_output = later.clone();
    changed_output.instruction.revision = 3;
    changed_output.instruction.legs[0].amount += 1;
    assert_eq!(
        draft.submit(changed_output).unwrap(),
        Disposition::Rejected(Reject::Authorization)
    );
    let crossed = synthetic::instruction([99; 32], 3, 6, &artifacts).unwrap();
    assert_eq!(
        draft.submit(crossed).unwrap(),
        Disposition::Rejected(Reject::Authorization)
    );
    let mut wrong_owner =
        synthetic::instruction(draft.instruction_context(), 3, 6, &artifacts).unwrap();
    wrong_owner.instruction.allocation.ordinal = 1;
    // Use delegation so owner mismatch is not hidden by the self-bond guard.
    wrong_owner.instruction.legs[0].role = Role::Delegation;
    wrong_owner.evidence = artifacts
        .prove(
            pasta_curves::Fp::from(301),
            wrong_owner
                .instruction
                .message(draft.instruction_context())
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        draft.submit(wrong_owner).unwrap(),
        Disposition::Rejected(Reject::Authorization)
    );

    let signature = synthetic::finalizer()
        .sign(&draft.finalization_message().unwrap())
        .to_bytes();
    let prepared = draft.prepare_freeze(signature).unwrap();
    assert_eq!(draft.submit(first), Err(Reject::Authorization));
    assert!(draft.prepare_freeze(signature).is_err());
    let original_genesis = prepared.genesis_bytes().to_vec();
    let seal = synthetic::finalizer()
        .sign(&prepared.adoption_message().unwrap())
        .to_bytes();
    let bytes = prepared.seal(seal).unwrap();
    // The producer is dropped before independent input decoding/reconstruction.
    drop(draft);
    let rebuilt = reconstruct(&bytes, &synthetic::trust()).unwrap();
    assert_eq!(rebuilt.genesis.bytes(), original_genesis);
    let totals = rebuilt.genesis.partition().totals();
    assert_eq!(totals.issued, supply::GENESIS_CEC);
    assert_eq!(totals.future_unissued, supply::FUTURE_CEC);
    assert_eq!(totals.bonded, 5);
    assert_eq!(totals.locked, 45 * u128::from(TRILLION));
    assert_eq!(totals.liquid + totals.bonded + totals.locked, totals.issued);
    assert_eq!(rebuilt.genesis.partition().entitlements()[0].amount, 5);
    assert_eq!(
        rebuilt.genesis.partition().liquid_allocations()[0].amount,
        150 * TRILLION - 5
    );
    assert_eq!(rebuilt.receipts[0].disposition, Disposition::Superseded);
    assert_eq!(rebuilt.receipts[1].disposition, Disposition::Selected);
    for receipt in &rebuilt.receipts[2..] {
        assert!(matches!(receipt.disposition, Disposition::Rejected(_)));
    }

    for truncate in [1, 64, bytes.len() / 2] {
        assert!(reconstruct(&bytes[..bytes.len() - truncate], &synthetic::trust()).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(reconstruct(&trailing, &synthetic::trust()).is_err());
    let mut changed = bytes.clone();
    changed[6] ^= 1;
    assert!(matches!(
        reconstruct(&changed, &synthetic::trust()),
        Err(Reject::Context)
    ));
    let mut wrong_trust = synthetic::trust();
    wrong_trust.finalizer = synthetic::trust().network;
    assert!(matches!(
        reconstruct(&bytes, &wrong_trust),
        Err(Reject::Context)
    ));

    // Re-sign altered publications with the genuine finalizer: these must reach
    // archive/canonical selection checks, not merely fail the outer signature.
    let mut records = rebuilt.receipts.clone();
    records.swap(0, 1);
    assert_eq!(
        unsigned_bytes(rebuilt.parameters, &original_genesis, &records),
        Err(Reject::Encoding)
    );
    let mut records = rebuilt.receipts.clone();
    records[0].disposition = Disposition::Selected;
    let altered = signed_bundle(rebuilt.parameters, &original_genesis, &records);
    assert!(matches!(
        reconstruct(&altered, &synthetic::trust()),
        Err(Reject::Encoding)
    ));
    let mut records = rebuilt.receipts.clone();
    records.remove(0);
    for (index, record) in records.iter_mut().enumerate() {
        record.sequence = index as u32 + 1;
    }
    let altered = signed_bundle(rebuilt.parameters, &original_genesis, &records);
    assert!(matches!(
        reconstruct(&altered, &synthetic::trust()),
        Err(Reject::Authorization)
    ));

    // Schedule and destination mutations preserve valid encoding while owner or
    // finalizer authorizations remain the originals.
    let (bootstrap, registry, allocations, proof, policy, mut plan) =
        genesis_inputs(&original_genesis).unwrap();
    let input = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    plan.config.schedule.interval_blocks += 1;
    assert!(genesis::build_partitioned(&input, proof, policy, &plan.encode().unwrap()).is_err());
    plan.config.schedule.interval_blocks -= 1;
    plan.instructions[1].instruction.legs[0].pool = [44; 32];
    assert!(genesis::build_partitioned(&input, proof, policy, &plan.encode().unwrap()).is_err());
}
fn signed_bundle(parameters: Parameters, genesis: &[u8], receipts: &[Receipt]) -> Vec<u8> {
    let mut bytes = unsigned_bytes(parameters, genesis, receipts).unwrap();
    let signature = synthetic::finalizer()
        .sign(&digest(b"NAM/genesis-publication-adoption/v1", &[&bytes]))
        .to_bytes();
    bytes.extend(signature);
    bytes
}
