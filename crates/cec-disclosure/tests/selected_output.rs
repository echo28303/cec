use cec_disclosure::{
    DisclosureError, ReceiptOrigin, SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1,
    check_candidate, receipt_origin,
};
use cec_nam::{
    dpos::{Action, ReserveSelection, Statement},
    note::{FieldBytes, Opening},
    operation::{Body, Candidate, Context, Kind, MAX_CANDIDATE},
    supply::SupplyPolicy,
};
use zeroize::Zeroizing;

// Synthetic data only. Commitments use real current NAM arithmetic; candidate
// proof bytes below are opaque placeholders, never valid monetary proofs.
fn field(value: u64) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    FieldBytes::new(bytes).unwrap()
}

fn fixture() -> (SelectedOutputDisclosureV1, Candidate) {
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: [3; 32],
        policy: [4; 32],
    };
    let opening = Opening {
        asset: [15; 32],
        amount: 1_234_567_890,
        owner: field(41),
        rho: field(43),
    };
    let mut other = opening.clone();
    other.rho = field(44);
    let candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: context.clone(),
            root: field(19),
            nullifiers: vec![field(23)],
            outputs: vec![other.commitment().unwrap(), opening.commitment().unwrap()],
            fee: 7,
            kind: Kind::Transfer,
        },
        proof: b"S01 opaque placeholder, not a monetary proof".to_vec(),
        signature: None,
    };
    let disclosure = SelectedOutputDisclosureV1 {
        context,
        transaction: candidate.identity().unwrap(),
        output_index: 1,
        opening,
    };
    (disclosure, candidate)
}

fn refusal(
    disclosure: &SelectedOutputDisclosureV1,
    candidate: &Candidate,
    expected: &Context,
    error: DisclosureError,
) {
    assert_eq!(
        check_candidate(
            &disclosure.encode().unwrap(),
            &candidate.encode().unwrap(),
            expected,
        )
        .err(),
        Some(error),
    );
}

#[test]
fn exact_wire_round_trip_and_real_commitment_binding() {
    let (disclosure, candidate) = fixture();
    let bytes: Zeroizing<Vec<u8>> = disclosure.encode().unwrap();
    assert_eq!(SELECTED_OUTPUT_DISCLOSURE_V1_LEN, 274);
    assert_eq!(bytes.len(), 274);
    assert_eq!(&bytes[..8], b"CECVSP01");
    for (offset, id) in [
        (8, disclosure.context.bootstrap),
        (40, disclosure.context.genesis),
        (72, disclosure.context.proof),
        (104, disclosure.context.policy),
        (136, disclosure.transaction),
    ] {
        assert_eq!(&bytes[offset..offset + 32], &id);
    }
    assert_eq!(&bytes[168..170], &1_u16.to_le_bytes());
    assert_eq!(&bytes[170..202], &disclosure.opening.asset);
    assert_eq!(&bytes[202..210], &disclosure.opening.amount.to_le_bytes());
    assert_eq!(&bytes[210..242], &disclosure.opening.owner.bytes());
    assert_eq!(&bytes[242..274], &disclosure.opening.rho.bytes());
    let decoded = SelectedOutputDisclosureV1::decode(&bytes).unwrap();
    assert!(decoded == disclosure);
    assert!(decoded.encode().unwrap() == bytes);
    let candidate_bytes = candidate.encode().unwrap();
    assert!(Candidate::decode(&candidate_bytes).unwrap() == candidate);
    assert!(candidate.body.outputs[0] != candidate.body.outputs[1]);
    let checked = check_candidate(&bytes, &candidate_bytes, &disclosure.context).unwrap();
    assert!(checked.disclosure() == &disclosure);
}

#[test]
fn each_context_component_is_checked_against_independent_expectations() {
    let (disclosure, candidate) = fixture();
    for component in 0..4 {
        let mut wrong = disclosure.context.clone();
        match component {
            0 => wrong.bootstrap[0] ^= 1,
            1 => wrong.genesis[0] ^= 1,
            2 => wrong.proof[0] ^= 1,
            _ => wrong.policy[0] ^= 1,
        }
        let mut record = disclosure.clone();
        record.context = wrong.clone();
        refusal(
            &record,
            &candidate,
            &disclosure.context,
            DisclosureError::ContextMismatch,
        );
        let mut changed = candidate.clone();
        changed.body.context = wrong.clone();
        refusal(
            &disclosure,
            &changed,
            &disclosure.context,
            DisclosureError::ContextMismatch,
        );
        // A coherent pair must still fail against the original expectation.
        record.transaction = changed.identity().unwrap();
        refusal(
            &record,
            &changed,
            &disclosure.context,
            DisclosureError::ContextMismatch,
        );
        // A caller's different expectation is never replaced with record data.
        refusal(
            &disclosure,
            &candidate,
            &wrong,
            DisclosureError::ContextMismatch,
        );
    }
}

#[test]
fn transaction_identity_covers_body_and_opaque_proof_bytes() {
    let (mut disclosure, candidate) = fixture();
    let original = disclosure.clone();
    disclosure.transaction[0] ^= 1;
    refusal(
        &disclosure,
        &candidate,
        &original.context,
        DisclosureError::TransactionMismatch,
    );
    for mutation in 0..5 {
        let mut changed = candidate.clone();
        match mutation {
            0 => changed.body.fee += 1,
            1 => changed.body.root = field(20),
            2 => changed.body.nullifiers[0] = field(24),
            3 => changed.body.outputs.swap(0, 1),
            _ => changed.proof[0] ^= 1,
        }
        refusal(
            &original,
            &changed,
            &original.context,
            DisclosureError::TransactionMismatch,
        );
    }
}

#[test]
fn all_opening_fields_and_the_actual_output_slot_are_bound() {
    let (disclosure, candidate) = fixture();
    for mutation in 0..5 {
        let mut changed = disclosure.clone();
        match mutation {
            0 => changed.opening.asset[31] ^= 0x80,
            1 => changed.opening.amount += 1,
            2 => changed.opening.owner = field(42),
            3 => changed.opening.rho = field(45),
            _ => changed.output_index = 0, // Exists, but belongs to another opening.
        }
        refusal(
            &changed,
            &candidate,
            &disclosure.context,
            DisclosureError::CommitmentMismatch,
        );
    }
    for index in [2, u16::MAX] {
        let mut changed = disclosure.clone();
        changed.output_index = index;
        refusal(
            &changed,
            &candidate,
            &disclosure.context,
            DisclosureError::OutputIndex,
        );
    }
}

#[test]
fn strict_record_encoding_and_opening_refusals() {
    let (disclosure, candidate) = fixture();
    let bytes = disclosure.encode().unwrap();
    for length in 0..bytes.len() {
        assert_eq!(
            SelectedOutputDisclosureV1::decode(&bytes[..length]).err(),
            Some(DisclosureError::InvalidEncoding)
        );
    }
    let mut extended = bytes.clone();
    extended.push(0);
    assert_eq!(
        SelectedOutputDisclosureV1::decode(&extended).err(),
        Some(DisclosureError::InvalidEncoding)
    );
    for offset in [0, 7] {
        // Tag and version.
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        assert_eq!(
            SelectedOutputDisclosureV1::decode(&bad).err(),
            Some(DisclosureError::InvalidEncoding)
        );
    }
    for (start, end, value) in [(202, 210, 0), (210, 242, 0xff), (242, 274, 0xff)] {
        let mut bad = bytes.clone();
        bad[start..end].fill(value);
        assert_eq!(
            SelectedOutputDisclosureV1::decode(&bad).err(),
            Some(DisclosureError::InvalidOpening)
        );
        assert_eq!(
            check_candidate(&bad, &candidate.encode().unwrap(), &disclosure.context).err(),
            Some(DisclosureError::InvalidOpening)
        );
    }
    let mut bad = disclosure;
    bad.opening.amount = 0;
    assert_eq!(bad.encode().err(), Some(DisclosureError::InvalidOpening));
}

#[test]
fn canonical_candidate_parser_owns_syntax_and_size_limits() {
    let (disclosure, candidate) = fixture();
    let bytes = candidate.encode().unwrap();
    let mut extended = bytes.clone();
    extended.push(0);
    let oversized = vec![0; MAX_CANDIDATE + 1];
    let mut unknown_kind = bytes.clone();
    unknown_kind[4] = u8::MAX;
    for bad in [
        &bytes[..bytes.len() - 1],
        extended.as_slice(),
        oversized.as_slice(),
        unknown_kind.as_slice(),
    ] {
        assert_eq!(
            check_candidate(&disclosure.encode().unwrap(), bad, &disclosure.context).err(),
            Some(DisclosureError::InvalidCandidate)
        );
    }
    let mut empty_proof = candidate;
    empty_proof.proof.clear();
    assert!(empty_proof.encode().is_err());
}

#[test]
fn non_transfer_kinds_are_refused_after_successful_candidate_decoding() {
    let (disclosure, candidate) = fixture();
    let mut issuer = [0x66; 32]; // Canonical Ed25519 basepoint, public test data.
    issuer[0] = 0x58;
    for kind in [
        Kind::FeeContribution {
            target: [8; 32],
            exclusion: [9; 32],
        },
        Kind::Register {
            asset: [15; 32],
            precision: 3,
            policy: SupplyPolicy::IssuerManaged,
            issuer,
            nonce: 0,
        },
        Kind::Mint {
            asset: [15; 32],
            amount: 1,
            nonce: 0,
        },
        Kind::Burn {
            asset: [15; 32],
            amount: 1,
            nonce: 0,
        },
        Kind::Rotate {
            asset: [15; 32],
            new_issuer: issuer,
            nonce: 0,
        },
        Kind::NativeReward {
            eligible_index: 0,
            amount: 1,
        },
    ] {
        let mut changed = candidate.clone();
        changed.signature = kind.needs_signature().then_some([0; 64]);
        if matches!(kind, Kind::NativeReward { .. }) {
            changed.body.fee = 0;
            changed.body.nullifiers.clear();
        }
        changed.body.kind = kind;
        let mut record = disclosure.clone();
        record.transaction = changed.identity().unwrap();
        refusal(
            &record,
            &changed,
            &record.context,
            DisclosureError::UnsupportedKind,
        );
    }
    let selection = ReserveSelection {
        pool: [8; 32],
        predecessor: 0,
    };
    let statement = Statement {
        nam_context: disclosure.context.identity(),
        native_root: candidate.body.root,
        binding: [5; 32],
        profile: [6; 32],
        checkpoint: [7; 32],
        action: Action::CaptureReserve,
        entitlement: selection.source([5; 32]),
        commission_selection: None,
        reserve_selection: Some(selection),
        target_atoms: None,
        move_destination: None,
        genesis_owner: field(41),
        root: field(0),
        nullifiers: vec![],
        inputs: vec![],
        outputs: vec![],
        payout_atoms: 0,
        payout_commitment: None,
    };
    let mut claim = candidate;
    claim.body.kind = Kind::DposClaim {
        statement: statement.encode().unwrap(),
    };
    claim.body.fee = 0;
    claim.body.nullifiers.clear();
    claim.body.outputs.clear();
    let mut record = disclosure;
    record.transaction = claim.identity().unwrap();
    refusal(
        &record,
        &claim,
        &record.context,
        DisclosureError::UnsupportedKind,
    );
}

#[test]
fn unproved_matching_pairs_only_establish_opening_matches_candidate() {
    let (mut disclosure, mut candidate) = fixture();
    let mut bytes = disclosure.encode().unwrap();
    let original = disclosure.clone();
    let mut expected = disclosure.context.clone();
    let mut candidate_bytes = candidate.encode().unwrap();
    let checked = check_candidate(&bytes, &candidate_bytes, &expected).unwrap();
    // No prover, monetary verifier or history authority has been invoked. The
    // opaque placeholder passes syntax and association only. Changes to caller
    // buffers or objects cannot change the owned result's checked binding.
    bytes.fill(0);
    candidate_bytes.fill(0);
    expected.policy[0] ^= 1;
    disclosure.opening.amount += 1;
    assert!(checked.disclosure() == &original);
    assert!(checked.disclosure().context != expected);
    // Coherently changing both sides creates a different matching association,
    // with exactly the same limited claim, even without any monetary proof.
    candidate.body.outputs[1] = disclosure.opening.commitment().unwrap();
    candidate.proof = b"Another opaque non-proof".to_vec();
    disclosure.transaction = candidate.identity().unwrap();
    let different = check_candidate(
        &disclosure.encode().unwrap(),
        &candidate.encode().unwrap(),
        &disclosure.context,
    )
    .unwrap();
    assert!(different.disclosure() == &disclosure);
    assert!(different.disclosure().transaction != checked.disclosure().transaction);
}

// These canonical Swap statements intentionally retain opaque fake proof bytes:
// association has no authority to assert monetary validity or finality.
fn swap_fixture(branch: cec_nam::swap::Branch) -> (SelectedOutputDisclosureV1, Candidate) {
    use cec_nam::swap::{Branch, Statement as SwapStatement};
    let (mut record, mut candidate) = fixture();
    record.output_index = 0;
    let payout = record.opening.commitment().unwrap();
    let escrow = field(51);
    let statement = SwapStatement {
        context: record.context.identity(),
        profile: [52; 32],
        native_bindings: [53; 32],
        refund_after: 100,
        intent: field(54),
        branch,
        root: field(19),
        escrow,
        consumption: field(55),
        fee: 7,
        nullifiers: vec![field(55)],
        outputs: if branch == Branch::Funding {
            vec![escrow, payout]
        } else {
            vec![payout, field(56)]
        },
        preimage: (branch == Branch::Claim).then_some([57; 32]),
    };
    // Fund consumes ordinary inputs, never its protected escrow nullifier.
    let mut statement = statement;
    if branch == Branch::Funding {
        statement.nullifiers = vec![field(23)];
    }
    candidate.body = statement
        .body(record.context.clone(), candidate.body.admission)
        .unwrap();
    record.transaction = candidate.identity().unwrap();
    (record, candidate)
}

#[test]
fn native_swap_receipt_origin_is_canonical_payout_zero_only() {
    use cec_nam::swap::Branch;
    for (branch, origin) in [
        (Branch::Claim, ReceiptOrigin::SwapClaim),
        (Branch::Refund, ReceiptOrigin::SwapRefund),
    ] {
        let (record, candidate) = swap_fixture(branch);
        let checked = check_candidate(
            &record.encode().unwrap(),
            &candidate.encode().unwrap(),
            &record.context,
        )
        .unwrap();
        assert_eq!(checked.origin(), origin);
        assert_eq!(checked.disclosure().output_index, 0);
        assert_eq!(record.encode().unwrap().len(), 274);
        // Nonzero slots refuse even when they hold an ordinary output.
        for index in [1, 2, u16::MAX] {
            assert_eq!(
                receipt_origin(&candidate, index),
                Err(DisclosureError::OutputIndex)
            );
        }
        // Stronger consumers use this explicit guard, including receipt-only
        // fixed snapshots and reusable account scanning.
        assert_eq!(
            origin.require_transfer(),
            Err(DisclosureError::UnsupportedKind)
        );
        let mut changed = record.clone();
        changed.opening.rho = field(58);
        refusal(
            &changed,
            &candidate,
            &record.context,
            DisclosureError::CommitmentMismatch,
        );
        let mut wrong_context = record.context.clone();
        wrong_context.genesis[0] ^= 1;
        refusal(
            &record,
            &candidate,
            &wrong_context,
            DisclosureError::ContextMismatch,
        );
        let mut changed = candidate.clone();
        changed.proof[0] ^= 1;
        refusal(
            &record,
            &changed,
            &record.context,
            DisclosureError::TransactionMismatch,
        );
        // Coherently changing opaque proof bytes still provides only association.
        let mut coherent = record.clone();
        coherent.transaction = changed.identity().unwrap();
        assert_eq!(
            check_candidate(
                &coherent.encode().unwrap(),
                &changed.encode().unwrap(),
                &record.context
            )
            .unwrap()
            .origin(),
            origin
        );
    }
    let (record, candidate) = fixture();
    assert_eq!(
        receipt_origin(&candidate, record.output_index),
        Ok(ReceiptOrigin::Transfer)
    );
    assert_eq!(ReceiptOrigin::Transfer.require_transfer(), Ok(()));
    let (mut record, candidate) = swap_fixture(Branch::Funding);
    for index in [0, 1] {
        record.output_index = index;
        // Index 0 is protected C; index 1 is the matching ordinary opening.
        refusal(
            &record,
            &candidate,
            &record.context,
            DisclosureError::UnsupportedKind,
        );
    }
}

#[test]
fn malformed_or_crossed_native_swap_statements_cannot_appoint_receipt_origin() {
    use cec_nam::swap::{Branch, Statement as SwapStatement};
    let (_, candidate) = swap_fixture(Branch::Claim);
    for mutation in 0..9 {
        let mut changed = candidate.clone();
        match mutation {
            0 => changed.body.outputs.swap(0, 1),
            1 => changed.body.outputs.clear(),
            2 => changed.body.fee += 1,
            _ => {
                let Kind::Swap { statement } = &mut changed.body.kind else {
                    unreachable!()
                };
                match mutation {
                    3 => statement.push(0),
                    4 => statement[13] = b'1', // Unsupported statement version.
                    5 => {
                        statement.pop();
                    }
                    6 => statement[14] ^= 1, // Wrong full NAM context digest.
                    7 => statement[14 + 3 * 32 + 8 + 32] = 99, // Unknown branch.
                    _ => {
                        let mut decoded = SwapStatement::decode(statement).unwrap();
                        decoded.branch = Branch::Refund;
                        decoded.preimage = None;
                        // Public branch change is syntactically valid; the old
                        // body/transaction must still refuse exact association.
                        *statement = decoded.encode().unwrap();
                        let (record, _) = swap_fixture(Branch::Claim);
                        refusal(
                            &record,
                            &changed,
                            &record.context,
                            DisclosureError::TransactionMismatch,
                        );
                        continue;
                    }
                }
            }
        }
        assert_eq!(
            receipt_origin(&changed, 0),
            Err(DisclosureError::InvalidCandidate)
        );
    }
}
