use cec_disclosure::{
    DisclosureError, SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1, check_candidate,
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
