use cec_core::{
    certificate::{Certificate, Receipt, Roster, Vote},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};

// Public artificial signing fixtures only. These constants are not runtime keys.
fn setup() -> (Context, Vec<SigningKey>, Roster) {
    let keys = (1..=4)
        .map(|n| SigningKey::from_bytes(&[n; 32]))
        .collect::<Vec<_>>();
    let roster = Roster::from_keys(
        &keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    (
        Context {
            network: [4; 32],
            config: [5; 32],
            profile: [6; 32],
        },
        keys,
        roster,
    )
}
fn votes(
    c: &Context,
    keys: &[SigningKey],
    phase: Phase,
    tx: [u8; 32],
    indices: &[usize],
) -> Vec<Vote> {
    indices
        .iter()
        .map(|&i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: keys[i].sign(&c.statement(phase, tx)).to_bytes(),
        })
        .collect()
}

#[test]
fn genuine_signatures_subsets_and_receipt_framing() {
    let (c, keys, roster) = setup();
    let payment = framed_nam_payment(&c);
    let tx = cec_nam::operation::Candidate::decode(&payment)
        .unwrap()
        .identity()
        .unwrap();
    assert_eq!((roster.len(), roster.faults(), roster.quorum()), (4, 1, 3));
    let rc = Certificate::collect(
        &c,
        &roster,
        Phase::Reserve,
        tx,
        &votes(&c, &keys, Phase::Reserve, tx, &[0, 1, 2]),
    )
    .unwrap();
    let pc = Certificate::collect(
        &c,
        &roster,
        Phase::Publish,
        tx,
        &votes(&c, &keys, Phase::Publish, tx, &[1, 2, 3]),
    )
    .unwrap();
    let variant = Certificate::collect(
        &c,
        &roster,
        Phase::Reserve,
        tx,
        &votes(&c, &keys, Phase::Reserve, tx, &[0, 2, 3]),
    )
    .unwrap();
    assert_ne!(rc.encode().unwrap(), variant.encode().unwrap());
    assert_eq!(
        rc.verify(&c, &roster).unwrap().tx_id(),
        variant.verify(&c, &roster).unwrap().tx_id()
    );
    let receipt = Receipt::encode(&payment, &rc, &pc).unwrap();
    let parsed = Receipt::decode(&receipt, &c, &roster, 1024).unwrap();
    assert_eq!(parsed.payment, payment);
    for end in 0..receipt.len() {
        assert!(Receipt::decode(&receipt[..end], &c, &roster, 1024).is_err());
    }
    let challenge = [9; 32];
    let possession = keys
        .iter()
        .map(|k| {
            k.sign(&Roster::possession_statement(challenge, k.verifying_key().to_bytes()).unwrap())
                .to_bytes()
        })
        .collect::<Vec<_>>();
    roster.verify_possession(challenge, &possession).unwrap();
    assert!(roster.verify_possession([8; 32], &possession).is_err());
}

#[test]
fn rejects_bad_key_signature_bitmap_phase_context_and_order() {
    let (c, keys, roster) = setup();
    let tx = [7; 32];
    let valid_votes = votes(&c, &keys, Phase::Reserve, tx, &[0, 1, 2]);
    let cert = Certificate::collect(&c, &roster, Phase::Reserve, tx, &valid_votes).unwrap();
    let original = cert.encode().unwrap();
    let mut removed_recover = original.clone();
    removed_recover[0] = 3;
    assert!(Certificate::decode(&removed_recover, &roster).is_err());

    for byte in [0, 1, 33, 37, 38, 42, 43, 100] {
        let mut bad = original.clone();
        bad[byte] ^= 0x80;
        assert!(
            Certificate::decode(&bad, &roster)
                .and_then(|x| x.verify(&c, &roster))
                .is_err()
        );
    }
    let mut wrong = c;
    wrong.config[0] ^= 1;
    assert!(cert.verify(&wrong, &roster).is_err());
    let mut duplicated = valid_votes.clone();
    duplicated[2] = duplicated[1].clone();
    assert!(Certificate::collect(&c, &roster, Phase::Reserve, tx, &duplicated).is_err());
    let mut reordered = original.clone();
    let a = reordered[42..106].to_vec();
    let b = reordered[106..170].to_vec();
    reordered[42..106].copy_from_slice(&b);
    reordered[106..170].copy_from_slice(&a);
    assert!(
        Certificate::decode(&reordered, &roster)
            .unwrap()
            .verify(&c, &roster)
            .is_err()
    );
    for modified in 0..3 {
        let mut vote = valid_votes[0].clone();
        match modified {
            0 => vote.signature[..32].fill(0),
            1 => vote.signature[32..].fill(0xff),
            _ => vote.phase = Phase::Publish,
        }
        assert!(roster.verify_vote(&c, &vote).is_err());
    }
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut noncanonical = [0xff; 32];
    noncanonical[0] = 0xee;
    noncanonical[31] = 0x7f;
    for key in [[0; 32], identity, noncanonical] {
        assert!(Roster::from_keys(&[key]).is_err());
    }
    let key = keys[0].verifying_key().to_bytes();
    assert!(Roster::from_keys(&[key, key]).is_err());
    assert!(Roster::from_keys(&[]).is_err());
}

#[test]
fn nam_receipt_carrier_preserves_all_inputs_outputs_and_selected_context() {
    use cec_core::certificate::ReceiptProfile;
    use cec_nam::{
        note::FieldBytes,
        operation::{Body, Candidate, Context as NamContext, Kind},
    };
    let field = |n| {
        let mut bytes = [0; 32];
        bytes[0] = n;
        FieldBytes::new(bytes).unwrap()
    };
    let nam = NamContext {
        bootstrap: [11; 32],
        genesis: [12; 32],
        proof: [13; 32],
        policy: [14; 32],
    };
    // Opaque proof bytes are deliberate: this test establishes canonical
    // carrier framing and authentic certificates, never monetary validity.
    let candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: nam.clone(),
            root: field(1),
            nullifiers: (2..5).map(field).collect(),
            outputs: (5..12).map(field).collect(),
            fee: 9,
            kind: Kind::Transfer,
        },
        proof: vec![37; 128],
        signature: None,
    };
    let (_, keys, roster) = setup();
    let context = Context {
        network: [4; 32],
        config: [15; 32],
        profile: nam.proof,
    };
    let tx = candidate.identity().unwrap();
    let rc = Certificate::collect(
        &context,
        &roster,
        Phase::Reserve,
        tx,
        &votes(&context, &keys, Phase::Reserve, tx, &[0, 1, 2]),
    )
    .unwrap();
    let pc = Certificate::collect(
        &context,
        &roster,
        Phase::Publish,
        tx,
        &votes(&context, &keys, Phase::Publish, tx, &[1, 2, 3]),
    )
    .unwrap();
    let payment = candidate.encode().unwrap();
    let raw = Receipt::encode_selected(&payment, &rc, &pc, ReceiptProfile::Nam).unwrap();
    let receipt = Receipt::decode_selected(
        &raw,
        &context,
        &roster,
        cec_nam::operation::MAX_CANDIDATE,
        ReceiptProfile::Nam,
    )
    .unwrap();
    assert_eq!(receipt.payment, payment);
    let decoded = Candidate::decode(receipt.payment).unwrap();
    assert_eq!(decoded.body.nullifiers.len(), 3);
    assert_eq!(decoded.body.outputs.len(), 7);
    assert!(decoded == candidate);
    assert!(
        Receipt::decode_selected(
            &raw,
            &context,
            &roster,
            payment.len() - 1,
            ReceiptProfile::Nam
        )
        .is_err()
    );
    let mut foreign = context;
    foreign.config[0] ^= 1;
    assert!(
        Receipt::decode_selected(
            &raw,
            &foreign,
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
            ReceiptProfile::Nam
        )
        .is_err()
    );
    let mut bad = raw.clone();
    bad.pop();
    assert!(
        Receipt::decode_selected(
            &bad,
            &context,
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
            ReceiptProfile::Nam
        )
        .is_err()
    );
    let mut contribution = candidate;
    contribution.body.kind = Kind::FeeContribution {
        target: [21; 32],
        exclusion: [22; 32],
    };
    let payment = contribution.encode().unwrap();
    assert_eq!(
        Receipt::encode_selected(&payment, &rc, &pc, ReceiptProfile::Nam),
        Err(cec_core::Error::InvalidState)
    );
    let raw = Receipt::encode(&payment, &rc, &pc).unwrap();
    assert!(matches!(
        Receipt::decode_selected(
            &raw,
            &context,
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
            ReceiptProfile::Nam
        ),
        Err(cec_core::Error::InvalidState)
    ));
    let predecessor = b"CEC-PNDR-PUB-T\x01".to_vec();
    let raw = Receipt::encode(&predecessor, &rc, &pc).unwrap();
    assert!(
        Receipt::decode_selected(
            &raw,
            &context,
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
            ReceiptProfile::Nam
        )
        .is_err()
    );
}

// Canonical NAM DATA for certificate tests; opaque proof bytes grant no money validity.
fn framed_nam_payment(c: &Context) -> Vec<u8> {
    use cec_nam::{
        note::FieldBytes,
        operation::{Body, Candidate, Context as NamContext, Kind},
    };
    let f = |n| {
        let mut b = [0; 32];
        b[0] = n;
        FieldBytes::new(b).unwrap()
    };
    Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: NamContext {
                bootstrap: [11; 32],
                genesis: [12; 32],
                proof: c.profile,
                policy: [14; 32],
            },
            root: f(1),
            nullifiers: vec![f(2)],
            outputs: vec![f(3)],
            fee: 0,
            kind: Kind::Transfer,
        },
        proof: vec![37; 128],
        signature: None,
    }
    .encode()
    .unwrap()
}
