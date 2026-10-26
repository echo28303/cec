use cec_core::{
    certificate::{Certificate, Receipt, Roster, Vote},
    wire::{Context, Phase, hash},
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
    let mut payment = c.header(1).to_vec();
    payment.extend_from_slice(b"synthetic framing payload");
    let tx = hash("TX-ID", &[&payment]).unwrap();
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

#[cfg(feature = "pndr-ledger-candidate")]
#[test]
fn pndr_selected_receipt_preserves_identity_and_refuses_wrong_context_or_framing() {
    use cec_core::{Error, certificate::ReceiptProfile, pndr_public_framing as framing};
    // Existing reviewed public S14 vector, independent of runtime/private fixtures.
    let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/pndr-public-v1/vector-1.json"
    ))
    .unwrap();
    let payment = hex::decode(vector["public_candidate_hex"].as_str().unwrap()).unwrap();

    let descriptor: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/pndr-public-v1/profile.json"
    ))
    .unwrap();
    assert_eq!(payment.len(), framing::TRANSACTION_BYTES);
    assert_eq!(
        descriptor["encoding"]["transaction_bytes"],
        framing::TRANSACTION_BYTES
    );
    assert_eq!(
        descriptor["encoding"]["effects_bytes"],
        framing::EFFECTS_BYTES
    );
    assert_eq!(descriptor["native"]["proof_bytes"], framing::PROOF_BYTES);
    assert_eq!(descriptor["native"]["flags"], framing::FLAGS);
    assert_eq!(descriptor["native"]["actions"], framing::ACTION_COUNT);
    assert_eq!(descriptor["native"]["selector"], framing::NATIVE_SELECTOR);
    let (_, keys, roster) = setup();
    let header =
        &payment[framing::HEADER_OFFSET..framing::HEADER_OFFSET + cec_core::wire::HEADER_SIZE];
    let context = Context {
        network: header[2..34].try_into().unwrap(),
        config: header[34..66].try_into().unwrap(),
        profile: header[66..98].try_into().unwrap(),
    };
    let certify = |payment: &[u8], context: &Context, phase: Phase| {
        let tx = hash("PNDR-PUBLIC-TXID-v1", &[payment]).unwrap();
        Certificate::collect(
            context,
            &roster,
            phase,
            tx,
            &votes(context, &keys, phase, tx, &[0, 1, 2]),
        )
        .unwrap()
    };
    let reserve = certify(&payment, &context, Phase::Reserve);
    let publish = certify(&payment, &context, Phase::Publish);
    let raw = Receipt::encode(&payment, &reserve, &publish).unwrap();
    macro_rules! decode {
        ($raw:expr) => {
            Receipt::decode_selected(
                $raw,
                &context,
                &roster,
                payment.len(),
                ReceiptProfile::PndrPublic,
            )
        };
    }
    let parsed = decode!(&raw).unwrap();
    assert_eq!(parsed.payment, payment);
    assert_eq!(
        Receipt::encode(
            parsed.payment,
            parsed.reserve.certificate(),
            parsed.publish.certificate()
        )
        .unwrap(),
        raw
    );
    assert!(Receipt::decode(&raw, &context, &roster, payment.len()).is_err());
    for end in [0, 4, raw.len() - 1] {
        assert!(decode!(&raw[..end]).is_err());
    }
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(decode!(&trailing).is_err());
    let mut overflow = raw.clone();
    overflow[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(decode!(&overflow), Err(Error::LimitExceeded)));
    for field in [0, 2, 34, 66, 98, 114] {
        let mut changed = payment.clone();
        changed[framing::HEADER_OFFSET + field] ^= 1;
        let r = certify(&changed, &context, Phase::Reserve);
        let p = certify(&changed, &context, Phase::Publish);
        let raw = Receipt::encode(&changed, &r, &p).unwrap();
        assert!(decode!(&raw).is_err());
    }
    let mut wrong_context = context;
    wrong_context.network[0] ^= 1;
    assert!(
        Receipt::decode_selected(
            &raw,
            &wrong_context,
            &roster,
            payment.len(),
            ReceiptProfile::PndrPublic
        )
        .is_err()
    );
    let recovery = certify(&payment, &context, Phase::Recover);
    assert!(decode!(&Receipt::encode(&payment, &recovery, &recovery).unwrap()).is_err());
    // A recognized PNDR body claiming Recovery kind is still refused when
    // genuine quorum Recover signatures certify its exact recomputed TID.
    // Use generic receipt framing: encode_recovery is intentionally legacy.
    let mut recovery_payment = payment.clone();
    recovery_payment[framing::HEADER_OFFSET + cec_core::wire::HEADER_SIZE - 1] = 2;
    let recovery = certify(&recovery_payment, &context, Phase::Recover);
    recovery.verify(&context, &roster).unwrap();
    assert!(Receipt::encode_recovery(&recovery_payment, &recovery).is_err());
    let raw_recovery = Receipt::encode(&recovery_payment, &recovery, &recovery).unwrap();
    assert!(decode!(&raw_recovery).is_err());
    let wrong_id = hash("TX-ID", &[&payment]).unwrap();
    let reserve_wrong = Certificate::collect(
        &context,
        &roster,
        Phase::Reserve,
        wrong_id,
        &votes(&context, &keys, Phase::Reserve, wrong_id, &[0, 1, 2]),
    )
    .unwrap();
    assert!(decode!(&Receipt::encode(&payment, &reserve_wrong, &publish).unwrap()).is_err());
    let mut nested = payment.clone();
    let proof_length = framing::PROOF_LENGTH_OFFSET;
    nested[proof_length..proof_length + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let r = certify(&nested, &context, Phase::Reserve);
    let p = certify(&nested, &context, Phase::Publish);
    assert!(decode!(&Receipt::encode(&nested, &r, &p).unwrap()).is_err());
    for (offset, value) in [
        (framing::FLAGS_OFFSET, framing::FLAGS ^ 1),
        (framing::ACTION_COUNT_OFFSET, 1),
    ] {
        let mut changed = payment.clone();
        changed[offset] = value;
        let r = certify(&changed, &context, Phase::Reserve);
        let p = certify(&changed, &context, Phase::Publish);
        assert!(decode!(&Receipt::encode(&changed, &r, &p).unwrap()).is_err());
    }
    // A fully re-signed container with a shorter, internally consistent proof
    // must still refuse the exact registered profile's framing boundary.
    let mut shorter = payment.clone();
    shorter.remove(framing::PROOF_LENGTH_OFFSET + 4);
    shorter[framing::PROOF_LENGTH_OFFSET..framing::PROOF_LENGTH_OFFSET + 4]
        .copy_from_slice(&((framing::PROOF_BYTES - 1) as u32).to_le_bytes());
    let r = certify(&shorter, &context, Phase::Reserve);
    let p = certify(&shorter, &context, Phase::Publish);
    assert!(decode!(&Receipt::encode(&shorter, &r, &p).unwrap()).is_err());
    // Malformed framing is rejected before any certificate cryptography/cache
    // work, even with real certificates that name a different transaction.
    let bad_cert = Receipt::encode(&shorter, &reserve, &publish).unwrap();
    let before = roster.verification_metrics();
    assert!(matches!(decode!(&bad_cert), Err(Error::Malformed)));
    assert_eq!(roster.verification_metrics(), before);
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
    let predecessor = context.header(1).to_vec();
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
