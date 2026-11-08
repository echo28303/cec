use super::*;
use cec_core::wire::Reader;

fn signed_four_vote_rc() -> (cec_core::wire::Context, Roster, Roster, Id, Vec<u8>) {
    use cec_core::{certificate::Vote, wire::Phase};
    let keys = (11..15)
        .map(|n| libp2p::identity::Keypair::ed25519_from_bytes([n; 32]).unwrap())
        .collect::<Vec<_>>();
    let members = keys
        .iter()
        .zip([40, 30, 20, 10])
        .map(|(key, power)| (key.public().try_into_ed25519().unwrap().to_bytes(), power))
        .collect::<Vec<_>>();
    let original = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
    let current = Roster::from_weighted_keys(&members, 241, [5; 32]).unwrap();
    let context = cec_core::wire::Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    };
    let tx = [7; 32];
    let votes = keys
        .iter()
        .enumerate()
        .map(|(signer, key)| Vote {
            phase: Phase::Reserve,
            tx,
            signer: signer as u32,
            signature: key
                .sign(&original.statement(&context, Phase::Reserve, tx))
                .unwrap()
                .try_into()
                .unwrap(),
        })
        .collect::<Vec<_>>();
    let rc = Certificate::collect(&context, &original, Phase::Reserve, tx, &votes).unwrap();
    assert_eq!(rc.signature_count(), 4);
    (context, original, current, tx, rc.encode().unwrap())
}

#[test]
fn tagged_four_signature_reference_matches_full_publish_and_keeps_historical_authority() {
    let (context, original, current, tx, rc) = signed_four_vote_rc();
    let baseline = Roster::from_keys(&current.keys().collect::<Vec<_>>()).unwrap();
    assert_eq!(Certificate::max_size(&baseline).unwrap(), 298);
    assert_eq!(Certificate::max_size(&current).unwrap(), 338);
    assert_eq!(rc.len(), 338);
    // The certificate has genuine Ed25519 protocol signatures. Public payload
    // DATA here exercises framing only, without claiming monetary validity.
    let payment = b"exact retained public payment";
    let body = request(tx, payment, &rc).unwrap();
    let envelope = body.strip_prefix(MAGIC).unwrap();
    assert_eq!(
        parse_reference(envelope, 131072, 67000, &baseline),
        Err(Code::Malformed)
    );
    let (parsed_tx, length, expected, parsed_rc) =
        parse_reference(envelope, 131072, 67000, &current).unwrap();
    assert_eq!(
        (parsed_tx, length, expected),
        (tx, payment.len(), digest(payment))
    );
    assert_eq!(parsed_rc, rc);

    // The unchanged full-Publish reader uses the same current-roster bound.
    let mut full = Vec::new();
    put_bytes(&mut full, payment).unwrap();
    put_bytes(&mut full, &rc).unwrap();
    let mut reader = Reader::new(&full, 131072).unwrap();
    assert_eq!(reader.bytes(67000).unwrap(), payment);
    assert_eq!(
        reader
            .bytes(Certificate::max_size(&current).unwrap())
            .unwrap(),
        parsed_rc
    );
    reader.finish().unwrap();

    let decoded = Certificate::decode(parsed_rc, &original).unwrap();
    assert_eq!(decoded.verify(&context, &original).unwrap().tx_id(), tx);
    assert!(Certificate::decode(parsed_rc, &current).is_err());
    let mut wrong_context = context;
    wrong_context.config[0] ^= 1;
    assert!(decoded.verify(&wrong_context, &original).is_err());
    let mut wrong_signature = rc;
    *wrong_signature.last_mut().unwrap() ^= 1;
    assert!(
        Certificate::decode(&wrong_signature, &original)
            .unwrap()
            .verify(&context, &original)
            .is_err()
    );
}

#[test]
fn tagged_reference_preserves_finite_envelope_refusals() {
    let (_, _, current, tx, rc) = signed_four_vote_rc();
    let payment = b"exact retained public payment";
    let body = request(tx, payment, &rc).unwrap();
    let envelope = body.strip_prefix(MAGIC).unwrap();
    let parse = |bytes: &[u8]| parse_reference(bytes, 131072, 67000, &current).map(|_| ());
    assert_eq!(parse(&envelope[..envelope.len() - 1]), Err(Code::Malformed));
    let mut trailing = envelope.to_vec();
    trailing.push(0);
    assert_eq!(parse(&trailing), Err(Code::Malformed));
    let mut wrong_version = envelope.to_vec();
    wrong_version[..2].copy_from_slice(&(VERSION + 1).to_le_bytes());
    assert_eq!(parse(&wrong_version), Err(Code::FastPathDisabled));
    let mut wrong_length = envelope.to_vec();
    wrong_length[34..38].copy_from_slice(&67001u32.to_le_bytes());
    assert_eq!(parse(&wrong_length), Err(Code::Malformed));
    let oversized = request(tx, payment, &vec![0; 339]).unwrap();
    assert_eq!(
        parse(oversized.strip_prefix(MAGIC).unwrap()),
        Err(Code::Malformed)
    );
    assert_eq!(
        parse_reference(envelope, envelope.len() - 1, 67000, &current),
        Err(Code::Malformed)
    );
}

#[test]
fn reference_carries_exact_identity_and_complete_selected_rc() {
    let payment = b"exact public payment bytes";
    let rc = b"complete selected certificate including every signature";
    let body = request([7; 32], payment, rc).unwrap();
    let mut reader = Reader::new(body.strip_prefix(MAGIC).unwrap(), body.len()).unwrap();
    assert_eq!(reader.u16().unwrap(), VERSION);
    assert_eq!(reader.fixed::<32>().unwrap(), [7; 32]);
    assert_eq!(reader.u32().unwrap() as usize, payment.len());
    assert_eq!(reader.fixed::<32>().unwrap(), digest(payment));
    assert_eq!(reader.bytes(1024).unwrap(), rc);
    reader.finish().unwrap();
    assert_ne!(digest(payment), digest(b"other public payment bytes"));
}

#[test]
fn scoped_failures_distinguish_missing_unsupported_integrity_and_operational_errors() {
    for (code, expected) in [
        (Code::NotFound, Failure::Missing),
        (Code::FastPathDisabled, Failure::Unsupported),
        (Code::Malformed, Failure::Malformed),
        (Code::InvalidProof, Failure::Integrity),
        (Code::SafetyHalt, Failure::Operational(Code::SafetyHalt)),
        (
            Code::StorageFailure,
            Failure::Operational(Code::StorageFailure),
        ),
        (Code::Busy, Failure::Operational(Code::Busy)),
        (Code::NotReady, Failure::Operational(Code::NotReady)),
    ] {
        let (kind, mut body) = failure(code);
        assert_eq!(parse_failure_body(kind, &body), Ok(Some(expected)));
        assert_eq!(expected.code(), code);
        assert_eq!(
            expected.permits_full_next_round(),
            matches!(code, Code::NotFound | Code::FastPathDisabled)
        );
        body.push(0);
        assert_eq!(parse_failure_body(kind, &body), Err(Code::Malformed));
    }
    let (_, mut wrong) = failure(Code::NotFound);
    wrong[2] = 4;
    assert_eq!(
        parse_failure_body(FAILURE_KIND, &wrong),
        Err(Code::Malformed)
    );
    assert_eq!(
        parse_failure_body(10, &(Code::NotFound as u16).to_le_bytes()),
        Ok(None)
    );
}

#[test]
fn possession_preferences_are_operation_local_and_explicitly_downgraded() {
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let operation = Preferences::default();
    operation.reserved(peer, false);
    assert!(!operation.prefers(peer));
    operation.reserved(peer, true);
    assert!(operation.prefers(peer));
    assert!(!Preferences::default().prefers(peer));
    operation.reserved(peer, false);
    assert!(!operation.prefers(peer));
    operation.reserved(peer, true);
    operation.downgrade(peer);
    assert!(!operation.prefers(peer));
}
