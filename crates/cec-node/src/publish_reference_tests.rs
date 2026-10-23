use super::*;
use cec_core::wire::Reader;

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
