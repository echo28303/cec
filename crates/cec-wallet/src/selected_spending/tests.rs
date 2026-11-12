//! Component grammar/approval/refusal tests use synthetic factors. They do not
//! qualify a genuine original kit or a protected source/destination operation.
use super::*;

fn sample() -> SelectedSpending {
    let mut original = [1; 160];
    for (i, p) in original.chunks_exact_mut(32).enumerate() {
        p.fill(i as u8 + 1);
    }
    let trust = KitTrust {
        original,
        receive_root: [6; 32],
        change_root: [7; 32],
        required_until: 999,
        transport: TransportMode::Off,
    };
    let card=Zeroizing::new(serde_json::to_vec(&serde_json::json!({"original":hex::encode(original),"receive_root":hex::encode(trust.receive_root),"change_root":hex::encode(trust.change_root),"required_until":trust.required_until,"transport":"off"})).unwrap());
    SelectedSpending {
        leaf: Zeroizing::new([9; 32]),
        expected: ExpectedKitAccount {
            owner: [10; 32],
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            association: [11; 32],
        },
        trust,
        kit: Zeroizing::new(b"synthetic-not-a-valid-original-kit".to_vec()),
        card,
        digest: [0; 32],
    }
}
fn approval(s: &SelectedSpending) -> SpendingTransferApproval {
    SpendingTransferApproval {
        expected: s.expectation(10),
        binding: SpendingTransferBinding {
            request_id: [1; 32],
            source: [2; 32],
            source_generation: 3,
            recipient: [4; 32],
            destination: [5; 32],
        },
    }
}
#[test]
fn selected_authority_grammar_is_closed_bounded_and_root_free() {
    let source = sample();
    let raw = wire::encode(&source).unwrap();
    let decoded = wire::decode(&raw).unwrap();
    assert!(wire::encode(&decoded).unwrap() == raw);
    for n in 0..raw.len() {
        assert!(wire::decode(&raw[..n]).is_err(), "truncation {n}");
    }
    let mut changed = raw.to_vec();
    changed.push(0);
    assert!(wire::decode(&changed).is_err());
    // S02 synthetic carrier component: the real closed selected-spending
    // decoder has no personal-record extension or wallet-wide key slot.
    let mut personal_extension = raw.to_vec();
    personal_extension.extend(b"S02_PRIVATE_PERSONAL_RECORD_MARKER");
    assert!(wire::decode(&personal_extension).is_err());
    for byte in [0, 8, 9] {
        let mut changed = raw.to_vec();
        changed[byte] ^= 1;
        assert!(wire::decode(&changed).is_err());
    }
    // There is one leaf, one complete identity, one association and two bounded
    // blobs. No master root, Catalog, derived path or transport slot exists.
    assert_eq!(
        raw.len(),
        10 + 32 + 160 + 32 + 8 + source.kit.len() + source.card.len()
    );
    let mut changed = raw.to_vec();
    changed[234..238].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(wire::decode(&changed).is_err());
}
#[test]
fn canonical_authority_excludes_transfer_metadata_but_approval_binds_it() {
    let source = sample();
    let raw = source.encode_authority().unwrap();
    let a = approval(&source);
    for field in 0..8 {
        let mut b = a.clone();
        match field {
            0 => b.binding.request_id[0] ^= 1,
            1 => b.binding.source[0] ^= 1,
            2 => b.binding.source_generation += 1,
            3 => b.binding.recipient[0] ^= 1,
            4 => b.binding.destination[0] ^= 1,
            5 => b.expected.authority_digest[0] ^= 1,
            6 => b.expected.minimum_required_until += 1,
            _ => b.expected.identity.genesis[0] ^= 1,
        };
        assert_ne!(a.digest(), b.digest());
        assert!(source.encode_authority().unwrap() == raw);
    }
}
#[test]
fn untrusted_identity_content_and_floor_refuse_before_helper_or_workspace() {
    let source = sample();
    let raw = source.encode_authority().unwrap();
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: "/nonexistent-host-checker".into(),
            sha256: [1; 32],
        },
        workspace: "/nonexistent-host-workspace".into(),
    };
    let expected = SelectedSpendingExpected {
        identity: source.identity(),
        authority_digest: hash(b"CEC-W06-SELECTED-SPENDING-AUTHORITY-v1\0", &raw),
        minimum_required_until: 1000,
    };
    assert!(SelectedSpending::decode_authority(&raw, &expected, &checker).is_err());
    let mut expected = expected;
    expected.minimum_required_until = 0;
    expected.identity.owner[0] ^= 1;
    assert!(SelectedSpending::decode_authority(&raw, &expected, &checker).is_err());
    expected.identity = source.identity();
    expected.authority_digest[0] ^= 1;
    assert!(SelectedSpending::decode_authority(&raw, &expected, &checker).is_err());
}
#[test]
fn wrong_kind_and_recipient_envelopes_refuse() {
    let identity = Identity::generate();
    let other = Identity::generate();
    let source = sample();
    let mut approval = approval(&source);
    approval.binding.recipient = recipient_digest(&identity.to_public());
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: "/nonexistent-host-checker".into(),
            sha256: [1; 32],
        },
        workspace: "/nonexistent-host-workspace".into(),
    };
    let mut envelope = ENVELOPE.to_vec();
    envelope.extend(age::encrypt(&identity.to_public(), b"not-authority").unwrap());
    assert!(open_envelope(&envelope, &other, &approval, &checker).is_err());
    envelope[0] ^= 1;
    assert!(open_envelope(&envelope, &identity, &approval, &checker).is_err());
}
