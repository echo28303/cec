//! Component controls for the checked original S08 adapter. All generated
//! contact secrets remain in memory; assertions expose fixed labels only.
use super::*;
use cec_crypto::pndr_contacts::ContactIssuer;

const ROOT: usize = 11;
const NETWORK: usize = 43;
const GENERATION: usize = 171;
const PARENT: usize = 179;
const ISSUED: usize = 211;
const UNTIL: usize = 219;
const NOTE_VERSION: usize = 227;
const DESTINATION: usize = 228;
const DELIVERY_GENERATION: usize = BUNDLE_DELIVERY_GENERATION_OFFSET;
const DELIVERY_KEY: usize = 268;
const RECOVERY_GENERATION: usize = 1484;
const RECOVERY_KEY: usize = 1492;
const MODE: usize = 2708;
const KEM: usize = 2709;
const KDF: usize = 2711;
const AEAD: usize = 2713;
const DIRECTORY: usize = 2715;
const AUTHORITY: usize = 2843;
const NOW: u64 = 150;

fn good<T>(result: std::result::Result<T, impl Sized>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("CONTACT_CONTROL_SETUP"),
    }
}
fn context() -> Context {
    good(Context::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        Purpose::Delivery,
        1,
        1,
    ))
}
fn destination() -> [u8; 32] {
    crate::nam_owner_from_seed(&[7; 32]).expect("CONTACT_CONTROL_NAM_OWNER")
}
fn unsigned_body(issuer: &ContactIssuer) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::with_capacity(BUNDLE_BODY_LEN));
    body.extend(b"PNDRS08B\x02");
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for value in [[1; 32], [2; 32], [3; 32], [4; 32]] {
        body.extend(value);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(100u64.to_be_bytes());
    body.extend(200u64.to_be_bytes());
    body.push(4);
    body.extend(destination());
    body.extend(1u64.to_be_bytes());
    // Public fixed bytes exercise the contact codec only. The separate actual
    // product sealer tests select and validate real X-Wing public keys.
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for value in [0x647au16, 1, 3] {
        body.extend(value.to_be_bytes());
    }
    for value in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(value);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN, "CONTACT_CONTROL_BODY_LENGTH");
    body
}
fn signed(issuer: &ContactIssuer, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let signature = good(issuer.sign_bundle(body));
    let mut bytes = Zeroizing::new(body.to_vec());
    bytes.extend(signature);
    bytes
}
fn verify(bytes: &[u8], root: Id, expected: &Context, now: u64) -> Result<CheckedReceivingPolicy> {
    CheckedReceivingPolicy::verify(bytes, root, expected, now)
}
fn class(result: Result<CheckedReceivingPolicy>) -> WalletError {
    match result {
        Err(error) => error,
        Ok(_) => panic!("CONTACT_CONTROL_UNEXPECTED_ACCEPT"),
    }
}
fn request(result: Result<CheckedReceivingPolicy>) {
    assert!(
        matches!(class(result), WalletError::Request),
        "CONTACT_CONTROL_REQUEST_CLASS"
    );
}
fn guarded(result: Result<CheckedReceivingPolicy>) {
    assert!(
        matches!(class(result), WalletError::RecoveryGuarded),
        "CONTACT_CONTROL_GUARDED_CLASS"
    );
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
#[test]
fn s18_contact_successor_keeps_original_keys_provider_and_destination() {
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let context = context();
    let original = signed(&issuer, &unsigned_body(&issuer));
    let prior = good(CheckedReceivingPolicy::verify_archival_original(
        &original, root, &context,
    ));
    assert!(prior.s18_successor_body(199, 300).is_err());
    assert!(prior.s18_successor_body(200, 200).is_err());
    let body = good(prior.s18_successor_body(200, 300));
    assert_eq!(&body[..GENERATION], &original[..GENERATION]);
    assert_eq!(
        &body[NOTE_VERSION..],
        &original[NOTE_VERSION..BUNDLE_BODY_LEN]
    );
    let successor = signed(&issuer, &body);
    let package = good(crate::receiving_package::encode_history(&[
        original.to_vec(),
        successor.to_vec(),
    ]));
    let selected = good(crate::receiving_package::ReceivingPackage::verify(
        &package,
        issuer.public_key(),
        &context,
        destination(),
        250,
    ));
    assert_eq!(selected.generation(), 2);
    assert_eq!(selected.delivery_generation(), 1);
    assert_eq!(selected.parent(), prior.bundle_id());
}

#[test]
fn genuine_original_signed_contact_and_valid_at_boundaries() {
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let c = context();
    let body = unsigned_body(&issuer);
    let bytes = signed(&issuer, &body);
    let checked = good(verify(&bytes, root, &c, NOW));
    assert!(
        checked.signed_bundle() == bytes.as_slice(),
        "CONTACT_CONTROL_EXACT_BUNDLE"
    );
    assert!(checked.context() == &c, "CONTACT_CONTROL_EXACT_CONTEXT");
    assert!(
        checked.destination() == destination(),
        "CONTACT_CONTROL_EXACT_DESTINATION"
    );
    assert!(
        checked.delivery_key() == &[5; 1216],
        "CONTACT_CONTROL_DELIVERY_KEY"
    );
    assert!(
        checked.recovery_key() == &[6; 1216],
        "CONTACT_CONTROL_RECOVERY_KEY"
    );
    assert_eq!(checked.recovery_generation(), 1);
    assert!(
        checked.directory_root() == [7; 32]
            && checked.arrangement_root() == [8; 32]
            && checked.policy_commitment() == [9; 32]
            && checked.locator() == [10; 32],
        "CONTACT_CONTROL_DEPENDENCIES"
    );
    let mut digest = Sha256::new();
    digest.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
    digest.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
    digest.update(body.as_slice());
    let expected_id: Id = digest.finalize().into();
    assert!(
        checked.bundle_id() == expected_id,
        "CONTACT_CONTROL_BUNDLE_ID"
    );
    assert_eq!(checked.trusted_now(), NOW);
    assert_eq!(checked.valid_until(), 200);
    assert!(
        checked.valid_at(NOW).is_ok() && checked.valid_at(199).is_ok(),
        "CONTACT_CONTROL_VALID_WINDOW"
    );
    assert!(checked.contact_valid_at(NOW).is_ok());
    assert!(matches!(
        checked.contact_valid_at(200),
        Err(WalletError::ContactExpired)
    ));
    assert!(matches!(
        checked.contact_valid_at(149),
        Err(WalletError::RecoveryGuarded)
    ));
    // Presentation expiry does not change the existing financial permit class.
    assert!(matches!(
        checked.valid_at(200),
        Err(WalletError::RecoveryGuarded)
    ));
    for time in [0, 99, 149, 200, u64::MAX] {
        assert!(
            matches!(checked.valid_at(time), Err(WalletError::RecoveryGuarded)),
            "CONTACT_CONTROL_VALID_AT_REFUSAL"
        );
    }
    assert!(
        verify(&bytes, root, &c, 100).is_ok(),
        "CONTACT_CONTROL_ISSUED_BOUNDARY"
    );
}

#[test]
fn independent_root_context_and_real_signature_refusals() {
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let other = good(ContactIssuer::generate());
    let c = context();
    let body = unsigned_body(&issuer);
    let bytes = signed(&issuer, &body);
    request(verify(
        &bytes,
        other.public_key().contact_exchange_bytes(),
        &c,
        NOW,
    ));
    let mut forged = unsigned_body(&other);
    forged[ROOT..ROOT + 32].copy_from_slice(&root);
    // A genuine signature by another issuer cannot authenticate the independently
    // saved root even when the body substitutes that root exactly.
    request(verify(&signed(&other, &forged), root, &c, NOW));
    let mut corrupted = bytes.to_vec();
    corrupted[BUNDLE_BODY_LEN] ^= 1;
    request(verify(&corrupted, root, &c, NOW));
    for field in 0..4 {
        let mut changed = body.to_vec();
        changed[NETWORK + 32 * field] ^= 1;
        assert!(
            matches!(
                class(verify(&signed(&issuer, &changed), root, &c, NOW)),
                WalletError::Network
            ),
            "CONTACT_CONTROL_CONTEXT_CLASS"
        );
    }
    let reference = good(Context::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        Purpose::Recovery,
        1,
        1,
    ));
    request(verify(&bytes, root, &reference, NOW));
    request(verify(&bytes[..bytes.len() - 1], root, &c, NOW));
    let mut extra = bytes.to_vec();
    extra.push(0);
    request(verify(&extra, root, &c, NOW));
}

#[test]
fn signed_suite_time_rotation_and_destination_refusals() {
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let c = context();
    let body = unsigned_body(&issuer);
    for offset in [9, NOTE_VERSION, MODE, KEM, KDF, AEAD, AUTHORITY] {
        let mut changed = body.to_vec();
        changed[offset] ^= 0xff;
        request(verify(&signed(&issuer, &changed), root, &c, NOW));
    }
    for (offset, width) in [
        (DELIVERY_GENERATION, 8),
        (RECOVERY_GENERATION, 8),
        (DELIVERY_KEY, 1216),
        (RECOVERY_KEY, 1216),
        (DIRECTORY, 32),
        (DIRECTORY + 32, 32),
        (DIRECTORY + 64, 32),
        (DIRECTORY + 96, 32),
    ] {
        let mut changed = body.to_vec();
        changed[offset..offset + width].fill(0);
        request(verify(&signed(&issuer, &changed), root, &c, NOW));
    }
    let mut generation = body.to_vec();
    generation[GENERATION..GENERATION + 8].copy_from_slice(&2u64.to_be_bytes());
    guarded(verify(&signed(&issuer, &generation), root, &c, NOW));
    let mut parent = body.to_vec();
    parent[PARENT] = 1;
    guarded(verify(&signed(&issuer, &parent), root, &c, NOW));
    let original = signed(&issuer, &body);
    for now in [0, 99, 200, u64::MAX] {
        request(verify(&original, root, &c, now));
    }
    for (issued, until) in [(100u64, 100u64), (200, 100), (0, MAX_LIFETIME + 1)] {
        let mut changed = body.to_vec();
        changed[ISSUED..ISSUED + 8].copy_from_slice(&issued.to_be_bytes());
        changed[UNTIL..UNTIL + 8].copy_from_slice(&until.to_be_bytes());
        request(verify(&signed(&issuer, &changed), root, &c, NOW));
    }
    let mut invalid = body.to_vec();
    invalid[DESTINATION..DESTINATION + 32].fill(0xff);
    assert!(
        matches!(
            class(verify(&signed(&issuer, &invalid), root, &c, NOW)),
            WalletError::Address
        ),
        "CONTACT_CONTROL_DESTINATION_CLASS"
    );
    let mut substituted = original.to_vec();
    // Replace the canonical owner but retain the original genuine signature.
    let alternative = crate::nam_owner_from_seed(&[8; 32]).expect("CONTACT_CONTROL_NAM_OWNER");
    assert!(
        alternative != destination(),
        "CONTACT_CONTROL_DISTINCT_DESTINATION"
    );
    substituted[DESTINATION..DESTINATION + 32].copy_from_slice(&alternative);
    request(verify(&substituted, root, &c, NOW));
}

#[test]
fn protected_history_checks_expired_parent_link_key_floors_and_equivocation() {
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let first = signed(&issuer, &unsigned_body(&issuer));
    let old = good(verify(&first, root, &context(), NOW));
    let mut body2 = unsigned_body(&issuer);
    body2[GENERATION..GENERATION + 8].copy_from_slice(&2u64.to_be_bytes());
    body2[PARENT..PARENT + 32].copy_from_slice(&old.bundle_id());
    body2[ISSUED..ISSUED + 8].copy_from_slice(&250u64.to_be_bytes());
    body2[UNTIL..UNTIL + 8].copy_from_slice(&500u64.to_be_bytes());
    body2[DELIVERY_GENERATION..DELIVERY_GENERATION + 8].copy_from_slice(&2u64.to_be_bytes());
    body2[DELIVERY_KEY..DELIVERY_KEY + 1216].fill(11);
    let second = signed(&issuer, &body2);
    let c2 = good(Context::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        Purpose::Delivery,
        1,
        2,
    ));
    guarded(verify(&second, root, &c2, 300));
    let data = ContactData {
        root,
        context: base_context(&context()),
        history: vec![first.to_vec(), second.to_vec()],
        highwater: 300,
        conflict: None,
    };
    assert!(
        audit_contact_data(&data).is_ok(),
        "CONTACT_HISTORY_EXPIRED_INTERMEDIATE_AUTHENTIC"
    );
    let parsed = good(audit_chain(&data, &data.history));
    assert!(
        matches!(parsed[0].valid_at(300), Err(WalletError::RecoveryGuarded)),
        "CONTACT_HISTORY_OLD_NEVER_PERMIT"
    );
    assert!(
        parsed[1].valid_at(300).is_ok(),
        "CONTACT_HISTORY_CURRENT_WINDOW"
    );
    let mut changed = data.clone();
    let mut wrong = body2.to_vec();
    wrong[PARENT] ^= 1;
    changed.history[1] = signed(&issuer, &wrong).to_vec();
    assert!(
        audit_contact_data(&changed).is_err(),
        "CONTACT_HISTORY_WRONG_PARENT"
    );
    let mut same_generation_key = body2.to_vec();
    same_generation_key[DELIVERY_GENERATION..DELIVERY_GENERATION + 8]
        .copy_from_slice(&1u64.to_be_bytes());
    changed.history[1] = signed(&issuer, &same_generation_key).to_vec();
    assert!(
        audit_contact_data(&changed).is_err(),
        "CONTACT_HISTORY_KEY_FLOOR"
    );
    let mut disputed = body2.to_vec();
    disputed[DIRECTORY + 96] ^= 1;
    changed = data.clone();
    changed.conflict = Some(vec![first.to_vec(), signed(&issuer, &disputed).to_vec()]);
    assert!(
        audit_contact_data(&changed).is_ok(),
        "CONTACT_HISTORY_AUTHENTIC_CONFLICT_RETAINED"
    );
    changed.conflict = Some(data.history.clone());
    assert!(
        audit_contact_data(&changed).is_err(),
        "CONTACT_HISTORY_CONFLICT_FLAG_NOT_EVIDENCE"
    );
}

#[test]
fn exact_acceptance_preserves_legacy_encoding_and_rejects_signed_retargeting() {
    use crate::wallet_store::pndr_workflow_store::{ExactContactAcceptance, TrustedContact};
    let issuer = good(ContactIssuer::generate());
    let root = issuer.public_key().contact_exchange_bytes();
    let raw = signed(&issuer, &unsigned_body(&issuer));
    let first = good(verify(&raw, root, &context(), NOW));
    let original = ExactContactAcceptance {
        request_id: [21; 32],
        request_hash: [22; 32],
        context: base_context(&context()),
        destination: first.destination(),
        bundle_id: first.bundle_id(),
        bundle_generation: first.generation(),
        policy_commitment: first.policy_commitment(),
        signed_bundle: raw.to_vec(),
        history: vec![raw.to_vec()],
        history_id: good(contact_history_id(&[raw.to_vec()])),
        accepted_at: NOW,
    };
    let initial = ContactData {
        root,
        context: original.context.clone(),
        history: vec![raw.to_vec()],
        highwater: NOW,
        conflict: None,
    };
    good(audit_contact_acceptance(root, &original, &initial));
    good(matches_accepted_destination(root, &original, &first));
    let trusted = TrustedContact {
        root,
        label: "accepted recipient".into(),
        exact: Some(original.clone()),
    };
    let selected = context();
    let current = RepeatReceiving::Current {
        receiving_package_b64: cec_api::encode(&raw),
        destination: destination(),
        delivery_generation: 1,
        checked_at: NOW,
        valid_until: 200,
    };
    assert!(
        good(repeat_receiving(
            &initial,
            &selected,
            NOW,
            Some(&trusted),
            None
        )) == current
    );
    assert!(matches!(
        good(repeat_receiving(
            &initial,
            &selected,
            200,
            Some(&trusted),
            None
        )),
        RepeatReceiving::NeedsCurrentRecipient
    ));
    assert!(matches!(
        good(repeat_receiving(&initial, &selected, NOW, None, None)),
        RepeatReceiving::NeedsCurrentRecipient
    ));
    assert!(
        good(repeat_receiving(
            &initial,
            &selected,
            NOW,
            None,
            Some(destination())
        )) == current
    );
    let mut wrong_acceptance = trusted.clone();
    wrong_acceptance.exact.as_mut().unwrap().bundle_id[0] ^= 1;
    assert!(matches!(
        repeat_receiving(&initial, &selected, NOW, Some(&wrong_acceptance), None),
        Err(WalletError::RecoveryGuarded)
    ));
    let mut bad_signature = initial.clone();
    bad_signature.history[0][BUNDLE_BODY_LEN] ^= 1;
    assert!(matches!(
        good(repeat_receiving(
            &bad_signature,
            &selected,
            NOW,
            Some(&trusted),
            None
        )),
        RepeatReceiving::NeedsCurrentRecipient
    ));

    // A real signature and genuine continuous lineage do not imply consent to
    // a different destination. Same destination maintenance still succeeds.
    let mut next_body = unsigned_body(&issuer);
    next_body[GENERATION..GENERATION + 8].copy_from_slice(&2u64.to_be_bytes());
    next_body[PARENT..PARENT + 32].copy_from_slice(&first.bundle_id());
    next_body[DIRECTORY..DIRECTORY + 32].fill(25);
    let next_raw = signed(&issuer, &next_body);
    let next = good(CheckedReceivingPolicy::verify_inner(
        &next_raw,
        root,
        &context(),
        NOW,
        false,
        true,
    ));
    let mut maintained = initial.clone();
    maintained.history.push(next_raw.to_vec());
    good(audit_contact_data(&maintained));
    good(audit_contact_acceptance(root, &original, &maintained));
    good(matches_accepted_destination(root, &original, &next));
    assert!(
        good(repeat_receiving(
            &maintained,
            &selected,
            NOW,
            Some(&trusted),
            None
        )) == RepeatReceiving::Current {
            receiving_package_b64: cec_api::encode(&good(
                crate::receiving_package::encode_history(&maintained.history)
            )),
            destination: destination(),
            delivery_generation: 1,
            checked_at: NOW,
            valid_until: 200,
        }
    );

    let redirected = good(crate::nam_owner_from_seed(&[31; 32]));
    assert_ne!(redirected, destination());
    next_body[DESTINATION..DESTINATION + 32].copy_from_slice(&redirected);
    let changed_raw = signed(&issuer, &next_body);
    let changed = good(CheckedReceivingPolicy::verify_inner(
        &changed_raw,
        root,
        &context(),
        NOW,
        false,
        true,
    ));
    let mut changed_history = initial.clone();
    changed_history.history.push(changed_raw.to_vec());
    good(audit_contact_data(&changed_history));
    // The old original remains valid historical DATA even while current policy
    // requires another explicit acceptance.
    good(audit_contact_acceptance(root, &original, &changed_history));
    assert!(matches!(
        good(repeat_receiving(
            &changed_history,
            &selected,
            NOW,
            Some(&trusted),
            None
        )),
        RepeatReceiving::NeedsCurrentRecipient
    ));
    assert!(matches!(
        matches_accepted_destination(root, &original, &changed),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(matches_accepted_destination([32; 32], &original, &first).is_err());
    for fault in 0..9 {
        let mut tampered = original.clone();
        match fault {
            0 => tampered.destination = redirected,
            1 => tampered.context[0] ^= 1,
            2 => tampered.bundle_id[0] ^= 1,
            3 => tampered.bundle_generation += 1,
            4 => tampered.policy_commitment[0] ^= 1,
            5 => tampered.history_id[0] ^= 1,
            6 => tampered.accepted_at = 200,
            7 => tampered.signed_bundle[BUNDLE_BODY_LEN] ^= 1,
            _ => tampered.history[0][BUNDLE_BODY_LEN] ^= 1,
        }
        assert!(audit_contact_acceptance(root, &tampered, &maintained).is_err());
    }

    // Existing canonical protected root+label originals remain byte stable.
    let legacy = serde_json::json!({"root":root,"label":"retained label"});
    let decoded: TrustedContact = good(serde_json::from_value(legacy.clone()));
    assert!(decoded.exact.is_none());
    assert_eq!(good(serde_json::to_value(&decoded)), legacy);
}
