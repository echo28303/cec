//! Genuine disposable contact signatures; public codec DATA only. These tests
//! do not establish protected KEM custody, service availability or payment.
use super::*;
use crate::receiving_package::encode_history;
use cec_crypto::{
    pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer, FixedRequestBody, PayerRule, RequestContext},
    pndr_nd1::Purpose,
};

fn context(generation: u64) -> Context {
    Context::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        Purpose::Delivery,
        1,
        generation,
    )
    .unwrap()
}
fn destination() -> Id {
    let mut id = [0; 32];
    id[0] = 7;
    id
}
fn receiving_body(issuer: &ContactIssuer) -> Vec<u8> {
    let mut bytes = b"PNDRS08B\x02".to_vec();
    bytes.extend(1u16.to_be_bytes());
    bytes.extend(issuer.public_key().contact_exchange_bytes());
    for id in [[1; 32], [2; 32], [3; 32], [4; 32]] {
        bytes.extend(id);
    }
    bytes.extend(1u64.to_be_bytes());
    bytes.extend([0; 32]);
    bytes.extend(100u64.to_be_bytes());
    bytes.extend(200u64.to_be_bytes());
    bytes.push(4);
    bytes.extend(destination());
    bytes.extend(1u64.to_be_bytes());
    // Public fixture key bytes; no encryption or receiving readiness claim.
    bytes.extend([5; 1216]);
    bytes.extend(1u64.to_be_bytes());
    bytes.extend([6; 1216]);
    bytes.push(0);
    for suite in [0x647au16, 1, 3] {
        bytes.extend(suite.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        bytes.extend(id);
    }
    bytes.push(1);
    assert_eq!(bytes.len(), BUNDLE_BODY_LEN);
    bytes
}
fn sign(issuer: &ContactIssuer, body: &[u8]) -> Vec<u8> {
    let mut bytes = body.to_vec();
    bytes.extend(issuer.sign_bundle(body).unwrap());
    bytes
}
fn receiving(issuer: &ContactIssuer, generation: u64) -> Vec<u8> {
    let mut body = receiving_body(issuer);
    let first = sign(issuer, &body);
    if generation == 1 {
        return first;
    }
    let original =
        ReceivingPackage::verify(&first, issuer.public_key(), &context(1), destination(), 150)
            .unwrap();
    body[171..179].copy_from_slice(&2u64.to_be_bytes());
    body[179..211].copy_from_slice(&original.bundle_id());
    body[211..219].copy_from_slice(&250u64.to_be_bytes());
    body[219..227].copy_from_slice(&500u64.to_be_bytes());
    body[260..268].copy_from_slice(&2u64.to_be_bytes());
    body[268..1484].fill(11);
    encode_history(&[first, sign(issuer, &body)]).unwrap()
}
fn expectations<'a>(
    issuer: &ContactIssuer,
    delivery: &'a Context,
    payer: ContactPublicKey,
) -> ShareExpectations<'a> {
    ShareExpectations {
        recipient: issuer.public_key(),
        delivery,
        destination: destination(),
        payer,
    }
}
fn fixed_body(
    issuer: &ContactIssuer,
    receiving: &ReceivingPackage,
    payer_rule: PayerRule,
) -> FixedRequestBody {
    FixedRequestBody {
        context: RequestContext {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        },
        requester: issuer.public_key(),
        payer_rule,
        receiving_bundle_id: receiving.bundle_id(),
        receiving_bundle_generation: receiving.generation(),
        receiving_policy_commitment: receiving.policy_commitment(),
        destination: destination(),
        asset: [0; 32],
        amount: 17,
        memo: b"deliberately public".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: receiving.issued_at() + 10,
        expires_at: receiving.valid_until() - 10,
    }
}

#[test]
fn signed_generations_full_and_resolved_are_exact_same_unapproved_data() {
    let issuer = ContactIssuer::generate().unwrap();
    let payer = ContactIssuer::generate().unwrap().public_key();
    for generation in [1, 2] {
        let delivery = context(generation);
        let expected = expectations(&issuer, &delivery, payer);
        let now = if generation == 1 { 150 } else { 300 };
        let history = receiving(&issuer, generation);
        let bytes = encode_complete_receiving(&history).unwrap();
        let full = verify_complete(&bytes, &expected, now).unwrap();
        assert_eq!(full.receiving().export(), history);
        assert_eq!(full.receiving().generation(), generation);
        assert!(full.fixed_request().is_none());
        let reference = full.reference("local:chosen_fixture_1").unwrap();
        assert_eq!(
            ShareReference::parse(&reference.export()).unwrap(),
            reference
        );
        assert_eq!(reference.encoder_bytes(), reference.export().as_bytes());
        let resolved = resolve_supplied(
            &reference,
            reference.locator(),
            Some(&bytes),
            &expected,
            now,
        )
        .unwrap();
        assert_eq!(resolved.bytes(), full.bytes());
        assert_eq!(
            resolved.receiving().bundle_id(),
            full.receiving().bundle_id()
        );
        assert_eq!(
            resolved.receiving().root(),
            issuer.public_key().contact_exchange_bytes()
        );
        let longest = full
            .reference(&format!("local:{}", "a".repeat(64)))
            .unwrap()
            .export();
        assert_eq!(longest.len(), MAX_REFERENCE_BYTES);
        assert_eq!(full.reference("local:a").unwrap().export().len(), 215);
        assert!(full.ensure_current(now - 1).is_err());
        assert!(full.ensure_current(full.receiving().valid_until()).is_err());
        assert!(verify_complete(&bytes, &expected, 99).is_err());
        assert!(verify_complete(&bytes, &expected, full.receiving().valid_until()).is_err());
        if generation == 2 {
            let latest_only = encode_complete_receiving(full.receiving().signed_bundle()).unwrap();
            assert!(verify_complete(&latest_only, &expected, now).is_err());
        }
    }
}

#[test]
fn signed_fixed_any_and_restricted_requests_use_actual_independent_payer() {
    let issuer = ContactIssuer::generate().unwrap();
    let payer = ContactIssuer::generate().unwrap().public_key();
    let other_payer = ContactIssuer::generate().unwrap().public_key();
    let delivery = context(2);
    let history = receiving(&issuer, 2);
    let checked =
        ReceivingPackage::verify(&history, issuer.public_key(), &delivery, destination(), 300)
            .unwrap();
    for payer_rule in [PayerRule::AnyPayer, PayerRule::RestrictedPayer(payer)] {
        let body = fixed_body(&issuer, &checked, payer_rule);
        let signed = issuer
            .sign_fixed_request(body.clone())
            .unwrap()
            .encode()
            .unwrap();
        let bytes = encode_complete_fixed_request(&history, &signed).unwrap();
        let expected = expectations(&issuer, &delivery, payer);
        let full = verify_complete(&bytes, &expected, 300).unwrap();
        assert_eq!(full.purpose(), SharePurpose::FixedRequest);
        assert_eq!(full.fixed_request().unwrap().request().body(), &body);
        let reference = full.reference("local:request").unwrap();
        let resolved =
            resolve_supplied(&reference, "local:request", Some(&bytes), &expected, 300).unwrap();
        assert_eq!(resolved.bytes(), bytes);
        assert_eq!(
            resolved
                .fixed_request()
                .unwrap()
                .request()
                .encode()
                .unwrap()
                .as_slice(),
            signed.as_slice()
        );
        assert!(full.ensure_current(body.expires_at).is_err());
        let other = expectations(&issuer, &delivery, other_payer);
        match payer_rule {
            PayerRule::AnyPayer => assert!(verify_complete(&bytes, &other, 300).is_ok()),
            PayerRule::RestrictedPayer(_) => assert!(verify_complete(&bytes, &other, 300).is_err()),
        }
        for offset in [9 + 4 * 32, 300, signed.len() - 1] {
            let mut forged = signed.to_vec();
            forged[offset] ^= 1;
            let forged = encode_complete_fixed_request(&history, &forged).unwrap();
            assert!(verify_complete(&forged, &expected, 300).is_err());
            assert_eq!(
                resolve_supplied(&reference, "local:request", Some(&forged), &expected, 300)
                    .unwrap_err(),
                ShareError::Binding
            );
        }
        // An independently signed changed original is still a substitution for
        // the exact pending reference, even when the visible amount is equal.
        let mut changed = body.clone();
        changed.request_id = FixedRequestBody::unpredictable_id().unwrap();
        let substitute = issuer
            .sign_fixed_request(changed)
            .unwrap()
            .encode()
            .unwrap();
        let substitute = encode_complete_fixed_request(&history, &substitute).unwrap();
        assert!(verify_complete(&substitute, &expected, 300).is_ok());
        assert_eq!(
            resolve_supplied(
                &reference,
                "local:request",
                Some(&substitute),
                &expected,
                300
            )
            .unwrap_err(),
            ShareError::Binding
        );
    }
}

#[test]
fn hostile_resolution_never_selects_the_expected_root_context_or_destination() {
    let issuer = ContactIssuer::generate().unwrap();
    let other = ContactIssuer::generate().unwrap();
    let delivery = context(1);
    let expected = expectations(&issuer, &delivery, other.public_key());
    let bytes = encode_complete_receiving(&receiving(&issuer, 1)).unwrap();
    let full = verify_complete(&bytes, &expected, 150).unwrap();
    let reference = full.reference("local:chosen").unwrap();
    assert_eq!(
        resolve_supplied(&reference, "local:chosen", None, &expected, 150).unwrap_err(),
        ShareError::Unresolved
    );
    assert_eq!(
        resolve_supplied(&reference, "local:different", Some(&bytes), &expected, 150).unwrap_err(),
        ShareError::Binding
    );
    let wrong_root = expectations(&other, &delivery, other.public_key());
    assert!(verify_complete(&bytes, &wrong_root, 150).is_err());
    assert_eq!(
        resolve_supplied(&reference, "local:chosen", Some(&bytes), &wrong_root, 150).unwrap_err(),
        ShareError::Binding
    );
    let mut wrong_destination = expectations(&issuer, &delivery, other.public_key());
    wrong_destination.destination[0] += 1;
    assert!(verify_complete(&bytes, &wrong_destination, 150).is_err());
    for changed in [
        Context::new([9; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap(),
        Context::new([1; 32], [9; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap(),
        Context::new([1; 32], [2; 32], [9; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap(),
        Context::new([1; 32], [2; 32], [3; 32], [9; 32], Purpose::Delivery, 1, 1).unwrap(),
        Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Recovery, 1, 1).unwrap(),
        Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 2, 1).unwrap(),
        context(2),
    ] {
        let wrong = expectations(&issuer, &changed, other.public_key());
        assert_ne!(
            reference.context_digest(),
            context_digest(&changed, SharePurpose::Receiving)
        );
        assert!(verify_complete(&bytes, &wrong, 150).is_err());
        assert_eq!(
            resolve_supplied(&reference, "local:chosen", Some(&bytes), &wrong, 150).unwrap_err(),
            ShareError::Binding
        );
    }
    // Even a digest-perfect response cannot appoint its own trust anchor.
    let substitute = encode_complete_receiving(&receiving(&other, 1)).unwrap();
    let mut hostile = reference.clone();
    hostile.content_digest = Sha256::digest(&substitute).into();
    assert_eq!(
        resolve_supplied(&hostile, "local:chosen", Some(&substitute), &expected, 150).unwrap_err(),
        ShareError::Authentication
    );
    let mut bad_signature = bytes.clone();
    *bad_signature.last_mut().unwrap() ^= 1;
    hostile.content_digest = Sha256::digest(&bad_signature).into();
    assert_eq!(
        resolve_supplied(
            &hostile,
            "local:chosen",
            Some(&bad_signature),
            &expected,
            150
        )
        .unwrap_err(),
        ShareError::Authentication
    );
    let mut wrong_purpose = reference.clone();
    wrong_purpose.purpose = SharePurpose::FixedRequest;
    wrong_purpose.context_digest = context_digest(&delivery, SharePurpose::FixedRequest);
    assert_eq!(
        resolve_supplied(&wrong_purpose, "local:chosen", Some(&bytes), &expected, 150).unwrap_err(),
        ShareError::Binding
    );
}

#[test]
fn strict_canonical_reference_and_envelope_bounds_refuse_hostile_transport() {
    let issuer = ContactIssuer::generate().unwrap();
    let delivery = context(1);
    let expected = expectations(&issuer, &delivery, issuer.public_key());
    let bytes = encode_complete_receiving(&receiving(&issuer, 1)).unwrap();
    let full = verify_complete(&bytes, &expected, 150).unwrap();
    let reference = full.reference("local:chosen").unwrap();
    let text = reference.export();
    for locator in [
        "https:example.com",
        "local:../secret",
        "local:a/b",
        "local:a%2fb",
        "local:a:b",
        "local:é",
        "local:a b",
        "local:a\n",
        "local:",
    ] {
        assert!(full.reference(locator).is_err());
        assert!(resolve_supplied(&reference, locator, Some(&bytes), &expected, 150).is_err());
    }
    assert!(
        full.reference(&format!("local:{}", "x".repeat(65)))
            .is_err()
    );
    for changed in [
        format!(" {text}"),
        format!("{text}\n"),
        format!("{text}:extra"),
        text.replacen("cecshare:1:", "cecshare:01:", 1),
        text.replacen(":r:", ":unknown:", 1),
        text.replace("local:chosen", "https:chosen"),
        text.replace("local:chosen", "local:a/b"),
        text.replacen(&hex::encode(reference.context_digest), &"A".repeat(64), 1),
        text.replacen(&hex::encode(reference.root), &"0".repeat(63), 1),
    ] {
        assert!(ShareReference::parse(&changed).is_err());
    }
    assert_eq!(
        ShareReference::parse(&text.replacen("cecshare:1:", "cecshare:2:", 1)).unwrap_err(),
        ShareError::UnsupportedVersion
    );
    for cut in [0, 8, 9, 17, bytes.len() - 1] {
        assert!(verify_complete(&bytes[..cut], &expected, 150).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(verify_complete(&trailing, &expected, 150).is_err());
    let oversized = vec![0; MAX_COMPLETE_BYTES + 1];
    assert_eq!(
        resolve_supplied(&reference, "local:chosen", Some(&oversized), &expected, 150).unwrap_err(),
        ShareError::Limit
    );
    let mut version = bytes.clone();
    version[8] = 2;
    assert_eq!(
        verify_complete(&version, &expected, 150).unwrap_err(),
        ShareError::UnsupportedVersion
    );
    let mut kind = bytes.clone();
    kind[9] = 7;
    assert_eq!(
        verify_complete(&kind, &expected, 150).unwrap_err(),
        ShareError::UnsupportedPurpose
    );
    let mut overlong = bytes.clone();
    overlong[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        verify_complete(&overlong, &expected, 150).unwrap_err(),
        ShareError::Limit
    );
    let legacy = b"PNDRS25R\x02";
    assert_eq!(
        encode_complete_fixed_request(full.receiving().export(), legacy).unwrap_err(),
        ShareError::UnsupportedLegacyRequest
    );
    // The complete parser also explicitly refuses legacy, without conversion.
    let mut legacy_envelope = bytes[..HEADER_LEN].to_vec();
    legacy_envelope[9] = 2;
    legacy_envelope[14..18].copy_from_slice(&(legacy.len() as u32).to_be_bytes());
    legacy_envelope.extend(full.receiving().export());
    legacy_envelope.extend(legacy);
    assert_eq!(
        verify_complete(&legacy_envelope, &expected, 150).unwrap_err(),
        ShareError::UnsupportedLegacyRequest
    );
}
