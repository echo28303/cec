#![cfg(feature = "pndr-private-candidate")]

use cec_crypto::pndr_contacts::*;

fn body(requester: ContactPublicKey, payer_rule: PayerRule) -> FixedRequestBody {
    FixedRequestBody {
        context: RequestContext {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        },
        requester,
        payer_rule,
        receiving_bundle_id: [5; 32],
        receiving_bundle_generation: 1,
        receiving_policy_commitment: [6; 32],
        destination: {
            let mut owner = [0; 32];
            owner[0] = 7;
            owner
        },
        asset: [9; 32],
        amount: 23,
        memo: b"explicitly shared request".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: 100,
        expires_at: 200,
    }
}

#[test]
fn fixed_request_real_modes_identity_and_refusals() {
    let issuer = ContactIssuer::generate().unwrap();
    let payer_a = ContactIssuer::generate().unwrap().public_key();
    let payer_b = ContactIssuer::generate().unwrap().public_key();
    assert!(payer_a != payer_b);
    let body = body(issuer.public_key(), PayerRule::AnyPayer);
    let signed = issuer.sign_fixed_request(body.clone()).unwrap();
    let bytes = signed.encode().unwrap();
    let decoded = SignedFixedRequest::parse(&bytes).unwrap();
    assert_eq!(bytes.len(), FIXED_REQUEST_LEN);
    assert_eq!(decoded.body(), &body);
    assert_eq!(
        FixedRequestBody::parse(&body.encode().unwrap()).unwrap(),
        body
    );
    assert_eq!(decoded.encode().unwrap(), bytes);
    for payer in [payer_a, payer_b] {
        decoded
            .verify_for(issuer.public_key(), &body.context, payer, 150)
            .unwrap();
    }
    let resigned = issuer.sign_fixed_request(body.clone()).unwrap();
    assert!(decoded.check_duplicate(&resigned).unwrap());
    assert_eq!(
        decoded.body().content_id().unwrap(),
        resigned.body().content_id().unwrap()
    );

    let mut restricted_body = body.clone();
    restricted_body.payer_rule = PayerRule::RestrictedPayer(payer_a);
    let restricted = issuer.sign_fixed_request(restricted_body).unwrap();
    restricted
        .verify_for(issuer.public_key(), &body.context, payer_a, 150)
        .unwrap();
    assert_eq!(
        restricted.verify_for(issuer.public_key(), &body.context, payer_b, 150),
        Err(Error::Recipient)
    );
    assert_eq!(decoded.check_duplicate(&restricted), Err(Error::Conflict));
    assert_ne!(
        decoded.body().content_id().unwrap(),
        restricted.body().content_id().unwrap()
    );
    assert_eq!(
        decoded.verify_for(payer_a, &body.context, payer_a, 150),
        Err(Error::Key)
    );
    assert!(
        ContactIssuer::generate()
            .unwrap()
            .sign_fixed_request(body.clone())
            .is_err()
    );
    assert_eq!(
        decoded.verify_for(issuer.public_key(), &body.context, payer_a, 99),
        Err(Error::Future)
    );
    assert_eq!(
        decoded.verify_for(issuer.public_key(), &body.context, payer_a, 200),
        Err(Error::Expired)
    );
    for part in 0..4 {
        let mut foreign = body.context.clone();
        match part {
            0 => foreign.network[0] ^= 1,
            1 => foreign.config[0] ^= 1,
            2 => foreign.profile[0] ^= 1,
            _ => foreign.genesis[0] ^= 1,
        }
        assert_eq!(
            decoded.verify_for(issuer.public_key(), &foreign, payer_a, 150),
            Err(Error::Context)
        );
    }
    for field in 0..5 {
        let mut changed = body.clone();
        match field {
            0 => changed.receiving_bundle_id[0] ^= 1,
            1 => changed.receiving_bundle_generation += 1,
            2 => changed.receiving_policy_commitment[0] ^= 1,
            3 => changed.destination[0] ^= 1,
            _ => changed.asset[0] ^= 1,
        }
        let conflict = issuer.sign_fixed_request(changed).unwrap();
        assert_eq!(decoded.check_duplicate(&conflict), Err(Error::Conflict));
    }
    for invalid in 0..5 {
        let mut changed = body.clone();
        match invalid {
            0 => changed.amount = 0,
            1 => changed.memo = vec![b'a'; PAYMENT_REQUEST_MEMO_CAP + 1],
            2 => changed.memo = vec![255],
            3 => changed.expires_at = changed.issued_at,
            _ => changed.destination = [0; 32],
        }
        assert!(issuer.sign_fixed_request(changed).is_err());
    }
    assert_eq!(format!("{body:?}"), "FixedRequestBody([REDACTED])");
    assert_eq!(format!("{signed:?}"), "SignedFixedRequest([REDACTED])");
    assert_eq!(
        format!("{:?}", PayerRule::RestrictedPayer(payer_a)),
        "RestrictedPayer([REDACTED])"
    );
}

#[test]
fn fixed_request_strict_wire_and_signature_binding() {
    const MODE: usize = 9 + 4 * 32 + 32;
    const MEMO_POLICY: usize = MODE + 1 + 32 + 32 + 8 + 32 + 32 + 32 + 8;
    let issuer = ContactIssuer::generate().unwrap();
    let payer = ContactIssuer::generate().unwrap().public_key();
    let body = body(issuer.public_key(), PayerRule::AnyPayer);
    let signed = issuer.sign_fixed_request(body.clone()).unwrap();
    let bytes = signed.encode().unwrap();
    let mut switched = bytes.clone();
    switched[MODE] = 1;
    switched[MODE + 1..MODE + 33].copy_from_slice(&payer.contact_exchange_bytes());
    let switched = SignedFixedRequest::parse(&switched).unwrap();
    assert_eq!(
        issuer.public_key().verify_fixed_request(&switched),
        Err(Error::Signature)
    );
    for offset in [
        9,
        41,
        73,
        105,
        MODE + 33,
        MODE + 65 + 7,
        MODE + 73,
        MODE + 105,
        MODE + 137,
        MODE + 169 + 7,
        FIXED_REQUEST_LEN - 1,
    ] {
        let mut tampered = bytes.clone();
        tampered[offset] ^= 1;
        // Mutating an authenticated term may itself violate canonical policy
        // (for example, generation one becomes zero). Either parsing refuses
        // it, or a structurally valid mutation must fail the issuer signature.
        if let Ok(tampered) = SignedFixedRequest::parse(&tampered) {
            assert_eq!(
                issuer.public_key().verify_fixed_request(&tampered),
                Err(Error::Signature),
                "tampered wire byte {offset} must fail authentication"
            );
        }
    }
    for (offset, value) in [
        (8, 2),
        (8, 4),
        (MODE, 2),
        (MODE + 1, 1),
        (MEMO_POLICY, 2),
        (MEMO_POLICY + 3 + body.memo.len(), 1),
        (MEMO_POLICY + 3, 255),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = value;
        assert!(SignedFixedRequest::parse(&malformed).is_err());
    }
    let mut zero_key = bytes.clone();
    zero_key[MODE] = 1;
    assert!(SignedFixedRequest::parse(&zero_key).is_err());
    let mut overlong = bytes.clone();
    overlong.push(0);
    assert!(SignedFixedRequest::parse(&overlong).is_err());
    assert!(SignedFixedRequest::parse(&bytes[..bytes.len() - 1]).is_err());
    assert!(FixedRequestBody::parse(&bytes).is_err());
    assert!(SignedPaymentRequest::parse(&bytes).is_err());
    // Even removing the mode byte and rewriting the version cannot preserve
    // the v3 signature under the historical v2 authentication domain.
    let mut restricted_body = body.clone();
    restricted_body.payer_rule = PayerRule::RestrictedPayer(payer);
    let restricted = issuer.sign_fixed_request(restricted_body).unwrap();
    let mut downgrade = restricted.encode().unwrap();
    downgrade.remove(MODE);
    downgrade[8] = 2;
    let downgrade = SignedPaymentRequest::parse(&downgrade).unwrap();
    assert_eq!(
        issuer.public_key().verify_payment_request(&downgrade),
        Err(Error::Signature)
    );
}
/// Frozen public fixture: Orchard SpendAuth basepoint requester (test scalar
/// one), payer twice the basepoint, and a valid RedPallas signature with test
/// nonce two. These public test constants are not owner recovery material.
/// The full signed bytes pin the old v2 wire and authentication domain.
#[test]
fn fixed_request_frozen_v2_signed_bytes_and_domain_unchanged() {
    let golden = hex::decode(concat!(
        "504e44525332355202010101010101010101010101010101010101010101010101010101010101010102020202020202",
        "020202020202020202020202020202020202020202020202020303030303030303030303030303030303030303030303",
        "030303030303030303040404040404040404040404040404040404040404040404040404040404040463c975b884721a",
        "8d0ca1707be30c7f0c5f445f3e7c188d3b06d6f128b32355b705ab49e47fb5617d6d96dd5ed73b9c41576ac815ca47f7",
        "7f6a57c9ba5800ea88050505050505050505050505050505050505050505050505050505050505050500000000000000",
        "010606060606060606060606060606060606060606060606060606060606060606070000000000000000000000000000",
        "000000000000000000000000000000000009090909090909090909090909090909090909090909090909090909090909",
        "09000000000000001701000f707269766174652072657175657374000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "0a0a0a0a0a0a0a0a0a0a0a0a000000000000006400000000000000c805ab49e47fb5617d6d96dd5ed73b9c41576ac815",
        "ca47f77f6a57c9ba5800ea88e00fa4c60458d06911ffc7f19cb77ac772a4559b393b97fe1b55f5e8770f8b00",
    )).unwrap();
    let decoded = SignedPaymentRequest::parse(&golden).unwrap();
    assert_eq!(decoded.encode().unwrap().as_slice(), golden.as_slice());
    assert_eq!(decoded.body().amount, 23);
    assert_eq!(decoded.body().memo, b"private request");
    assert_eq!(decoded.body().request_id, [10; 32]);
    assert_eq!(
        hex::encode(decoded.body().content_id().unwrap()),
        "e6d2bd403d4cf3d5fcea9acae73fd4cdfa0d0391834a81b8433ba1c56a61ce2c"
    );
    decoded
        .verify_for(
            decoded.body().requester,
            &decoded.body().context,
            decoded.body().intended_payer,
            150,
        )
        .unwrap();
    assert_eq!(
        decoded.verify_for(
            decoded.body().requester,
            &decoded.body().context,
            decoded.body().requester,
            150
        ),
        Err(Error::Recipient)
    );
    assert!(SignedFixedRequest::parse(&golden).is_err());
}
