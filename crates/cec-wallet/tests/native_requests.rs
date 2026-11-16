//! Genuine request and receiving-history signatures over public fixture DATA.
//! No provider availability, financial effect or enrolled-owner claim is made.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_crypto::{
    pndr_contacts::{ContactIssuer, FixedRequestBody, PayerRule, RequestContext},
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_requests::verify_fixed_request_proposal, receiving_package::ReceivingPackage,
};

fn receiving(issuer: &ContactIssuer, context: &Context) -> Vec<u8> {
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [
        context.network(),
        context.config(),
        context.profile(),
        context.genesis(),
    ] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(10u64.to_be_bytes());
    body.extend(110u64.to_be_bytes());
    body.push(4);
    let mut destination = [0; 32];
    destination[0] = 7;
    body.extend(destination);
    body.extend(1u64.to_be_bytes());
    // Public nonzero fixture key DATA; this test never seals or sends an envelope.
    body.extend([7; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([8; 1216]);
    body.push(0);
    for suite in [0x647au16, 1, 3] {
        body.extend(suite.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
    body.extend(issuer.sign_bundle(&body).unwrap());
    body
}

#[test]
fn signed_request_intake_binds_complete_policy_and_remains_unapproved() {
    let issuer = ContactIssuer::generate().unwrap();
    let payer_a = ContactIssuer::generate().unwrap().public_key();
    let payer_b = ContactIssuer::generate().unwrap().public_key();
    let context =
        Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap();
    let mut destination = [0; 32];
    destination[0] = 7;
    let history = receiving(&issuer, &context);
    let policy =
        ReceivingPackage::verify(&history, issuer.public_key(), &context, destination, 20).unwrap();
    let body = FixedRequestBody {
        context: RequestContext {
            network: context.network(),
            config: context.config(),
            profile: context.profile(),
            genesis: context.genesis(),
        },
        requester: issuer.public_key(),
        payer_rule: PayerRule::AnyPayer,
        receiving_bundle_id: policy.bundle_id(),
        receiving_bundle_generation: policy.generation(),
        receiving_policy_commitment: policy.policy_commitment(),
        destination,
        asset: [0; 32],
        amount: 17,
        memo: b"request metadata is shared".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: 20,
        expires_at: 100,
    };
    let signed = issuer
        .sign_fixed_request(body.clone())
        .unwrap()
        .encode()
        .unwrap();
    for payer in [payer_a, payer_b] {
        let proposal = verify_fixed_request_proposal(
            &signed,
            issuer.public_key(),
            &context,
            destination,
            &history,
            payer,
            25,
        )
        .unwrap();
        assert_eq!(proposal.request().body(), &body);
        assert_eq!(proposal.receiving().export(), history);
        let payment = proposal.payment_proposal();
        assert_eq!(
            payment.root_hex,
            hex::encode(issuer.public_key().contact_exchange_bytes())
        );
        assert_eq!(payment.asset_hex, hex::encode(body.asset));
        assert_eq!(payment.amount, body.amount);
        assert_eq!(
            format!("{proposal:?}"),
            "FixedRequestProposal([UNAPPROVED DATA REDACTED])"
        );
    }
    let mut restricted = body.clone();
    restricted.payer_rule = PayerRule::RestrictedPayer(payer_a);
    let restricted = issuer
        .sign_fixed_request(restricted)
        .unwrap()
        .encode()
        .unwrap();
    assert!(
        verify_fixed_request_proposal(
            &restricted,
            issuer.public_key(),
            &context,
            destination,
            &history,
            payer_a,
            25
        )
        .is_ok()
    );
    assert!(
        verify_fixed_request_proposal(
            &restricted,
            issuer.public_key(),
            &context,
            destination,
            &history,
            payer_b,
            25
        )
        .is_err()
    );
    let foreign = ContactIssuer::generate().unwrap().public_key();
    assert!(
        verify_fixed_request_proposal(
            &signed,
            foreign,
            &context,
            destination,
            &history,
            payer_a,
            25
        )
        .is_err()
    );
    let mut wrong_destination = destination;
    wrong_destination[0] += 1;
    assert!(
        verify_fixed_request_proposal(
            &signed,
            issuer.public_key(),
            &context,
            wrong_destination,
            &history,
            payer_a,
            25
        )
        .is_err()
    );
    let mut corrupt = history.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(
        verify_fixed_request_proposal(
            &signed,
            issuer.public_key(),
            &context,
            destination,
            &corrupt,
            payer_a,
            25
        )
        .is_err()
    );
    let mut conflicting = body.clone();
    conflicting.receiving_policy_commitment[0] ^= 1;
    let conflicting = issuer
        .sign_fixed_request(conflicting)
        .unwrap()
        .encode()
        .unwrap();
    assert!(
        verify_fixed_request_proposal(
            &conflicting,
            issuer.public_key(),
            &context,
            destination,
            &history,
            payer_a,
            25
        )
        .is_err()
    );
    assert!(
        verify_fixed_request_proposal(
            &signed,
            issuer.public_key(),
            &context,
            destination,
            &history,
            payer_a,
            100
        )
        .is_err()
    );
}
