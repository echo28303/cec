//! Normal-feature public S09 command/response contract; native persistence is
//! separately exercised by the protected owner test.
#![cfg(feature = "wallet-accounts-candidate")]
use cec_crypto::pndr_contacts::{ContactIssuer, FixedRequestBody, PayerRule, RequestContext};
use cec_wallet::pndr_api::{Command, Response};

#[test]
fn incoming_request_original_contract_is_strict_and_never_approval() {
    let issuer = ContactIssuer::generate().unwrap();
    let request = issuer
        .sign_fixed_request(FixedRequestBody {
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: {
                let mut a = [0; 32];
                a[0] = 7;
                a
            },
            asset: [8; 32],
            amount: 9,
            memo: vec![],
            request_id: [10; 32],
            issued_at: 100,
            expires_at: 200,
        })
        .unwrap();
    let signed_request_b64 = cec_api::encode(&request.encode().unwrap());
    let command = Command::ImportFixedRequest { signed_request_b64 };
    assert!(command.valid());
    assert!(command.command_id().is_none());
    let encoded = serde_json::to_vec(&command).unwrap();
    let decoded: Command = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded == command);
    let response = Response::RequestOriginal {
        request_id: "0a".repeat(32),
        original_command_id: None,
    };
    assert!(response.valid_for(&command));
    let original = Response::RequestOriginal {
        request_id: "0a".repeat(32),
        original_command_id: Some("ab".repeat(16)),
    };
    assert!(original.valid_for(&command));
    let lookup = Command::RequestOriginal {
        request_id: "0a".repeat(32),
    };
    assert!(original.valid_for(&lookup));
    assert!(!original.valid_for(&Command::RequestOriginal {
        request_id: "0b".repeat(32)
    }));
    assert!(!original.valid_for(&Command::Query {
        command_id: "ab".repeat(16)
    }));
    let issuer_root_hex = hex::encode(issuer.public_key().contact_exchange_bytes());
    let request_id = hex::encode(request.body().request_id);
    let content_id_hex = hex::encode(request.body().content_id().unwrap());
    let qualified = Command::IssuerRequestOriginal {
        request_id: request_id.clone(),
        issuer_root_hex: issuer_root_hex.clone(),
    };
    assert!(qualified.command_id().is_none());
    assert!(
        serde_json::from_slice::<Command>(&serde_json::to_vec(&qualified).unwrap())
            .is_ok_and(|decoded| decoded == qualified)
    );
    let linked = Response::IssuerRequestOriginal {
        request_id: request_id.clone(),
        issuer_root_hex: issuer_root_hex.clone(),
        content_id_hex: Some(content_id_hex),
        original_command_id: Some("ab".repeat(16)),
    };
    assert!(linked.valid_for(&qualified));
    assert!(!linked.valid_for(&lookup));
    assert!(!linked.valid_for(&Command::IssuerRequestOriginal {
        request_id: request_id.clone(),
        issuer_root_hex: "0b".repeat(32),
    }));
    assert!(
        !Response::IssuerRequestOriginal {
            request_id,
            issuer_root_hex,
            content_id_hex: None,
            original_command_id: Some("ab".repeat(16)),
        }
        .valid_for(&qualified)
    );
    let typed = cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
        operation: command.clone(),
    };
    let mut envelope = cec_wallet::runtime_ipc::RuntimeResponse::new(
        cec_wallet::runtime_ipc::ResponseStatus::Observed,
    );
    envelope.contact_payment = Some(original.clone());
    assert!(envelope.valid_for(&typed));
    envelope.swap = Some(serde_json::json!({"unrelated":true}));
    assert!(!envelope.valid_for(&typed));
    envelope.swap = None;
    envelope.command_id = Some("ab".repeat(16));
    assert!(!envelope.valid_for(&typed));
    let mut json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    json["amount"] = "9".into();
    assert!(serde_json::from_value::<Command>(json).is_err());
    for malformed in ["".into(), "AA==".into(), " ".into()] {
        assert!(
            !Command::ImportFixedRequest {
                signed_request_b64: malformed
            }
            .valid()
        );
    }
    assert!(
        !Command::RequestOriginal {
            request_id: "AB".repeat(32)
        }
        .valid()
    );
}
