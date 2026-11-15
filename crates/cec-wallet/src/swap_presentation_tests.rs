//! Synthetic renderer shapes only; these tests establish no financial outcome.
use super::*;
use cec_swap_core::{
    nam_offer::{AdvertisementFormat, SignedAdvertisement},
    nam_terms::{EvmAsset, NamContext},
};
use ed25519_dalek::SigningKey;

fn public_review() -> Review {
    let key = SigningKey::from_bytes(&[31; 32]);
    let ad = Advertisement {
        format: AdvertisementFormat::V2,
        offer_id: [21; 32],
        issuer: key.verifying_key().to_bytes(),
        context: NativeContext {
            nam: NamContext {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            network: [5; 32],
            configuration: [6; 32],
            suite: 1,
            profile: [7; 32],
            engine_genesis: [8; 32],
        },
        native_asset: [0; 32],
        external: PublicExternal::Evm {
            chain_id: 31337,
            genesis: [9; 32],
            asset: EvmAsset::NativeCoin {},
            escrow: [10; 20],
            escrow_code_hash: [11; 32],
            template: [12; 32],
        },
        issuer_role: Role::NativeContributor,
        native_atoms: u64::MAX,
        external_atoms: u128::MAX,
        expires_at: 1_700_001_000,
    };
    ad.validate().unwrap();
    let signed = SignedAdvertisement::create(ad, &key, 1_700_000_000).unwrap();
    let checked = SignedAdvertisement::from_json(&signed.to_json().unwrap()).unwrap();
    let mut review = Review::from_ad(&checked.advertisement, "PUBLIC_ADVERTISEMENT");
    review.context_matches = true;
    review.expired = Some(false);
    review
}

#[test]
fn s09_review_preserves_exact_wide_atoms_and_rejects_missing_or_noncanonical_amounts() {
    let mut review = public_review();
    let raw = serde_json::to_vec(&review).unwrap();
    let decoded: Review = serde_json::from_slice(&raw).unwrap();
    let text = render(&decoded).unwrap();
    assert!(text.contains(&format!("Native principal: {} exact", u64::MAX)));
    assert!(text.contains(&format!("External principal: {} exact", u128::MAX)));
    review.native_atoms = "9007199254740993".into();
    assert!(
        render(&review)
            .unwrap()
            .contains("9007199254740993 exact atoms")
    );
    for invalid in [
        "",
        "01",
        "-1",
        "+1",
        "1e3",
        "1.0",
        " 1",
        "340282366920938463463374607431768211456",
    ] {
        let mut candidate = review.clone();
        candidate.external_atoms = invalid.into();
        assert!(render(&candidate).is_err(), "accepted {invalid:?}");
    }
    review.native_atoms = "18446744073709551616".into();
    assert!(render(&review).is_err());
    for field in ["native_atoms", "external_atoms"] {
        let mut missing = serde_json::to_value(public_review()).unwrap();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_slice::<Review>(&serde_json::to_vec(&missing).unwrap()).is_err());
    }
}

fn native_review(receiving: Option<Receiving>, guarded: bool) -> Review {
    let mut review = public_review();
    review.native = Some(NativeObservation {
        height: 641,
        state_hash: [81; 32],
        guarded,
        resolution_transaction: Some([82; 32]),
        commands_complete: true,
        commands: vec![NativeCommand {
            command: [83; 16],
            native_command: [84; 32],
            branch: 2,
            selected_fee_atoms: "1".into(),
            transaction: Some([82; 32]),
            included_height: Some(640),
            historical_protection: true,
            receiving,
        }],
    });
    review
}

#[test]
fn s09_synthetic_receiving_shapes_keep_positive_zero_guarded_stale_and_unknown_distinct() {
    // Each row is a synthetic DTO. Genuine eligibility belongs to the owner seam.
    for (receiving, guarded, expected) in [
        (
            Some(Receiving {
                height: 641,
                owned: 1,
                eligible_unlocked: 1,
            }),
            false,
            "1 owned, 1 witness-verified eligible/unlocked",
        ),
        (
            Some(Receiving {
                height: 641,
                owned: 1,
                eligible_unlocked: 0,
            }),
            false,
            "1 owned, 0 witness-verified eligible/unlocked",
        ),
        (
            Some(Receiving {
                height: 641,
                owned: 1,
                eligible_unlocked: 1,
            }),
            true,
            "Receiving eligibility: UNKNOWN / STALE / GUARDED",
        ),
        (
            Some(Receiving {
                height: 640,
                owned: 1,
                eligible_unlocked: 1,
            }),
            false,
            "Receiving eligibility: UNKNOWN / STALE / GUARDED",
        ),
        (
            Some(Receiving {
                height: 641,
                owned: 1,
                eligible_unlocked: 2,
            }),
            false,
            "Receiving eligibility: UNKNOWN / STALE / GUARDED",
        ),
        (
            None,
            false,
            "Receiving eligibility: UNKNOWN / STALE / GUARDED",
        ),
    ] {
        let text = render(&native_review(receiving, guarded)).unwrap();
        assert!(text.contains(expected));
        assert!(text.contains("Principal current spendability: UNKNOWN"));
        assert!(text.contains("current protection/retrieval UNKNOWN"));
    }
    let mut pending = native_review(None, false);
    let command = &mut pending.native.as_mut().unwrap().commands[0];
    command.transaction = None;
    command.included_height = None;
    assert!(
        render(&pending)
            .unwrap()
            .contains("Outcome UNKNOWN/PENDING; paid fee UNKNOWN")
    );
}

#[test]
fn s09_renderer_escapes_controls_and_bounds_untrusted_text_and_command_count() {
    let mut review = public_review();
    review.state = "OFFERED\u{1b}[31m\nforged\u{202e}".into();
    let text = render(&review).unwrap();
    assert!(text.contains("OFFERED\\u{1b}[31m\\nforged\\u{202e}"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains('\u{202e}'));
    assert!(text.len() <= MAX_TEXT);
    review.state = "x".repeat(129);
    assert!(render(&review).is_err());
    let mut review = native_review(None, false);
    let command = review.native.as_ref().unwrap().commands[0].clone();
    review.native.as_mut().unwrap().commands = vec![command; 33];
    assert!(render(&review).is_err());
}

#[test]
fn s09_review_notices_do_not_promote_historical_example_or_private_material() {
    let review = public_review();
    let text = render(&review).unwrap();
    for notice in [
        "Availability: UNCONFIRMED",
        "Local approval: INCOMPLETE",
        "no production decimal scale",
        "UNKNOWN / NOT REFRESHED BY READ",
        "ETH credit is not withdrawal/delivery",
        "BOTH Claim and onward token-payment fees",
        "advance is non-atomic and may be lost",
        "40 payout was SPENT onward",
        "not this wallet's balance",
        "Seed/keys alone",
        "Offer cancellation is not funded cancellation/refund permission",
        "query the exact original",
        "S10-S17 SKIPPED_BY_OWNER, not passed",
    ] {
        assert!(text.contains(notice), "missing notice {notice}");
    }
    let mut injected = serde_json::to_value(&review).unwrap();
    injected["preimage"] = "DO_NOT_PRINT_PRIVATE_SENTINEL".into();
    assert!(serde_json::from_slice::<Review>(&serde_json::to_vec(&injected).unwrap()).is_err());
    for forbidden in [
        "DO_NOT_PRINT_PRIVATE_SENTINEL",
        "agreement_b64",
        "terms_b64",
        "hashlock",
        "signer_key",
        "rho",
        "PSBT",
    ] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn s09_incomplete_history_and_failed_read_preserve_original_protective_guidance() {
    use crate::{
        runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
        swap_offer::Command,
    };
    let offer = "15".repeat(32);
    let command = TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::Offer {
            operation: Command::Status {
                offer_id_hex: Some(offer.clone()),
            },
        },
    };
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.swap = Some(
        serde_json::json!({"state":"S09_HISTORY_INCOMPLETE", "new_exposure_refused":true, "protective_resolution":"USE_ORIGINAL_RETAINED_SWAP", "offer_id_hex":offer}),
    );
    let text = render_response(&command, &response).unwrap();
    assert!(text.contains("S09_HISTORY_INCOMPLETE"));
    assert!(text.contains("original requests, reservations and signing history"));
    assert!(text.contains("original retained swap protective-resolution"));
    response.swap.as_mut().unwrap()["offer_id_hex"] = "16".repeat(32).into();
    assert!(render_response(&command, &response).is_err());
    // A failed current read never reuses even a previously green-shaped DTO.
    response.swap = Some(serde_json::json!({"review": public_review()}));
    response.status = ResponseStatus::Unknown;
    let text = render_response(&command, &response).unwrap();
    assert!(text.contains("REVIEW UNAVAILABLE"));
    assert!(!text.contains("Signature: verified"));
    response.status = ResponseStatus::Observed;
    response.swap.as_mut().unwrap()["review"]["offer"] = serde_json::to_value([22; 32]).unwrap();
    assert!(render_response(&command, &response).is_err());
}

#[test]
fn s09_public_review_refuses_crossed_amount_context_and_signature() {
    use crate::runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand};
    let review = public_review();
    let key = SigningKey::from_bytes(&[31; 32]);
    let ad = Advertisement {
        format: AdvertisementFormat::V2,
        offer_id: review.offer,
        issuer: key.verifying_key().to_bytes(),
        context: review.context.clone(),
        native_asset: review.native_asset,
        external: review.external.clone(),
        issuer_role: review.issuer_role,
        native_atoms: u64::MAX,
        external_atoms: u128::MAX,
        expires_at: review.expires_at,
    };
    let signed = SignedAdvertisement::create(ad, &key, 1_700_000_000).unwrap();
    let command = |bytes: Vec<u8>| TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::Offer {
            operation: crate::swap_offer::Command::Preview {
                advertisement_b64: cec_api::encode(&bytes),
            },
        },
    };
    let request = command(signed.to_json().unwrap());
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.swap = Some(serde_json::json!({"review":review}));
    assert!(
        render_response(&request, &response)
            .unwrap()
            .contains("Signature: verified")
    );
    for field in ["native_atoms", "external_atoms"] {
        let mut crossed = response.clone();
        crossed.swap.as_mut().unwrap()["review"][field] = "1".into();
        assert!(render_response(&request, &crossed).is_err());
    }
    let mut crossed = response.clone();
    crossed.swap.as_mut().unwrap()["review"]["context"]["network"] =
        serde_json::to_value([99; 32]).unwrap();
    assert!(render_response(&request, &crossed).is_err());
    let mut forged: serde_json::Value = serde_json::from_slice(&signed.to_json().unwrap()).unwrap();
    forged["advertisement"]["native_atoms"] = "1".into();
    assert!(render_response(&command(serde_json::to_vec(&forged).unwrap()), &response).is_err());
}
