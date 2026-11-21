//! Normal production consumer: bounded Activity association and codec contract.
#![cfg(feature = "pndr-local-network-candidate")]
use cec_wallet::{
    WalletAdmissionPolicy,
    asset_actions::{IssuerActionAdvice, IssuerUnsupportedReason, issuer_management_advice},
    asset_activity::{
        AssetActivityAssociation as Association, AssetActivityCoverage, AssetActivityError,
        AssetActivityPage, AssetActivityProvenance, filter_asset_activity,
    },
    pndr_api::{
        ActivityDirection, ActivityItem, Command, DeliveryState, FinancialState, Freshness,
        InitialProtection, PaymentLeg, ProtectionState, Response, SenderIdentity, SupplyRequest,
        project_display,
    },
};

fn leg(asset: u8, amount: u64) -> PaymentLeg {
    PaymentLeg {
        root_hex: "11".repeat(32),
        asset_hex: format!("{asset:02x}").repeat(32),
        amount,
    }
}
fn outgoing() -> ActivityItem {
    let financial = FinancialState::IntentRetained;
    let initial_protection = InitialProtection::NotEstablished;
    ActivityItem {
        original_request_sha256_hex: None,
        activity_id: format!("outgoing:{}", "12".repeat(16)),
        direction: ActivityDirection::Outgoing,
        command_id: Some("12".repeat(16)),
        sender_identity: SenderIdentity::Unverified,
        transaction_id_hex: None,
        legs: vec![leg(0xaa, u64::MAX), leg(0xbb, 9)],
        supply: None,
        contribution: None,
        reserve_only: false,
        fee: Some(7),
        request_id: None,
        financial,
        delivery: DeliveryState::NotDispatched,
        protection: ProtectionState::NotEstablished,
        initial_protection,
        display: project_display(financial, initial_protection),
        freshness: Freshness::Current,
        verified_height: 5,
    }
}
fn command() -> Command {
    Command::Activity {
        after: None,
        limit: 4,
    }
}

#[test]
fn bounded_activity_preserves_multiasset_identity_and_unknown_incoming_fee() {
    let sent = outgoing();
    let mut received = outgoing();
    received.activity_id = format!("incoming:{}", "34".repeat(32));
    received.direction = ActivityDirection::Incoming;
    received.command_id = None;
    received.transaction_id_hex = Some("56".repeat(32));
    received.legs = vec![leg(0xaa, 17)];
    received.fee = None;
    received.financial = FinancialState::Available;
    received.display = project_display(received.financial, received.initial_protection);
    let next = Some(format!("outgoing:{}", "78".repeat(16)));
    let source = Response::Activity {
        items: vec![sent.clone(), received.clone()],
        next_after: next.clone(),
    };
    assert!(source.valid_for(&command()));
    // Exercise the maintained production response codec, including exact atoms.
    let wire = serde_json::to_value(&source).unwrap();
    assert_eq!(wire["items"][0]["legs"][0]["amount"], u64::MAX.to_string());
    assert!(wire["items"][1]["fee"].is_null());
    let decoded = serde_json::from_value(wire).unwrap();
    let page = filter_asset_activity([0xaa; 32], &command(), decoded).unwrap();
    assert_eq!(page.scanned_items, 2);
    assert_eq!(page.next_after, next);
    assert_eq!(page.coverage, AssetActivityCoverage::BoundedScannedPage);
    assert_eq!(
        page.provenance,
        AssetActivityProvenance::SeparateOwnerActivityAcquisition
    );
    assert_eq!(page.items.len(), 2);
    assert!(page.items[0].original == sent);
    assert!(page.items[1].original == received);
    assert_eq!(page.items[0].associations, vec![Association::PaymentLeg]);
    let roundtrip: AssetActivityPage =
        serde_json::from_value(serde_json::to_value(&page).unwrap()).unwrap();
    assert!(page == roundtrip);
    let cec = filter_asset_activity([0; 32], &command(), source).unwrap();
    assert_eq!(cec.items.len(), 1);
    assert_eq!(cec.items[0].associations, vec![Association::OutgoingCecFee]);
    assert_eq!(cec.items[0].original.legs[0].asset_hex, "aa".repeat(32));
}

#[test]
fn empty_filtered_page_keeps_original_cursor_and_bounds_refuse() {
    let after = Some(format!("incoming:{}", "45".repeat(32)));
    let next = Some(format!("outgoing:{}", "78".repeat(16)));
    let command = Command::Activity {
        after: after.clone(),
        limit: 1,
    };
    let source = Response::Activity {
        items: vec![outgoing()],
        next_after: next.clone(),
    };
    let page = filter_asset_activity([0xcc; 32], &command, source.clone()).unwrap();
    assert!(page.items.is_empty());
    assert_eq!(page.scanned_items, 1);
    assert_eq!(page.after, after);
    assert_eq!(page.next_after, next);
    assert_eq!(page.limit, 1);
    assert_eq!(page.coverage, AssetActivityCoverage::BoundedScannedPage);
    let invalid = Command::Activity {
        after: None,
        limit: 0,
    };
    assert!(matches!(
        filter_asset_activity([0; 32], &invalid, source.clone()),
        Err(AssetActivityError::InvalidCommand)
    ));
    let too_many = Response::Activity {
        items: vec![outgoing(), outgoing()],
        next_after: None,
    };
    assert!(matches!(
        filter_asset_activity([0; 32], &command, too_many),
        Err(AssetActivityError::InvalidResponse)
    ));
    let mut malformed = outgoing();
    malformed.fee = None;
    assert!(matches!(
        filter_asset_activity(
            [0xaa; 32],
            &command,
            Response::Activity {
                items: vec![malformed],
                next_after: None
            }
        ),
        Err(AssetActivityError::InvalidResponse)
    ));
    assert!(matches!(
        filter_asset_activity(
            [0; 32],
            &Command::Query {
                command_id: "12".repeat(16)
            },
            source
        ),
        Err(AssetActivityError::InvalidCommand)
    ));
}

#[test]
fn supply_association_uses_full_asset_reference_without_fabricating_payment_legs() {
    let mut item = outgoing();
    item.supply = Some(SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "aa".repeat(32),
        amount: u128::MAX,
        fee: 7,
    });
    item.legs.clear();
    let source = Response::Activity {
        items: vec![item.clone()],
        next_after: None,
    };
    assert!(source.valid());
    let page = filter_asset_activity([0xaa; 32], &command(), source.clone()).unwrap();
    assert_eq!(
        page.items[0].associations,
        vec![Association::SupplyOperation]
    );
    assert!(page.items[0].original == item);
    assert_eq!(
        serde_json::to_value(&page).unwrap()["items"][0]["original"]["supply"]["amount"],
        u128::MAX.to_string()
    );
    assert!(
        filter_asset_activity([0xab; 32], &command(), source)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn issuer_host_hook_requires_exact_request_and_review_advice_is_only_data() {
    assert_eq!(
        issuer_management_advice([0; 32]),
        IssuerActionAdvice::NotApplicableToCec
    );
    assert_eq!(
        issuer_management_advice([0xaa; 32]),
        IssuerActionAdvice::RequiresExactRequest
    );
    // These are display states, never an approval or retained signing grant.
    for advice in [
        IssuerActionAdvice::RequiresExactRequest,
        IssuerActionAdvice::CanOpenExistingReview,
        IssuerActionAdvice::RequiresIssuerKey,
        IssuerActionAdvice::RequiresCurrentProtectedOwner,
        IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::AdmissionAuthorityIsSeparate,
        },
        IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::ProfileOrExactRequestNotAdmitted,
        },
    ] {
        let encoded = serde_json::to_value(advice).unwrap();
        assert!(encoded.get("authorized").is_none());
        assert_eq!(
            serde_json::from_value::<IssuerActionAdvice>(encoded).unwrap(),
            advice
        );
    }
    assert_eq!(
        serde_json::to_value(IssuerActionAdvice::CanOpenExistingReview).unwrap(),
        serde_json::json!({ "state": "can_open_existing_review" })
    );
    // Normal consumer grammar checks are separate from the owning component's
    // genuine issuer-key/profile/nonce inspection.
    let invalid_amount = SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "aa".repeat(32),
        amount: 0,
        fee: 0,
    };
    assert!(!invalid_amount.valid());
    let invalid_asset = SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "00".repeat(32),
        amount: 1,
        fee: 0,
    };
    assert!(!invalid_asset.valid());
    let invalid_key = SupplyRequest::Rotate {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "aa".repeat(32),
        new_issuer_hex: "wrong key".into(),
        fee: 0,
    };
    assert!(!invalid_key.valid());
    let invalid_policy = SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::ThroughHeight(0),
        asset_hex: "aa".repeat(32),
        amount: 1,
        fee: 0,
    };
    assert!(!invalid_policy.valid());
}

#[test]
fn public_asset_activity_transport_keeps_empty_filtered_cursor_without_financial_records() {
    use cec_wallet::{
        runtime_client::RuntimeClient,
        runtime_ipc::{
            ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer,
            bounded_actor_channels,
        },
        wallet_recovery_package::portable::random_package_id,
    };
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        time::Duration,
    };
    let base = PathBuf::from(
        std::env::var_os("CEC_S04_PREFERENCE_ROOT")
            .expect("CEC_S04_PREFERENCE_ROOT must select the private source S04 root"),
    );
    assert!(base.is_absolute());
    assert_eq!(base.canonicalize().unwrap(), base);
    assert_eq!(
        fs::metadata(&base).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // Short unique leaves keep the actual Unix socket and control path bounded.
    let nonce = random_package_id().unwrap();
    let suffix: String = nonce[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let root = base.join(format!("a{suffix}"));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let state = root.join("c");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let socket = root.join("s");
    let (channels, inbox) = bounded_actor_channels();
    let server = UnixServer::bind(&socket, channels).unwrap();
    let client = RuntimeClient::open(&socket, &state).unwrap();
    let files = || {
        let mut files: Vec<_> = fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        files
    };
    let before = files();
    let after = Some(format!("incoming:{}", "45".repeat(32)));
    let next = Some(format!("outgoing:{}", "78".repeat(16)));
    let expected_after = after.clone();
    let expected_next = next.clone();
    // This peer supplies production response DATA only. It supplies no current
    // chain trust, native custody, signer, financial actor or capability.
    let peer = std::thread::spawn(move || {
        let request = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(request.authorization.is_none());
        assert!(matches!(
            &request.command,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Activity { after, limit: 1 }
            } if *after == expected_after
        ));
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(Response::Activity {
            items: vec![outgoing()],
            next_after: expected_next,
        });
        assert!(response.valid_for(&request.command));
        request.reply.send(response).unwrap();
        inbox
    });
    let page = client.asset_activity([0xcc; 32], after.clone(), 1).unwrap();
    let inbox = peer.join().unwrap();
    assert!(page.items.is_empty());
    assert_eq!(page.scanned_items, 1);
    assert_eq!(page.after, after);
    assert_eq!(page.next_after, next);
    assert_eq!(page.limit, 1);
    assert_eq!(page.coverage, AssetActivityCoverage::BoundedScannedPage);
    assert_eq!(
        page.provenance,
        AssetActivityProvenance::SeparateOwnerActivityAcquisition
    );
    assert!(client.asset_activity([0xcc; 32], None, 0).is_err());
    assert!(inbox.normal.try_recv().is_err());
    assert!(inbox.control.try_recv().is_err());
    assert!(inbox.emergency.try_recv().is_err());
    let after_files = files();
    assert_eq!(
        after_files, before,
        "activity retained private financial state"
    );
    for file in after_files {
        let file = file.to_str().unwrap();
        assert!(!file.ends_with(".request") && !file.ends_with(".receipt"));
    }
    drop(client);
    drop(server);
    fs::remove_dir_all(root).unwrap();
}
