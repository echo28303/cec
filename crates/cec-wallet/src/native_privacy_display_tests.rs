//! Checked monetary DATA through actual protected preference/session/native
//! cache boundaries. No owner collection, chain, provider or financial execution.
use super::*;
use crate::{
    native_network::{
        InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault,
    },
    native_session::NativeWallet,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::AccountContext,
    wallet_recovery_package::portable::random_package_id,
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

#[test]
fn protected_setting_owns_native_display_and_actual_lock_revokes_caches() {
    let parent = PathBuf::from(std::env::var_os("CEC_S11_ROOT").expect("CEC_S11_ROOT"));
    assert!(parent.is_absolute() && parent.ends_with(".local/w11-w15/s11"));
    assert_eq!(fs::canonicalize(&parent).unwrap(), parent);
    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let root = parent.join(format!(
        "display-{}",
        hex::encode(random_package_id().unwrap())
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let directory = root.join("custody");
    let vault = random_package_id().unwrap();
    let slot = [93; 16];
    let credential = || Credential::Password {
        slot,
        password: b"S11 disposable native display DATA",
    };
    let mut value = super::tests::view().snapshot.unwrap();
    value.issuer_advice =
        Some(crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner);
    // Use valid supply metadata in the actual native acceptance gate. The pure
    // DTO test separately uses hostile sentinel quantities to detect any leak.
    value.rows[0].facts = crate::assets::AssetFacts::Native {
        precision: 0,
        genesis_issued: cec_nam::amount::Atomic(cec_nam::supply::GENESIS_CEC).into(),
        future_issued: cec_nam::amount::Atomic(0).into(),
        burned: cec_nam::amount::Atomic(0).into(),
        outstanding: cec_nam::amount::Atomic(cec_nam::supply::GENESIS_CEC).into(),
        eligible_rewards: 0,
    };
    let issuer = ed25519_dalek::SigningKey::from_bytes(&[101; 32])
        .verifying_key()
        .to_bytes();
    if let crate::assets::AssetFacts::Token {
        issuer: original, ..
    } = &mut value.rows[1].facts
    {
        *original = issuer;
    }
    value.detail = Some(value.rows[1].clone());
    assert!(value.valid());
    let exact = value.clone();
    let context = AccountContext {
        network: value.balances.cut.network,
        configuration: value.balances.cut.config,
        profile: value.balances.cut.profile,
        genesis: value.balances.cut.genesis,
    };
    let configuration = || {
        NetworkConfiguration::new(
            vec![InstalledNetwork {
                id: [1; 32],
                label: "S11 offline display DATA".into(),
                context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            }],
            ReleaseDefault::Production { mainnet: [1; 32] },
        )
        .unwrap()
    };
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot,
            password: b"S11 disposable native display DATA",
        },
        random_package_id().unwrap(),
        random_package_id().unwrap(),
        "S11 local display component",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) =
        NativeWallet::open_methods(&directory, vault, credential()).unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(!network.hide_amounts().unwrap());
    let ordinary = crate::native_balances::privacy_display_data_cache(
        &wallet,
        &session,
        &network,
        value.balances.clone(),
    )
    .unwrap();
    let assets = crate::native_assets::privacy_display_data_cache(
        &wallet,
        &session,
        &network,
        value.clone(),
    )
    .unwrap();
    let ordinary_visible = ordinary.publish_display(&network, |v| v).unwrap();
    assert_eq!(
        ordinary_visible.assets.unwrap()[0].amounts.exact().unwrap(),
        &exact.balances.assets[0]
    );
    let assets_visible = assets.publish_display(&network, |v| v).unwrap();
    assert_eq!(
        assets_visible
            .snapshot
            .unwrap()
            .detail
            .unwrap()
            .ordinary
            .unwrap()
            .amounts
            .exact()
            .unwrap()
            .ordinary_held
            .to_string(),
        "123456789"
    );

    let operation = random_package_id().unwrap();
    network.set_hide_amounts(operation, true).unwrap();
    assert!(
        ordinary.cached_display(&network).is_err(),
        "privacy edit invalidates old publication token"
    );
    assert!(assets.publish_display(&network, |_| ()).is_err());
    drop(network);
    // Actual authenticated encrypted saved preference reader, under the same
    // installation. The goal's independent normal child covers process cold-open.
    let mut network =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(network.hide_amounts().unwrap());
    let saved = fs::read(directory.join("network-view-v1")).unwrap();
    assert!(
        !saved
            .windows(b"hide_amounts".len())
            .any(|w| w == b"hide_amounts")
    );
    network.set_hide_amounts(operation, true).unwrap();
    assert_eq!(
        fs::read(directory.join("network-view-v1")).unwrap(),
        saved,
        "exact replay must not rewrite preference"
    );
    let ordinary = crate::native_balances::privacy_display_data_cache(
        &wallet,
        &session,
        &network,
        value.balances.clone(),
    )
    .unwrap();
    let assets = crate::native_assets::privacy_display_data_cache(
        &wallet,
        &session,
        &network,
        value.clone(),
    )
    .unwrap();
    for display in [
        ordinary.cached_display(&network).unwrap(),
        ordinary.publish_display(&network, |v| v).unwrap(),
    ] {
        assert!(
            display
                .assets
                .as_ref()
                .unwrap()
                .iter()
                .all(|r| r.amounts.exact().is_none())
        );
        assert!(
            display
                .restrictions
                .as_ref()
                .unwrap()
                .values
                .exact()
                .is_none()
        );
        assert_eq!(display.cut.as_ref().unwrap(), &exact.balances.cut);
        assert_eq!(display.coverage.as_ref().unwrap(), &exact.balances.coverage);
        assert_eq!(display.freshness, BalanceFreshness::LastVerifiedAtCut);
        assert!(
            !serde_json::to_string(&display)
                .unwrap()
                .contains("18446744073709551616")
        );
    }
    for display in [
        assets.cached_display(&network).unwrap(),
        assets.publish_display(&network, |v| v).unwrap(),
    ] {
        let snapshot = display.snapshot.as_ref().unwrap();
        assert!(snapshot.rows.iter().all(|r| r.facts.exact().is_none()));
        assert!(
            snapshot
                .detail
                .as_ref()
                .unwrap()
                .ordinary
                .as_ref()
                .unwrap()
                .amounts
                .exact()
                .is_none()
        );
        assert!(
            !serde_json::to_string(&display)
                .unwrap()
                .contains("123456789")
        );
        assert!(!format!("{display:?}").contains("123456789"));
    }
    // The native typed observations are intact while ordinary display is hidden.
    assert_eq!(
        ordinary
            .cached_view(&network)
            .unwrap()
            .assets
            .as_ref()
            .unwrap(),
        &exact.balances.assets
    );
    assert_eq!(
        assets
            .cached_view(&network)
            .unwrap()
            .snapshot
            .as_ref()
            .unwrap(),
        &exact
    );
    // No display result is a review/approval. The normal financial entry point
    // still requires its real selected runtime owner, independently of privacy.
    let exact_command = crate::pndr_api::Command::Quote {
        legs: vec![
            crate::pndr_api::PaymentLeg {
                root_hex: hex::encode([94; 32]),
                asset_hex: hex::encode([0; 32]),
                amount: 123456789,
            },
            crate::pndr_api::PaymentLeg {
                root_hex: hex::encode([95; 32]),
                asset_hex: hex::encode([81; 32]),
                amount: 987654321,
            },
        ],
        memo: String::new(),
        request_id: None,
        fee: 975319753,
    };
    assert!(exact_command.valid());
    let exact_bytes = serde_json::to_string(&exact_command).unwrap();
    for exact_field in [
        "123456789",
        "987654321",
        "975319753",
        &hex::encode([94; 32]),
        &hex::encode([95; 32]),
        &hex::encode([81; 32]),
    ] {
        assert!(exact_bytes.contains(exact_field));
    }
    assert!(
        wallet
            .preview_command(
                &session,
                &crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: exact_command
                }
            )
            .is_err()
    );
    wallet.lock().unwrap();
    assert!(ordinary.privacy_display_data_cleared() && assets.privacy_display_data_cleared());
    assert!(ordinary.cached_display(&network).is_err());
    assert!(ordinary.publish_display(&network, |_| ()).is_err());
    assert!(assets.cached_display(&network).is_err());
    assert!(assets.publish_display(&network, |_| ()).is_err());
    assert!(ordinary.cached_view(&network).is_err() && assets.cached_view(&network).is_err());
    assert!(
        ordinary
            .privacy_display_late_data(&network, value.balances.clone())
            .is_err()
    );
    assert!(assets.privacy_display_late_data(&network, value).is_err());
    assert!(ordinary.privacy_display_data_cleared() && assets.privacy_display_data_cleared());
    wallet.close().unwrap();
}
