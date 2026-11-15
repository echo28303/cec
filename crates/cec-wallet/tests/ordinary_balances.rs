//! Normal production-library consumer. Constructed DTOs below establish DATA
//! codecs/refusals only; the separate owning fixture establishes actual money.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]

use cec_wallet::{
    native_amounts::Amount,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::{LifecycleEvent, NativeWallet},
    ordinary_balances::{
        DiscoveryCoverage, OrdinaryAssetBalance, OrdinaryBalanceCut, OrdinaryBalances,
        OrdinaryCoverage,
    },
    protected_setup::{Credential, ProtectedSetup, Protection},
    runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

type Id = [u8; 32];
const WALLET: Id = [1; 32];
const CUT: Id = [2; 32];
const A: Id = [21; 32];
const B: Id = [22; 32];

fn amount(value: u128) -> Amount {
    Amount::parse_canonical(&value.to_string()).unwrap()
}

pub(super) fn balances() -> OrdinaryBalances {
    OrdinaryBalances {
        restrictions: None,
        wallet_id: WALLET,
        cut: OrdinaryBalanceCut {
            cut_id: CUT,
            network: [3; 32],
            config: [4; 32],
            profile: [5; 32],
            genesis: [6; 32],
            verified_height: 12,
            private_scan_height: 12,
            private_generation: 7,
            public_scan_count: 13,
        },
        assets: vec![
            OrdinaryAssetBalance {
                asset: [0; 32],
                precision: Some(0),
                ordinary_held: amount(u128::from(u64::MAX) + 11),
                reserved_inputs: amount(u128::from(u64::MAX)),
                available_at_cut: amount(11),
            },
            OrdinaryAssetBalance {
                asset: [0xab; 32],
                precision: Some(9),
                ordinary_held: amount((1u128 << 53) + 9),
                reserved_inputs: amount(8),
                available_at_cut: amount((1u128 << 53) + 1),
            },
        ],
        coverage: OrdinaryCoverage {
            local_enumeration_complete: true,
            scan_coherent: true,
            enumerated_notes: 5,
            spent_notes: 1,
            retained_delivered: 4,
            retained_reconciled: 3,
            retained_completed: 4,
            discovery: DiscoveryCoverage::Unknown,
            restricted_included: false,
        },
    }
}

#[test]
fn public_balance_data_preserves_exact_totals_and_unknown_discovery() {
    let data = balances();
    assert!(data.valid());
    assert!(data.valid_for(&WALLET, &CUT));
    let wire = serde_json::to_value(&data).unwrap();
    assert_eq!(wire["assets"][0]["ordinary_held"], "18446744073709551626");
    assert_eq!(wire["assets"][0]["reserved_inputs"], "18446744073709551615");
    assert_eq!(wire["assets"][1]["available_at_cut"], "9007199254740993");
    assert_eq!(wire["cut"]["verified_height"], 12);
    assert_eq!(wire["coverage"]["discovery"], "unknown");
    assert_eq!(wire["coverage"]["restricted_included"], false);
    // Reconciliation is a revisitable cursor, not a completed-prefix count.
    assert_eq!(wire["coverage"]["retained_reconciled"], 3);
    assert_eq!(wire["coverage"]["retained_completed"], 4);
    let decoded: OrdinaryBalances = serde_json::from_value(wire.clone()).unwrap();
    assert!(decoded.valid_for(&WALLET, &CUT));
    assert_eq!(serde_json::to_value(decoded).unwrap(), wire);

    // No available precision is different from zero precision: raw atoms survive.
    let mut unavailable_format = balances();
    unavailable_format.assets[1].precision = None;
    assert!(unavailable_format.valid());
    let wire = serde_json::to_value(unavailable_format).unwrap();
    assert_eq!(wire["assets"][1]["precision"], Value::Null);
    assert_eq!(wire["assets"][1]["ordinary_held"], "9007199254741001");

    let mut maximum = balances();
    maximum.assets[0].ordinary_held = amount(u128::MAX);
    maximum.assets[0].reserved_inputs = amount(0);
    maximum.assets[0].available_at_cut = amount(u128::MAX);
    assert!(maximum.valid());
    assert_eq!(
        serde_json::to_value(maximum).unwrap()["assets"][0]["available_at_cut"],
        u128::MAX.to_string()
    );

    // Complete local emptiness has a named cut, with discovery still unknown.
    let mut empty = balances();
    empty.assets.clear();
    empty.coverage.enumerated_notes = 0;
    empty.coverage.spent_notes = 0;
    assert!(empty.valid_for(&WALLET, &CUT));
    assert_eq!(
        serde_json::to_value(empty).unwrap()["coverage"]["discovery"],
        "unknown"
    );

    let encoded = serde_json::to_string(&data).unwrap();
    for forbidden in [
        "nullifier",
        "witness",
        "opening",
        "private_key",
        "store_path",
        "grant",
        "financial_root",
        "whole_wallet_total",
        "trusted",
    ] {
        assert!(!encoded.contains(forbidden));
    }
}

#[test]
fn public_balance_data_refuses_bad_partition_binding_and_wire_amounts() {
    let data = balances();
    assert!(!data.valid_for(&[9; 32], &CUT));
    assert!(!data.valid_for(&WALLET, &[9; 32]));
    let mut wrong = balances();
    wrong.assets[0].ordinary_held = amount(10);
    assert!(!wrong.valid());
    let mut overflow = balances();
    overflow.assets[0].reserved_inputs = amount(u128::MAX);
    overflow.assets[0].available_at_cut = amount(1);
    assert!(!overflow.valid());
    let mut duplicate = balances();
    duplicate.assets.push(duplicate.assets[1].clone());
    assert!(!duplicate.valid());
    let mut unordered = balances();
    unordered.assets.reverse();
    assert!(!unordered.valid());
    let mut incomplete = balances();
    incomplete.coverage.local_enumeration_complete = false;
    assert!(!incomplete.valid());
    let mut incoherent = balances();
    incoherent.coverage.scan_coherent = false;
    assert!(!incoherent.valid());
    let mut restricted = balances();
    restricted.coverage.restricted_included = true;
    assert!(!restricted.valid());
    let mut bad_scan = balances();
    bad_scan.cut.private_scan_height -= 1;
    assert!(!bad_scan.valid());
    let mut bad_reconciled = balances();
    bad_reconciled.coverage.retained_reconciled = 5;
    assert!(!bad_reconciled.valid());
    let mut bad_completed = balances();
    bad_completed.coverage.retained_completed = 5;
    assert!(!bad_completed.valid());
    let mut unknown_cec_units = balances();
    unknown_cec_units.assets[0].precision = None;
    assert!(!unknown_cec_units.valid());

    let wire = serde_json::to_value(&data).unwrap();
    for field in ["ordinary_held", "reserved_inputs", "available_at_cut"] {
        for bad in [json!(1), json!(1.0), json!("01"), json!("-1"), Value::Null] {
            let mut altered = wire.clone();
            altered["assets"][0][field] = bad;
            assert!(serde_json::from_value::<OrdinaryBalances>(altered).is_err());
        }
    }
    let mut injected = wire;
    injected["trusted"] = json!(true);
    assert!(serde_json::from_value::<OrdinaryBalances>(injected).is_err());
}

#[test]
fn actual_runtime_balance_response_is_exclusive_data_without_action_authority() {
    let command = TypedRuntimeCommand::OrdinaryBalances;
    let wire = serde_json::to_value(&command).unwrap();
    assert_eq!(wire, json!({"command": "ordinary_balances"}));
    // The production command decoder retains raw lexemes; exercise its actual
    // JSON input boundary rather than Value's synthetic deserializer.
    assert!(matches!(
        serde_json::from_str::<TypedRuntimeCommand>(&serde_json::to_string(&wire).unwrap())
            .unwrap(),
        TypedRuntimeCommand::OrdinaryBalances
    ));
    assert!(
        serde_json::from_str::<TypedRuntimeCommand>(
            &serde_json::to_string(&json!({
                "command": "ordinary_balances", "trusted": true
            }))
            .unwrap()
        )
        .is_err()
    );

    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.ordinary_balances = Some(balances());
    assert!(response.valid_for(&command));
    assert!(!response.valid_for(&TypedRuntimeCommand::Status));
    assert!(!response.valid_for(&TypedRuntimeCommand::Resume));
    assert!(!response.valid_for(&TypedRuntimeCommand::CommandStatus {
        command_id: "11".repeat(16),
    }));
    let decoded: RuntimeResponse =
        serde_json::from_slice(&serde_json::to_vec(&response).unwrap()).unwrap();
    assert!(decoded.valid_for(&command));
    let mut mixed = response.clone();
    mixed.command_id = Some("11".repeat(16));
    assert!(!mixed.valid_for(&command));
    let mut foreign = response.clone();
    foreign.schema = "foreign-schema".into();
    assert!(!foreign.valid_for(&command));
    let mut error_with_value = response;
    error_with_value.error_code = Some(ResponseCode::ChainTrustGuarded);
    assert!(!error_with_value.valid_for(&command));

    let refused = RuntimeResponse::refused(ResponseCode::ChainTrustGuarded);
    assert!(refused.valid_for(&command));
    assert!(refused.ordinary_balances.is_none());
    assert!(!RuntimeResponse::new(ResponseStatus::Observed).valid_for(&command));
    let wire = serde_json::to_value(refused).unwrap();
    assert_eq!(wire["ordinary_balances"], Value::Null);
    assert_eq!(wire["error_code"], "CHAIN_TRUST_GUARDED");
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn scratch() -> Scratch {
    let parent = std::env::current_dir().unwrap().join(".local/w11-w15");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let nonce = cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap();
    let suffix: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let root = parent.join(format!(
        "s02-checks-external-{}-{suffix}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    Scratch(root)
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"S02 disposable local consumer custody",
    }
}
fn context(network: u8) -> AccountContext {
    AccountContext {
        network: [network; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    }
}

#[test]
fn normal_native_balance_factory_refuses_method_only_and_lifecycle_revokes() {
    let root = scratch();
    let custody_path = root.0.join("custody");
    let mut custody = ProtectedSetup::create(
        &custody_path,
        WALLET,
        Protection::Password {
            slot: [2; 16],
            password: b"S02 disposable local consumer custody",
        },
        [3; 32],
        [4; 32],
        "S02 isolated ordinary balance consumer",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [61; 32],
            version: 1,
            genesis: context(1).genesis,
            configuration: context(1).configuration,
            profile: context(1).profile,
        },
        context: context(1),
    };
    let route = AccountRoute::authenticate(&custody, &binding).unwrap();
    let configuration = NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: A,
                label: "S02 local A DATA".into(),
                context: context(1),
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: B,
                label: "S02 local B DATA".into(),
                context: context(11),
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: A },
    )
    .unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&custody_path, WALLET)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        network.cached_view().is_ok(),
        "independent unlocked metadata survives absent financial ownership"
    );
    // A real local allocation and root method session are not a financial owner.
    // No runtime, fake authenticated DTO, network service, or cache injection.
    assert!(
        network
            .ordinary_balance_cache(&wallet, &session, &route)
            .is_err()
    );
    network.enable_testnet([70; 32], true).unwrap();
    let old_a = network.token().unwrap();
    network.select([71; 32], B).unwrap();
    network.select([72; 32], A).unwrap();
    let mut published = false;
    assert!(network.publish(&old_a, || published = true).is_err());
    assert!(!published);
    let fresh_a = network.token().unwrap();
    assert!(network.publish(&fresh_a, || ()).is_ok());
    assert!(
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(network.publish(&fresh_a, || published = true).is_err());
    assert!(!published);
    assert!(network.cached_view().is_err());
    assert!(
        network
            .ordinary_balance_cache(&wallet, &session, &route)
            .is_err()
    );
    wallet.close().unwrap();
}
