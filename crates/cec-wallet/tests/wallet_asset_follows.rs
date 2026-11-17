//! Production-library protected local preferences. Only method sessions and
//! unapproved local drafts are used; no worker or financial actor is started.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_network::{
        AccountRoute, DraftFields, DraftRow, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault,
    },
    native_session::NativeWallet,
    pndr_api::PaymentLeg,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::Command,
};
type Id = [u8; 32];
const SLOT: [u8; 16] = [84; 16];
const PASSWORD: &[u8] = b"S04 fresh protected local preference fixture";
fn current() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn random() -> Id {
    random_package_id().unwrap()
}
fn binding(tag: u8) -> AccountBinding {
    let context = AccountContext {
        network: [tag; 32],
        configuration: [tag + 1; 32],
        profile: [tag + 2; 32],
        genesis: [tag + 3; 32],
    };
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [tag + 4; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    }
}
fn configuration() -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: [1; 32],
                label: "S04 A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "S04 B".into(),
                context: binding(20).context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: [1; 32] },
    )
    .unwrap()
}
fn draft(text: &str) -> DraftFields {
    DraftFields {
        rows: vec![DraftRow {
            input: b"S04 unapproved draft bytes".to_vec(),
            payment: PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "22".repeat(32),
                amount: 7,
            },
        }],
        memo: text.into(),
        private_note: String::new(),
        request_id: Some("S04 local draft".into()),
        fee: 1,
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let base = PathBuf::from(
            std::env::var_os("CEC_S04_PREFERENCE_ROOT")
                .expect("CEC_S04_PREFERENCE_ROOT must select the private source S04 root"),
        );
        assert!(base.is_absolute() && base.ends_with(".local/w11-w15/s04"));
        assert_eq!(fs::canonicalize(&base).unwrap(), base);
        let metadata = fs::symlink_metadata(&base).unwrap();
        assert!(metadata.is_dir() && metadata.permissions().mode() & 0o777 == 0o700);
        let root = base.join(format!(
            "asset-follows-{}-{}",
            std::process::id(),
            random()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}
// Retain this saved encrypted preference and its private prospective record.
// No process or live authority is retained by the fixture.
#[derive(Serialize, Deserialize)]
struct Cold {
    vault: Id,
}

#[test]
fn protected_asset_follows_retry_stale_writer_and_cold_reauthentication() {
    let root = Root::new();
    let directory = root.0.join("custody");
    let vault = random();
    // Consume this exact metadata-only case before protected key creation.
    use std::{
        io::Write,
        os::unix::fs::OpenOptionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    let selected_hash = std::env::var("CEC_S04_PREFERENCE_TEST_SHA256")
        .expect("compiler-selected preference test hash");
    assert!(selected_hash.len() == 64 && selected_hash.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut receipt = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.0.join("prospective-execution.json"))
        .unwrap();
    receipt.write_all(&serde_json::to_vec_pretty(&serde_json::json!({
        "scope":"fresh installation-local protected preference; no financial owner/worker",
        "root":root.0,"custody":directory,"vault":vault,
        "test":std::env::current_exe().unwrap(),"test_sha256":selected_hash,
        "original_deadline_unix":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+120,
        "test_seconds":120,"kill_reap_grace_seconds":10,
        "contexts":([10,20].map(|tag| { let c=binding(tag).context; serde_json::json!({"network":c.network,"configuration":c.configuration,"profile":c.profile,"genesis":c.genesis}) })),
        "worker":null,"signed_headers":0,"genesis_owner_proofs":0,"transaction_proofs":0
    })).unwrap()).unwrap();
    receipt.sync_all().unwrap();
    drop(receipt);
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S04 local follows",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let mut stale = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account_a = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let account_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    assert!(network.followed_assets().is_err());
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    stale.attach_native(&wallet, &session).unwrap();
    assert!(network.followed_assets().unwrap().is_empty());
    let stale_token = stale.token().unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account_a,
            [31; 32],
            None,
            [32; 32],
            draft("A draft preserved"),
        )
        .unwrap();
    let operation = random();
    let before = network.token().unwrap();
    // Unknown IDs are deliberate unresolved local preferences. No registry
    // assertion or authenticated zero balance is manufactured here.
    network
        .set_asset_follow(&before, operation, [70; 32], true)
        .unwrap();
    assert!(network.cached_followed_assets(&before).is_err());
    let selected = directory.join("network-view-v1");
    let saved = fs::read(&selected).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&saved).is_err());
    network
        .set_asset_follow(&network.token().unwrap(), operation, [70; 32], true)
        .unwrap();
    assert_eq!(fs::read(&selected).unwrap(), saved);
    assert!(stale.followed_assets().is_err());
    assert!(
        stale
            .set_asset_follow(&stale_token, random(), [71; 32], true)
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), saved);
    drop(stale);
    let mut almost_same = [70; 32];
    almost_same[31] = 71;
    network
        .set_asset_follow(&network.token().unwrap(), random(), almost_same, true)
        .unwrap();
    network
        .set_asset_follow(&network.token().unwrap(), random(), [0; 32], true)
        .unwrap();
    assert_eq!(
        network.followed_assets().unwrap(),
        vec![[0; 32], [70; 32], almost_same]
    );
    let remove = random();
    network
        .set_asset_follow(&network.token().unwrap(), remove, [70; 32], false)
        .unwrap();
    let saved = fs::read(&selected).unwrap();
    network
        .set_asset_follow(&network.token().unwrap(), remove, [70; 32], false)
        .unwrap();
    assert_eq!(fs::read(&selected).unwrap(), saved);
    assert_eq!(
        network.followed_assets().unwrap(),
        vec![[0; 32], almost_same]
    );
    assert_eq!(
        network
            .draft(&network.token().unwrap(), &account_a, [31; 32])
            .unwrap()
            .fields
            .rows
            .len(),
        1
    );
    network.enable_testnet(random(), true).unwrap();
    network.select(random(), [2; 32]).unwrap();
    assert!(network.followed_assets().unwrap().is_empty());
    network
        .edit_draft(
            &network.token().unwrap(),
            &account_b,
            [41; 32],
            None,
            [42; 32],
            draft("B draft preserved"),
        )
        .unwrap();
    network
        .set_asset_follow(&network.token().unwrap(), random(), [70; 32], true)
        .unwrap();
    network.select(random(), [1; 32]).unwrap();
    assert_eq!(
        network.followed_assets().unwrap(),
        vec![[0; 32], almost_same]
    );
    assert_eq!(
        network
            .draft(&network.token().unwrap(), &account_a, [31; 32])
            .unwrap()
            .fields
            .memo,
        "A draft preserved"
    );
    network.select(random(), [2; 32]).unwrap();
    let token = network.token().unwrap();
    assert_eq!(
        network.cached_followed_assets(&token).unwrap(),
        vec![[70; 32]]
    );
    // Reusing the A original in B conflicts on the full context, even with the
    // same asset and requested state. The saved selection/drafts stay intact.
    let saved = fs::read(&selected).unwrap();
    assert!(
        network
            .set_asset_follow(&token, operation, [70; 32], true)
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), saved);
    wallet.lock().unwrap();
    assert!(network.followed_assets().is_err());
    assert!(network.cached_followed_assets(&token).is_err());
    drop(network);
    drop(wallet);
    drop(account_a);
    drop(account_b);
    fs::write(
        root.0.join("cold.json"),
        serde_json::to_vec(&Cold { vault }).unwrap(),
    )
    .unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("asset_follows_cold_child")
        .arg("--nocapture")
        .env("CEC_S04_FOLLOWS_COLD", &root.0)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "cold child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("S04_FOLLOWS_COLD PASS"));
    assert_eq!(fs::read(&selected).unwrap(), saved);
}

#[test]
fn asset_follows_cold_child() {
    let Some(root) = std::env::var_os("CEC_S04_FOLLOWS_COLD") else {
        return;
    };
    let root = PathBuf::from(root);
    let cold: Cold = serde_json::from_slice(&fs::read(root.join("cold.json")).unwrap()).unwrap();
    let directory = root.join("custody");
    let mut network =
        NativeNetwork::open_saved(&directory, cold.vault, current(), configuration(), None)
            .unwrap();
    assert!(network.followed_assets().is_err());
    let custody = ProtectedSetup::open(&directory, cold.vault, current()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, cold.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert_eq!(network.cached_view().unwrap().selected, [2; 32]);
    assert_eq!(network.followed_assets().unwrap(), vec![[70; 32]]);
    let draft = network
        .draft(&network.token().unwrap(), &account, [41; 32])
        .unwrap();
    assert_eq!(draft.revision, [42; 32]);
    assert_eq!(draft.fields.memo, "B draft preserved");
    assert_eq!(draft.fields.rows.len(), 1);
    wallet.lock().unwrap();
    println!("S04_FOLLOWS_COLD PASS");
}
