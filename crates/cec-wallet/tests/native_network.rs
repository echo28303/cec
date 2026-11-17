//! S11 ordinary-library caller. Fresh local encrypted custody and real contact
//! signatures only: no daemon, chain, financial quote/Confirm or money dispatch.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]

use cec_crypto::{
    pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer, PaymentRequestBody},
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_network::{
        AccountRoute, DraftFields, DraftRow, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault,
    },
    native_network_input::{RowObservation, SignedInput},
    native_session::NativeWallet,
    pndr_api::PaymentLeg,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::Duration,
};
use zeroize::Zeroizing;

type Id = [u8; 32];
const A: Id = [21; 32];
const B: Id = [22; 32];
const A_VAULT: Id = [41; 32];
const B_VAULT: Id = [42; 32];
const A_DRAFT: Id = [51; 32];
const B_DRAFT: Id = [52; 32];
const NOW: u64 = 150;
const PASSWORD: &[u8] = b"S11 fresh private local custody";
const A_CANARY: &str = "S11_PRIVATE_A_DRAFT_CANARY";
const B_CANARY: &str = "S11_PRIVATE_B_DRAFT_CANARY";

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn scratch() -> Scratch {
    let path = std::env::temp_dir().join(format!(
        "cec-s11-native-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap())
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    Scratch(path)
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: PASSWORD,
    }
}
fn context(network: u8, genesis: u8) -> AccountContext {
    AccountContext {
        network: [network; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [genesis; 32],
    }
}
fn delivery(context: AccountContext) -> Context {
    Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap()
}
fn installed() -> Vec<InstalledNetwork> {
    vec![
        InstalledNetwork {
            id: A,
            label: "development A DATA".into(),
            context: context(1, 4),
            kind: NetworkKind::Mainnet,
            enabled: true,
            release_qualified: true,
        },
        InstalledNetwork {
            id: B,
            label: "development B DATA".into(),
            context: context(11, 14),
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        },
    ]
}
fn config() -> NetworkConfiguration {
    NetworkConfiguration::new(installed(), ReleaseDefault::Production { mainnet: A }).unwrap()
}
fn binding(id: Id, context: AccountContext) -> AccountBinding {
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: id,
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    }
}
fn create(path: &Path, vault: Id, allocation: Id, namespace: Id) -> ProtectedSetup {
    let mut custody = ProtectedSetup::create(
        path,
        vault,
        Protection::Password {
            slot: [2; 16],
            password: PASSWORD,
        },
        allocation,
        namespace,
        "S11 isolated local account",
    )
    .unwrap();
    let receipt = custody.allocate_initial_catalog(credential()).unwrap();
    assert_eq!(receipt.path.network_namespace, namespace);
    custody
}
fn receiving<'a>(bytes: &'a [u8], issuer: &ContactIssuer, context: &'a Context) -> SignedInput<'a> {
    SignedInput::Receiving {
        bytes,
        intended_contact: issuer.public_key(),
        expected_delivery: context,
    }
}
fn signed_contact(issuer: &ContactIssuer, context: &Context) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(b"PNDRS08B\x02".to_vec());
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for value in [
        context.network(),
        context.config(),
        context.profile(),
        context.genesis(),
    ] {
        body.extend(value);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(100u64.to_be_bytes());
    body.extend(200u64.to_be_bytes());
    body.push(4);
    body.extend(cec_wallet::nam_owner_from_seed(&[7; 32]).unwrap());
    body.extend(1u64.to_be_bytes());
    // Authenticated public codec fields, matching the existing offline contact
    // controls. This does not establish a live X-Wing enrollment or sealing.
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
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    body
}
fn leg(issuer: &ContactIssuer, amount: u64) -> PaymentLeg {
    PaymentLeg {
        root_hex: hex::encode(issuer.public_key().contact_exchange_bytes()),
        asset_hex: hex::encode(cec_nam::note::NATIVE),
        amount,
    }
}
fn row(bytes: &[u8], issuer: &ContactIssuer, amount: u64) -> DraftRow {
    DraftRow {
        input: bytes.to_vec(),
        payment: leg(issuer, amount),
    }
}
fn fields(rows: Vec<DraftRow>, memo: &str) -> DraftFields {
    DraftFields {
        rows,
        memo: memo.into(),
        private_note: String::new(),
        request_id: None,
        fee: 0,
    }
}
fn save(path: &Path, value: &impl Serialize) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    file.sync_all().unwrap();
}
fn retained_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut result = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"network-view-v1")
        {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            result.extend(retained_files(&entry.path()));
        } else {
            result.push((entry.path(), fs::read(entry.path()).unwrap()));
        }
    }
    result
}
#[derive(Serialize, Deserialize)]
struct ColdFixture {
    a: DraftFields,
    b: DraftFields,
    a_revision: Id,
    b_revision: Id,
}

#[test]
fn cold_network_view_reopen() {
    let Some(root) = std::env::var_os("CEC_S11_COLD_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let expected: ColdFixture =
        serde_json::from_slice(&fs::read(root.join("cold.json")).unwrap()).unwrap();
    assert!(
        ProtectedSetup::open(
            &root.join("a"),
            A_VAULT,
            Credential::Password {
                slot: [2; 16],
                password: b"wrong"
            }
        )
        .is_err()
    );
    let mut a = ProtectedSetup::open(&root.join("a"), A_VAULT, credential()).unwrap();
    let mut network = NativeNetwork::open(&mut a, credential(), config()).unwrap();
    let ar = AccountRoute::authenticate(&a, &binding([61; 32], context(1, 4))).unwrap();
    let b = ProtectedSetup::open(&root.join("b"), B_VAULT, credential()).unwrap();
    let br = AccountRoute::authenticate(&b, &binding([62; 32], context(11, 14))).unwrap();
    drop(a);
    drop(b);
    let (mut wallet, session) = NativeWallet::begin_open(&root.join("a"), A_VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert_eq!(network.cached_view().unwrap().selected, B);
    let b = network
        .draft(&network.token().unwrap(), &br, B_DRAFT)
        .unwrap();
    assert_eq!(b.revision, expected.b_revision);
    assert!(b.fields == expected.b);
    network.select([91; 32], A).unwrap();
    let a = network
        .draft(&network.token().unwrap(), &ar, A_DRAFT)
        .unwrap();
    assert_eq!(a.revision, expected.a_revision);
    assert_eq!(a.parent, Some([71; 32]));
    assert!(a.fields == expected.a);
    // Reopening restores only local DATA. Its new native session has no prior
    // screen token/approval, and a genuine Lock makes publication unavailable.
    let token = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(network.publish(&token, || "must not publish").is_err());
    println!("S11_COLD PASS fresh_auth=2 exact_drafts=2 restored_grants=0 financial_dispatch=0");
}

#[test]
fn ordinary_network_selection_drafts_signed_inputs_and_cold_reopen() {
    let root = scratch();
    let a_path = root.0.join("a");
    let b_path = root.0.join("b");
    let opaque = b"S11_OPAQUE_FUTURE_PURPOSE_RETAINED_CANARY";
    let opaque_path = root.0.join("opaque-retained");
    let mut opaque_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&opaque_path)
        .unwrap();
    opaque_file.write_all(opaque).unwrap();
    drop(opaque_file);
    for name in ["retained-recovery-data", "retained-setup-context"] {
        save(
            &root.0.join(name),
            &"opaque original DATA; no recovery or setup dispatch",
        );
    }
    let unrelated_canaries = retained_files(&root.0);
    let mut duplicate = installed();
    duplicate.push(duplicate[0].clone());
    assert!(
        NetworkConfiguration::new(duplicate, ReleaseDefault::Production { mainnet: A }).is_err()
    );
    let mut unqualified = installed();
    unqualified[0].release_qualified = false;
    assert!(
        NetworkConfiguration::new(unqualified, ReleaseDefault::Production { mainnet: A }).is_err()
    );
    let mut a = create(&a_path, A_VAULT, [31; 32], [81; 32]);
    let mut b = create(&b_path, B_VAULT, [32; 32], [82; 32]);
    let mut network = NativeNetwork::open(&mut a, credential(), config()).unwrap();
    // The separate first-unselected public-testnet installation defaults to B.
    let public =
        NetworkConfiguration::new(installed(), ReleaseDefault::PublicTestnet { testnet: B })
            .unwrap();
    let mut b_network = NativeNetwork::open(&mut b, credential(), public).unwrap();
    let ar = AccountRoute::authenticate(&a, &binding([61; 32], context(1, 4))).unwrap();
    let br = AccountRoute::authenticate(&b, &binding([62; 32], context(11, 14))).unwrap();
    drop(a);
    drop(b);
    let (mut wallet, session) = NativeWallet::begin_open(&a_path, A_VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let (mut b_wallet, b_session) = NativeWallet::begin_open(&b_path, B_VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    b_network.attach_native(&b_wallet, &b_session).unwrap();
    let original_custody = retained_files(&a_path);
    assert_eq!(b_network.cached_view().unwrap().selected, B);
    assert!(b_network.cached_view().unwrap().testnet_enabled);
    drop(b_network);
    let view = network.cached_view().unwrap();
    assert_eq!(view.selected, A);
    assert!(view.available && !view.testnet_enabled);
    assert_eq!(view.choices.len(), 1);
    assert!(network.select([90; 32], B).is_err());
    network.enable_testnet([63; 32], true).unwrap();
    assert_eq!(network.cached_view().unwrap().choices.len(), 2);

    let ac = delivery(context(1, 4));
    let bc = delivery(context(11, 14));
    let ai = ContactIssuer::generate().unwrap();
    let a2i = ContactIssuer::generate().unwrap();
    let bi = ContactIssuer::generate().unwrap();
    let ab = signed_contact(&ai, &ac);
    let a2b = signed_contact(&a2i, &ac);
    let bb = signed_contact(&bi, &bc);
    let mixed = fields(vec![row(&ab, &ai, 7), row(&bb, &bi, 8)], A_CANARY);
    network
        .edit_draft(
            &network.token().unwrap(),
            &ar,
            A_DRAFT,
            None,
            [71; 32],
            mixed.clone(),
        )
        .unwrap();
    let mixed_inputs = [receiving(&ab, &ai, &ac), receiving(&bb, &bi, &bc)];
    let token = network.token().unwrap();
    let observed = network.inspect_inputs(&token, &mixed_inputs, NOW).unwrap();
    let mixed_ciphertext = fs::read(a_path.join("network-view-v1")).unwrap();
    assert_eq!(
        observed.rows(),
        &[
            RowObservation::ValidForSelected,
            RowObservation::RecognizedOtherContext { route_id: B }
        ]
    );
    assert_eq!(network.cached_view().unwrap().selected, A);
    assert!(
        network
            .prepare_batch(
                &token,
                &ar,
                A_DRAFT,
                [71; 32],
                &mixed_inputs,
                NOW,
                &wallet,
                &session
            )
            .is_err()
    );
    assert!(network.draft(&token, &ar, A_DRAFT).unwrap().fields == mixed);
    assert_eq!(
        fs::read(a_path.join("network-view-v1")).unwrap(),
        mixed_ciphertext
    );
    // An explicit revision replaces only the offending row and checks all rows.
    let corrected = fields(vec![row(&ab, &ai, 7), row(&a2b, &a2i, 8)], A_CANARY);
    network
        .edit_draft(
            &token,
            &ar,
            A_DRAFT,
            Some([71; 32]),
            [72; 32],
            corrected.clone(),
        )
        .unwrap();
    let all_a = [receiving(&ab, &ai, &ac), receiving(&a2b, &a2i, &ac)];
    let token = network.token().unwrap();
    assert!(
        network
            .prepare_batch(
                &token, &ar, A_DRAFT, [71; 32], &all_a, NOW, &wallet, &session
            )
            .is_err()
    );
    let prepared = network
        .prepare_batch(
            &token, &ar, A_DRAFT, [72; 32], &all_a, NOW, &wallet, &session,
        )
        .unwrap();
    let approval = wallet
        .approve(&session, prepared.authorization_preview())
        .unwrap();
    let checked = network
        .approve_batch(prepared, &ar, &all_a, NOW, &approval)
        .unwrap();
    assert!(checked.quote_request().valid());
    // Exact original bytes are joined to the draft; unrelated signed rows fail.
    assert!(
        network
            .prepare_batch(
                &token,
                &ar,
                A_DRAFT,
                [72; 32],
                &mixed_inputs,
                NOW,
                &wallet,
                &session
            )
            .is_err()
    );

    // Real delayed work is held on a channel while both switches execute.
    let old_token = network.token().unwrap();
    let pending_a = network
        .prepare_batch(
            &old_token, &ar, A_DRAFT, [72; 32], &all_a, NOW, &wallet, &session,
        )
        .unwrap();
    let pending_a_approval = wallet
        .approve(&session, pending_a.authorization_preview())
        .unwrap();
    let (release, wait) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let delayed = std::thread::spawn(move || {
        wait.recv_timeout(Duration::from_secs(30)).unwrap();
        finished.send("A acquired detail").unwrap();
    });
    network.select([64; 32], B).unwrap();
    assert!(result.try_recv().is_err());
    let b_fields = fields(vec![row(&bb, &bi, 8)], B_CANARY);
    network
        .edit_draft(
            &network.token().unwrap(),
            &br,
            B_DRAFT,
            None,
            [73; 32],
            b_fields.clone(),
        )
        .unwrap();
    let b_inputs = [receiving(&bb, &bi, &bc)];
    let bt = network.token().unwrap();
    let bp = network
        .prepare_batch(
            &bt, &br, B_DRAFT, [73; 32], &b_inputs, NOW, &b_wallet, &b_session,
        )
        .unwrap();
    assert!(
        network
            .approve_batch(bp, &br, &b_inputs, NOW, &pending_a_approval)
            .is_err()
    );
    let bp = network
        .prepare_batch(
            &bt, &br, B_DRAFT, [73; 32], &b_inputs, NOW, &b_wallet, &b_session,
        )
        .unwrap();
    let ba = b_wallet
        .approve(&b_session, bp.authorization_preview())
        .unwrap();
    assert!(
        network
            .approve_batch(bp, &br, &b_inputs, NOW, &ba)
            .unwrap()
            .quote_request()
            .valid()
    );
    release.send(()).unwrap();
    let detail = result.recv_timeout(Duration::from_secs(30)).unwrap();
    delayed.join().unwrap();
    assert!(network.publish(&old_token, || detail).is_err());
    network.select([65; 32], A).unwrap();
    assert!(network.publish(&old_token, || detail).is_err());
    assert!(
        network
            .approve_batch(pending_a, &ar, &all_a, NOW, &pending_a_approval)
            .is_err()
    );
    assert!(
        network
            .draft(&network.token().unwrap(), &ar, A_DRAFT)
            .unwrap()
            .fields
            == corrected
    );

    // Typed signed requests retain amount, asset, memo, request ID and bundle.
    let mut bundle_hash = Sha256::new();
    bundle_hash.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
    bundle_hash.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
    bundle_hash.update(&bb[..BUNDLE_BODY_LEN]);
    let request = bi
        .sign_payment_request(PaymentRequestBody {
            context: cec_crypto::pndr_contacts::RequestContext {
                network: bc.network(),
                config: bc.config(),
                profile: bc.profile(),
                genesis: bc.genesis(),
            },
            requester: bi.public_key(),
            intended_payer: ai.public_key(),
            receiving_bundle_id: bundle_hash.finalize().into(),
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [9; 32],
            destination: cec_wallet::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: cec_nam::note::NATIVE,
            amount: 8,
            memo: B_CANARY.as_bytes().to_vec(),
            request_id: [89; 32],
            issued_at: 100,
            expires_at: 190,
        })
        .unwrap()
        .encode()
        .unwrap();
    let ri = [SignedInput::PaymentRequest {
        bytes: &request,
        intended_contact: bi.public_key(),
        intended_payer: ai.public_key(),
        receiving_bundle: &bb,
        expected_delivery: &bc,
    }];
    assert_eq!(
        network
            .inspect_inputs(&network.token().unwrap(), &ri, NOW)
            .unwrap()
            .rows(),
        &[RowObservation::RecognizedOtherContext { route_id: B }]
    );
    network.select([66; 32], B).unwrap();
    assert!(
        network
            .inspect_inputs(&network.token().unwrap(), &ri, NOW)
            .unwrap()
            .all_valid_for_selected()
    );
    let request_fields = DraftFields {
        rows: vec![row(&request, &bi, 8)],
        memo: B_CANARY.into(),
        private_note: String::new(),
        request_id: Some(hex::encode([89; 32])),
        fee: 0,
    };
    network
        .edit_draft(
            &network.token().unwrap(),
            &br,
            B_DRAFT,
            Some([73; 32]),
            [74; 32],
            request_fields.clone(),
        )
        .unwrap();
    let bp = network
        .prepare_batch(
            &network.token().unwrap(),
            &br,
            B_DRAFT,
            [74; 32],
            &ri,
            NOW,
            &b_wallet,
            &b_session,
        )
        .unwrap();
    let ba = b_wallet
        .approve(&b_session, bp.authorization_preview())
        .unwrap();
    assert!(
        network
            .approve_batch(bp, &br, &ri, NOW, &ba)
            .unwrap()
            .quote_request()
            .valid()
    );
    assert!(
        network
            .prepare_batch(
                &network.token().unwrap(),
                &br,
                B_DRAFT,
                [74; 32],
                &ri,
                190,
                &b_wallet,
                &b_session
            )
            .is_err()
    );

    // Disabling the selected testnet retains its selection and private draft.
    network.enable_testnet([67; 32], false).unwrap();
    assert_eq!(network.cached_view().unwrap().selected, B);
    assert!(!network.cached_view().unwrap().available);
    assert!(network.token().is_err());
    network.enable_testnet([68; 32], true).unwrap();
    let mut changed = installed();
    changed[1].context.genesis = [15; 32];
    network
        .replace_configuration(
            NetworkConfiguration::new(changed, ReleaseDefault::Production { mainnet: A }).unwrap(),
        )
        .unwrap();
    assert_eq!(network.cached_view().unwrap().selected, B);
    assert!(!network.cached_view().unwrap().available);
    let mut removed = installed();
    removed.pop();
    network
        .replace_configuration(
            NetworkConfiguration::new(removed, ReleaseDefault::Production { mainnet: A }).unwrap(),
        )
        .unwrap();
    assert_eq!(network.cached_view().unwrap().selected, B);
    assert!(!network.cached_view().unwrap().available);
    network.replace_configuration(config()).unwrap();
    assert!(
        network
            .draft(&network.token().unwrap(), &br, B_DRAFT)
            .unwrap()
            .fields
            == request_fields
    );
    assert_eq!(fs::read(&opaque_path).unwrap(), opaque);
    for (path, bytes) in original_custody.iter().chain(&unrelated_canaries) {
        assert_eq!(&fs::read(path).unwrap(), bytes);
    }
    let selected = fs::read(a_path.join("network-view-v1")).unwrap();
    for marker in [A_CANARY, B_CANARY] {
        assert!(
            !selected
                .windows(marker.len())
                .any(|bytes| bytes == marker.as_bytes())
        );
    }
    assert!(!format!("{network:?}").contains(A_CANARY));

    // Cached rendering runs with the custody tree genuinely unavailable. Only
    // the explicit CURRENT sampling path observes the unannounced disk change.
    let before_lock = network.token().unwrap();
    let moved = root.0.join("a-hidden");
    fs::rename(&a_path, &moved).unwrap();
    assert_eq!(network.cached_view().unwrap().selected, B);
    assert!(network.sample_current().is_err());
    fs::rename(&moved, &a_path).unwrap();
    // A failed CURRENT check revokes the session even after the path returns.
    assert!(network.token().is_err());
    wallet.lock().unwrap();
    assert!(network.publish(&before_lock, || "private").is_err());
    assert!(network.cached_view().is_err());
    b_wallet.lock().unwrap();
    drop(network);
    drop(wallet);
    drop(b_wallet);
    drop(ar);
    drop(br);
    // A foreign encrypted local state is rejected under A custody and restored
    // exactly for the real original's cold continuation.
    let foreign = fs::read(b_path.join("network-view-v1")).unwrap();
    fs::write(a_path.join("network-view-v1"), &foreign).unwrap();
    let mut a = ProtectedSetup::open(&a_path, A_VAULT, credential()).unwrap();
    assert!(NativeNetwork::open(&mut a, credential(), config()).is_err());
    drop(a);
    fs::write(a_path.join("network-view-v1"), &selected).unwrap();
    save(
        &root.0.join("cold.json"),
        &ColdFixture {
            a: corrected,
            b: request_fields,
            a_revision: [72; 32],
            b_revision: [74; 32],
        },
    );
    let child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("cold_network_view_reopen")
        .arg("--nocapture")
        .env("CEC_S11_COLD_FIXTURE", &root.0)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "S11_COLD_PROCESS_FAILED {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("S11_COLD PASS"));
    assert_eq!(fs::read(&opaque_path).unwrap(), opaque);
    println!(
        "S11_NORMAL PASS authenticated_accounts=2 cold_process=1 draft_partitions=2 mixed_batch_refusals=1 fresh_request_approval=1 delayed_publication_refusals=2 switch_actor_effects=0 financial_dispatch=0"
    );
}
