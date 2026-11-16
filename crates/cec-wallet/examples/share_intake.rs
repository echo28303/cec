//! Ordinary no-fault consumer of protected, deliberately selected share intake.
//! Run in a standalone consumer manifest to avoid the wallet's test-only
//! dependencies. No financial owner, proof, chain or service is constructed.
use cec_crypto::{
    pndr_contacts::{
        BUNDLE_BODY_LEN, ContactIssuer, ContactPublicKey, FixedRequestBody, PayerRule,
        RequestContext,
    },
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_network::{
        AccountRoute, DraftFields, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault, ShareDraftChoice, ShareDraftOutcome,
    },
    native_network_input::{RowObservation, SignedInput},
    native_session::NativeWallet,
    native_share::{
        ShareExpectations, ShareReference, encode_complete_fixed_request,
        encode_complete_receiving, resolve_supplied, verify_complete,
    },
    pndr_api::PaymentLeg,
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
    receiving_package::ReceivingPackage,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

type Id = [u8; 32];
const SLOT: [u8; 16] = [0x10; 16];
const PASSWORD: &[u8] = b"S10 disposable protected offline share intake";
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn random() -> Id {
    random_package_id().unwrap()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
                label: "S10 A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "S10 B".into(),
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
fn delivery() -> Context {
    delivery_for(binding(10).context)
}
fn delivery_for(c: AccountContext) -> Context {
    Context::new(
        c.network,
        c.configuration,
        c.profile,
        c.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap()
}
fn destination() -> Id {
    cec_wallet::nam_owner_from_seed(&[0x51; 32]).unwrap()
}
fn signed_receiving(issuer: &ContactIssuer, issued: u64, until: u64) -> Vec<u8> {
    signed_receiving_for(issuer, binding(10).context, issued, until)
}
fn signed_receiving_for(
    issuer: &ContactIssuer,
    c: AccountContext,
    issued: u64,
    until: u64,
) -> Vec<u8> {
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [c.network, c.configuration, c.profile, c.genesis] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(issued.to_be_bytes());
    body.extend(until.to_be_bytes());
    body.push(4);
    body.extend(destination());
    body.extend(1u64.to_be_bytes());
    // Public package DATA only; this fixture does not claim KEM custody or
    // ReadyToReceive. The entire public body has a genuine fresh contact signature.
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    body
}
fn fixed(
    issuer: &ContactIssuer,
    receiving: &[u8],
    amount: u64,
    issued: u64,
    until: u64,
) -> Vec<u8> {
    let package = ReceivingPackage::verify(
        receiving,
        issuer.public_key(),
        &delivery(),
        destination(),
        issued + 1,
    )
    .unwrap();
    let c = binding(10).context;
    issuer
        .sign_fixed_request(FixedRequestBody {
            context: RequestContext {
                network: c.network,
                config: c.configuration,
                profile: c.profile,
                genesis: c.genesis,
            },
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            receiving_bundle_id: package.bundle_id(),
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [9; 32],
            destination: destination(),
            asset: [0; 32],
            amount,
            memo: b"S10 deliberately exported public request".to_vec(),
            request_id: random(),
            issued_at: issued,
            expires_at: until,
        })
        .unwrap()
        .encode()
        .unwrap()
        .to_vec()
}
fn private_write(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn fresh_root() -> PathBuf {
    let base = PathBuf::from(std::env::var_os("CEC_S10_INTAKE_ROOT").expect("CEC_S10_INTAKE_ROOT"));
    assert!(base.is_absolute() && base.ends_with(".local/w11-w15/s10"));
    assert_eq!(fs::canonicalize(&base).unwrap(), base);
    let metadata = fs::symlink_metadata(&base).unwrap();
    assert!(metadata.is_dir() && metadata.permissions().mode() & 0o777 == 0o700);
    let nonce = random()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let root = base.join(format!("protected-intake-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}
#[derive(Serialize, Deserialize)]
struct Cold {
    vault: Id,
    draft: Id,
    revision: Id,
    fields: DraftFields,
    replay_parent: Id,
    replay_revision: Id,
    replay_bytes: Vec<u8>,
    recipient: Id,
    payer: Id,
}

fn cold(root: &Path) {
    let cold: Cold = serde_json::from_slice(&fs::read(root.join("cold.json")).unwrap()).unwrap();
    let directory = root.join("custody");
    let mut network =
        NativeNetwork::open_saved(&directory, cold.vault, credential(), configuration(), None)
            .unwrap();
    let custody = ProtectedSetup::open(&directory, cold.vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, cold.vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let saved = network
        .draft(&network.token().unwrap(), &account, cold.draft)
        .unwrap();
    assert_eq!(saved.revision, cold.revision);
    assert!(saved.fields == cold.fields);
    let delivery = delivery();
    let expected = ShareExpectations {
        recipient: ContactPublicKey::parse(cold.recipient).unwrap(),
        delivery: &delivery,
        destination: destination(),
        payer: ContactPublicKey::parse(cold.payer).unwrap(),
    };
    let proposal = verify_complete(&cold.replay_bytes, &expected, now()).unwrap();
    let before_replay = fs::read(directory.join("network-view-v1")).unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &proposal,
                ShareDraftChoice::Replace {
                    id: cold.draft,
                    parent: cold.replay_parent,
                    revision: cold.replay_revision
                }
            )
            .unwrap(),
        ShareDraftOutcome::Duplicate {
            id: cold.draft,
            revision: cold.replay_revision
        },
    );
    assert_eq!(
        fs::read(directory.join("network-view-v1")).unwrap(),
        before_replay
    );
    let after_replay = network
        .draft(&network.token().unwrap(), &account, cold.draft)
        .unwrap();
    assert_eq!(after_replay.revision, cold.revision);
    assert!(after_replay.fields == cold.fields);
    wallet.lock().unwrap();
    println!("S10_PROTECTED_INTAKE_COLD PASS");
}

fn main() {
    if let Some(root) = std::env::args_os().nth(1) {
        cold(Path::new(&root));
        return;
    }
    run();
}

fn run() {
    let root = fresh_root();
    let directory = root.join("custody");
    let vault = random();
    private_write(&root.join("prospective-execution.json"),&serde_json::to_vec(&serde_json::json!({
        "scope":"S10 fresh protected unapproved share draft; zero financial commands, proofs, chain or services",
        "executable":std::env::current_exe().unwrap(),"custody":directory,"vault":vault,
        "financial_owners":0,"transaction_proofs":0,"signed_financial_commands":0
    })).unwrap());
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S10 fresh offline intake",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let mut other_binding = binding(10);
    other_binding.backend.opaque_id = [99; 32];
    let other_account = AccountRoute::authenticate(&custody, &other_binding).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let selected = directory.join("network-view-v1");
    let unopened = fs::read(&selected).unwrap();
    // Capture the selected native scope before obtaining caller resolver bytes.
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let issuer = ContactIssuer::generate().unwrap();
    let payer = ContactIssuer::generate().unwrap();
    let delivery = delivery();
    let expected = ShareExpectations {
        recipient: issuer.public_key(),
        delivery: &delivery,
        destination: destination(),
        payer: payer.public_key(),
    };
    let issued = now() - 1;
    let until = issued + 3600;
    let receiving = signed_receiving(&issuer, issued, until);
    let request = fixed(&issuer, &receiving, 17, issued, until);
    let complete = encode_complete_fixed_request(&receiving, &request).unwrap();
    let proposal = verify_complete(&complete, &expected, now()).unwrap();
    let reference = proposal.reference("local:s10_offline_request").unwrap();
    let reference = ShareReference::parse(&reference.export()).unwrap();
    let resolved = resolve_supplied(
        &reference,
        "local:s10_offline_request",
        Some(&complete),
        &expected,
        now(),
    )
    .unwrap();
    assert_eq!(resolved.bytes(), proposal.bytes());
    intake
        .publish(&network, &wallet, &session, &account, &resolved, |p| {
            assert_eq!(p.bytes(), complete)
        })
        .unwrap();
    assert_eq!(
        fs::read(&selected).unwrap(),
        unopened,
        "opening wrote protected draft"
    );
    let first_revision = random();
    let draft = match network
        .save_share_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &resolved,
            ShareDraftChoice::Create {
                revision: first_revision,
            },
        )
        .unwrap()
    {
        ShareDraftOutcome::Saved { id, revision } => {
            assert_eq!(revision, first_revision);
            id
        }
        _ => panic!("S10 initial deliberate save was not Saved"),
    };
    let initial = network
        .draft(&network.token().unwrap(), &account, draft)
        .unwrap();
    assert_eq!(initial.revision, first_revision);
    assert_eq!(initial.fields.rows.len(), 1);
    assert_eq!(initial.fields.rows[0].input, complete);
    let saved = fs::read(&selected).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&saved).is_err());
    let duplicate = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    match network
        .save_share_draft(
            &duplicate,
            &wallet,
            &session,
            &account,
            &resolved,
            ShareDraftChoice::Create { revision: random() },
        )
        .unwrap()
    {
        ShareDraftOutcome::Duplicate { id, revision } => {
            assert_eq!(id, draft);
            assert_eq!(revision, first_revision);
        }
        _ => panic!("S10 duplicate created another draft"),
    }
    assert_eq!(fs::read(&selected).unwrap(), saved);
    let second =
        encode_complete_fixed_request(&receiving, &fixed(&issuer, &receiving, 23, issued, until))
            .unwrap();
    let second = verify_complete(&second, &expected, now()).unwrap();
    let conflict = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    match network
        .save_share_draft(
            &conflict,
            &wallet,
            &session,
            &account,
            &second,
            ShareDraftChoice::Create { revision: random() },
        )
        .unwrap()
    {
        ShareDraftOutcome::Existing { id, revision } => {
            assert_eq!(id, draft);
            assert_eq!(revision, first_revision);
        }
        _ => panic!("S10 conflicting intake silently replaced unfinished draft"),
    }
    assert_eq!(fs::read(&selected).unwrap(), saved);
    let replace = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        network
            .save_share_draft(
                &replace,
                &wallet,
                &session,
                &account,
                &second,
                ShareDraftChoice::Replace {
                    id: draft,
                    parent: random(),
                    revision: random()
                }
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), saved);
    let replacement_revision = random();
    let replace = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    match network
        .save_share_draft(
            &replace,
            &wallet,
            &session,
            &account,
            &second,
            ShareDraftChoice::Replace {
                id: draft,
                parent: first_revision,
                revision: replacement_revision,
            },
        )
        .unwrap()
    {
        ShareDraftOutcome::Saved { id, revision } => {
            assert_eq!(id, draft);
            assert_eq!(revision, replacement_revision);
        }
        _ => panic!("S10 explicit selected CAS replacement failed"),
    }
    let kept = network
        .draft(&network.token().unwrap(), &account, draft)
        .unwrap();
    assert_eq!(kept.fields.rows[0].input, second.bytes());
    let before_replay = fs::read(&selected).unwrap();
    let replay = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &replay,
                &wallet,
                &session,
                &account,
                &second,
                ShareDraftChoice::Replace {
                    id: draft,
                    parent: first_revision,
                    revision: replacement_revision
                }
            )
            .unwrap(),
        ShareDraftOutcome::Duplicate {
            id: draft,
            revision: replacement_revision
        },
    );
    assert_eq!(fs::read(&selected).unwrap(), before_replay);
    let repeated = network
        .draft(&network.token().unwrap(), &account, draft)
        .unwrap();
    assert_eq!(repeated.revision, replacement_revision);
    assert!(repeated.fields == kept.fields);
    // A saved unapproved envelope has no automatic conversion to ordinary
    // Send preparation, even while its signatures and selected scope are valid.
    assert!(
        network
            .prepare_batch(
                &network.token().unwrap(),
                &account,
                draft,
                replacement_revision,
                &[SignedInput::Unsupported {
                    bytes: second.bytes()
                }],
                now(),
                &wallet,
                &session
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_replay);
    let receiving_bytes = encode_complete_receiving(&receiving).unwrap();
    let receiving_proposal = verify_complete(&receiving_bytes, &expected, now()).unwrap();
    let receiving_intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let receiving_revision = random();
    let payment = PaymentLeg {
        root_hex: issuer
            .public_key()
            .contact_exchange_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        asset_hex: "00".repeat(32),
        amount: 31,
    };
    assert_eq!(
        network
            .save_receiving_share_draft(
                &receiving_intake,
                &wallet,
                &session,
                &account,
                &receiving_proposal,
                ShareDraftChoice::Replace {
                    id: draft,
                    parent: replacement_revision,
                    revision: receiving_revision
                },
                payment.clone(),
                "S10 deliberately selected receiving terms".into(),
                1
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id: draft,
            revision: receiving_revision
        }
    );
    let kept = network
        .draft(&network.token().unwrap(), &account, draft)
        .unwrap();
    assert_eq!(kept.revision, receiving_revision);
    assert_eq!(kept.fields.rows[0].input, receiving_bytes);
    assert!(kept.fields.rows[0].payment == payment);
    assert_eq!(
        kept.fields.memo,
        "S10 deliberately selected receiving terms"
    );
    assert!(kept.fields.request_id.is_none());
    assert_eq!(kept.fields.fee, 1);
    let expiry_intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let expired_issued = now() - 100;
    let expired_until = now() - 1;
    let expired_receiving = signed_receiving(&issuer, expired_issued, expired_until);
    let expired_bytes = encode_complete_fixed_request(
        &expired_receiving,
        &fixed(
            &issuer,
            &expired_receiving,
            19,
            expired_issued,
            expired_until,
        ),
    )
    .unwrap();
    // This was genuinely valid at acquisition; native publication owns a fresh
    // trusted-clock check and refuses it after the signed expiry.
    let expired = verify_complete(&expired_bytes, &expected, expired_issued + 1).unwrap();
    let before_expired = fs::read(&selected).unwrap();
    assert!(
        expiry_intake
            .publish(&network, &wallet, &session, &account, &expired, |_| ())
            .is_err()
    );
    assert!(
        network
            .save_share_draft(
                &expiry_intake,
                &wallet,
                &session,
                &account,
                &expired,
                ShareDraftChoice::Create { revision: random() },
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_expired);
    let account_a = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        account_a
            .publish(&network, &wallet, &session, &other_account, &second, |_| ())
            .is_err()
    );
    let _account_b = network
        .begin_share_intake(&wallet, &session, &other_account)
        .unwrap();
    let _account_a_again = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        account_a
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    let other_delivery = delivery_for(binding(20).context);
    let other_expected = ShareExpectations {
        recipient: issuer.public_key(),
        delivery: &other_delivery,
        destination: destination(),
        payer: payer.public_key(),
    };
    let other_receiving = encode_complete_receiving(&signed_receiving_for(
        &issuer,
        binding(20).context,
        issued,
        until,
    ))
    .unwrap();
    let other_proposal = verify_complete(&other_receiving, &other_expected, now()).unwrap();
    let route_intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let before_route = fs::read(&selected).unwrap();
    assert_eq!(
        route_intake
            .route(&network, &wallet, &session, &account, &other_proposal)
            .unwrap(),
        RowObservation::Disabled { route_id: [2; 32] }
    );
    assert_eq!(fs::read(&selected).unwrap(), before_route);
    assert_eq!(network.cached_view().unwrap().selected, [1; 32]);
    network.enable_testnet(random(), true).unwrap();
    let route_intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let before_route = fs::read(&selected).unwrap();
    assert_eq!(
        route_intake
            .route(&network, &wallet, &session, &account, &other_proposal)
            .unwrap(),
        RowObservation::RecognizedOtherContext { route_id: [2; 32] }
    );
    assert!(
        route_intake
            .publish(
                &network,
                &wallet,
                &session,
                &account,
                &other_proposal,
                |_| ()
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_route);
    assert_eq!(network.cached_view().unwrap().selected, [1; 32]);
    let before_switch = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    network.select(random(), [2; 32]).unwrap();
    network.select(random(), [1; 32]).unwrap();
    assert!(
        before_switch
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    let before_external = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let mut external =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    external.attach_native(&wallet, &session).unwrap();
    external.select(random(), [2; 32]).unwrap();
    external.select(random(), [1; 32]).unwrap();
    assert!(
        before_external
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    drop(external);
    drop(network);
    let mut network =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let before_current = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let (mut external, external_session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mutation = external
        .preview_method(
            &external_session,
            random(),
            MethodChange::AddPassword {
                slot: [0x11; 16],
                password: b"S10 independent CURRENT mutation",
            },
        )
        .unwrap();
    external
        .change_method(&external_session, &mutation, credential())
        .unwrap();
    external.close().unwrap();
    assert!(
        before_current
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    assert!(
        network
            .save_share_draft(
                &before_current,
                &wallet,
                &session,
                &account,
                &second,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    wallet.lock().unwrap();
    assert!(
        before_current
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    drop(network);
    drop(wallet);
    drop(account);
    drop(other_account);
    // Lock is tested separately on freshly authenticated CURRENT, so the
    // lifecycle refusal cannot be explained by the preceding CURRENT mutation.
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let mut network =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let before_lock = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    wallet.lock().unwrap();
    assert!(
        before_lock
            .publish(&network, &wallet, &session, &account, &second, |_| ())
            .is_err()
    );
    assert!(
        network
            .save_share_draft(
                &before_lock,
                &wallet,
                &session,
                &account,
                &second,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    drop(network);
    drop(wallet);
    drop(account);
    let saved = fs::read(&selected).unwrap();
    private_write(
        &root.join("cold.json"),
        &serde_json::to_vec(&Cold {
            vault,
            draft,
            revision: receiving_revision,
            fields: kept.fields,
            replay_parent: first_revision,
            replay_revision: replacement_revision,
            replay_bytes: second.bytes().to_vec(),
            recipient: issuer.public_key().contact_exchange_bytes(),
            payer: payer.public_key().contact_exchange_bytes(),
        })
        .unwrap(),
    );
    let child = Command::new(std::env::current_exe().unwrap())
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "S10 cold child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("S10_PROTECTED_INTAKE_COLD PASS"));
    assert_eq!(fs::read(&selected).unwrap(), saved);
    assert!(!directory.join("wallet").exists());
    println!(
        "S10_PROTECTED_INTAKE PASS selected-save receiving-save duplicate conflict CAS replay route preparation-refused expiry account-ABA network-ABA external-ABA CURRENT Lock cold-reopen zero-finance"
    );
}
