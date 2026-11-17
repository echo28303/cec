//! Normal production-feature S02 caller. Fresh protected custody and genuine
//! signed native history; no financial command, transaction proof or dispatch.
//! The NAM component has no staking epochs. Its twelve-second signed timestamps
//! are deliberate fixture time, not a running chain or a DPoS qualification.
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_crypto::{NativeCrypto, pndr_contacts::ContactIssuer};
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    fees::{ResourcePolicy, ResourceUsage},
    genesis,
    note::{FieldBytes, NATIVE},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use cec_wallet::{
    native_amounts::{Amount, Precision},
    native_network::{
        AccountRoute, DraftFields, DraftRow, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault,
    },
    native_network_input::SignedInput,
    native_send_planning::SendChoices,
    native_session::{LifecycleEvent, NativeWallet, RecipientTrust, Session},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    pndr_api::PaymentLeg,
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    send_plan_policy::{DeadlineChoice, FeeChoice},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use cec_wallet_catalog::BackendReference;
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

type Id = [u8; 32];
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s02/component/case-01";
const SLOT: [u8; 16] = [0x22; 16];
const PASSWORD: &[u8] = b"S02 disposable nonspending planner custody";
const TOKEN: Id = [0x31; 32];
const FOREIGN: Id = [0x32; 32];
fn random() -> Id {
    random_package_id().unwrap()
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn put(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn pin(name: &str) -> (PathBuf, Id) {
    let path = PathBuf::from(std::env::var_os(name).expect(name));
    assert!(path.is_absolute());
    let expected: Id = hex::decode(std::env::var(format!("{name}_SHA256")).unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(Id::from(Sha256::digest(fs::read(&path).unwrap())), expected);
    (path, expected)
}
fn receipt_prefix() -> Option<String> {
    std::env::var_os("CEC_S02_RECEIPT_PREFIX").map(|value| {
        let value = value.into_string().expect("ASCII receipt prefix");
        assert!(!value.is_empty() && value.len() <= 48);
        assert!(value.as_bytes()[0].is_ascii_alphanumeric());
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        value
    })
}
fn receipt(root: &Path, leaf: &str) -> PathBuf {
    root.join(receipt_prefix().map_or_else(|| leaf.to_owned(), |prefix| format!("{prefix}-{leaf}")))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn kem_public(fixture: &Path) -> Vec<u8> {
    let mut child = Command::new(fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"PNDRNAMF\x01\x01")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    let output = zeroize::Zeroizing::new(output.stdout);
    assert_eq!(output.len(), 32 + 1216);
    output[32..].to_vec()
}
fn receiving_proposal(context: AccountContext, kem_fixture: &Path) -> (ContactIssuer, Vec<u8>) {
    // An independently generated signer and valid public KEM keys propose this
    // test destination. Acceptance is the genuine native explicit owner action.
    // This is no claim of receiver availability, delivery or ReadyToReceive.
    let issuer = ContactIssuer::generate().unwrap();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
    ] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend((now() - 1).to_be_bytes());
    body.extend((now() + 3600).to_be_bytes());
    body.push(4);
    body.extend(cec_wallet::nam_owner_from_seed(&random()).unwrap());
    body.extend(1u64.to_be_bytes());
    body.extend(kem_public(kem_fixture));
    body.extend(1u64.to_be_bytes());
    body.extend(kem_public(kem_fixture));
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [random(), random(), random(), random()] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    (issuer, body)
}

fn recipient(
    wallet: &NativeWallet,
    session: &Session,
    network: &mut NativeNetwork,
    context: AccountContext,
    worker: &Path,
    worker_sha: Id,
    kem_fixture: &Path,
) -> (RecipientTrust, Vec<u8>, String) {
    let (issuer, body) = receiving_proposal(context, kem_fixture);
    let root_hex = hex::encode(issuer.public_key().contact_exchange_bytes());
    let mut trust = wallet
        .open_recipient_trust(session, credential(), worker, worker_sha)
        .unwrap();
    let action = wallet
        .recipient_contact_preview(
            session,
            &mut trust,
            network,
            &network.token().unwrap(),
            random(),
            &root_hex,
            "S02 independent recipient",
            &[cec_api::encode(&body)],
        )
        .unwrap();
    let grant = wallet
        .approve(session, action.authorization_preview())
        .unwrap();
    wallet
        .accept_recipient_contact(session, &mut trust, network, &action, &grant)
        .unwrap();
    (trust, body, root_hex)
}

fn configuration(context: AccountContext, installed: Id) -> NetworkConfiguration {
    let mut foreign = context;
    foreign.network[0] ^= 0x80;
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: installed,
                label: "S02 isolated signed NAM component".into(),
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: FOREIGN,
                label: "S02 foreign context refusal".into(),
                context: foreign,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet { testnet: installed },
    )
    .unwrap()
}

fn fields(receiving: &[u8], root: &str, asset: Id) -> DraftFields {
    DraftFields {
        rows: vec![DraftRow {
            input: receiving.into(),
            payment: PaymentLeg {
                root_hex: root.into(),
                asset_hex: hex::encode(asset),
                amount: 17,
            },
        }],
        memo: "S02 recipient-visible message".into(),
        private_note: "S02 installation-private note".into(),
        request_id: None,
        fee: 7,
    }
}

fn inputs<'a>(
    receiving: &'a [u8],
    contact: cec_crypto::pndr_contacts::ContactPublicKey,
    delivery: &'a cec_crypto::pndr_nd1::Context,
) -> [SignedInput<'a>; 1] {
    [SignedInput::Receiving {
        bytes: receiving,
        intended_contact: contact,
        expected_delivery: delivery,
    }]
}

// Compare the selected durable head and object inventory. This newly created
// component is small; no historical wallet traversal or repeated replay occurs.
fn financial_identity(directory: &Path) -> (Vec<u8>, Vec<(PathBuf, u64)>) {
    fn collect(path: &Path, rows: &mut Vec<(PathBuf, u64)>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                collect(&entry.path(), rows);
            } else {
                rows.push((entry.path(), meta.len()));
            }
        }
    }
    let mut rows = Vec::new();
    collect(&directory.join("account/wallet"), &mut rows);
    rows.sort();
    (
        fs::read(directory.join("account/keyring/current-head")).unwrap(),
        rows,
    )
}

#[allow(clippy::too_many_arguments)]
fn exercise(
    root: &Path,
    wallet: &NativeWallet,
    session: &Session,
    network: &mut NativeNetwork,
    account: &AccountRoute,
    trust: &mut RecipientTrust,
    genesis: &ApplicationGenesis,
    receiving: &[u8],
    contact: &str,
    installed: Id,
    draft: Id,
    mut revision: Id,
    cold: bool,
) -> (Id, Id) {
    let context = account.context();
    let delivery = cec_crypto::pndr_nd1::Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let contact_key = cec_crypto::pndr_contacts::ContactPublicKey::parse(
        hex::decode(contact).unwrap().try_into().unwrap(),
    )
    .unwrap();
    let signed = inputs(receiving, contact_key, &delivery);
    let before = financial_identity(&root.join("custody"));
    let choices = SendChoices {
        maximum: true,
        fee: FeeChoice::Custom { atoms: "7".into() },
        deadline: DeadlineChoice::NoExpiration,
    };
    // Keep the original source/draft and accepted primary. This separate genuine
    // public proposal is well-formed for this exact context but never accepted.
    let primary = network
        .draft(&network.token().unwrap(), account, draft)
        .unwrap();
    assert_eq!(primary.revision, revision);
    assert!(primary.fields == fields(receiving, contact, NATIVE));
    let (kem_fixture, _) = pin("CEC_S02_ND1_FIXTURE");
    let (control_issuer, control_receiving) = receiving_proposal(context, &kem_fixture);
    let control_root = hex::encode(control_issuer.public_key().contact_exchange_bytes());
    let control_inputs = inputs(&control_receiving, control_issuer.public_key(), &delivery);
    assert!(
        network
            .inspect_inputs(&network.token().unwrap(), &control_inputs, now())
            .unwrap()
            .all_valid_for_selected()
    );
    assert!(
        wallet
            .recipient_contact(
                session,
                trust,
                network,
                &network.token().unwrap(),
                &control_root
            )
            .unwrap()
            .is_none()
    );
    let control_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(revision),
            control_revision,
            fields(&control_receiving, &control_root, NATIVE),
        )
        .unwrap();
    let refused = network
        .plan_saved_send(
            wallet,
            session,
            account,
            trust,
            genesis,
            draft,
            control_revision,
            &control_inputs,
            choices.clone(),
        )
        .unwrap_err();
    assert!(matches!(refused, cec_wallet::WalletError::RecoveryGuarded));
    assert_eq!(financial_identity(&root.join("custody")), before);
    revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(control_revision),
            revision,
            primary.fields.clone(),
        )
        .unwrap();
    // An authenticated accepted recipient cannot supply precision for an unknown
    // full asset ID. Keep its original signed Receiving input and source valid.
    let mut unknown_asset = primary.fields.clone();
    unknown_asset.rows[0].payment.asset_hex = hex::encode([0x77; 32]);
    let unknown_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(revision),
            unknown_revision,
            unknown_asset,
        )
        .unwrap();
    let refused = network
        .plan_saved_send(
            wallet,
            session,
            account,
            trust,
            genesis,
            draft,
            unknown_revision,
            &signed,
            choices.clone(),
        )
        .unwrap_err();
    assert!(matches!(refused, cec_wallet::WalletError::Request));
    assert_eq!(financial_identity(&root.join("custody")), before);
    revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(unknown_revision),
            revision,
            primary.fields,
        )
        .unwrap();
    println!(
        "S02_NATIVE_REFUSALS PASS signed_unaccepted_recipient=1 unknown_asset_precision=1 financial_state_unchanged=1"
    );
    let plan = network
        .plan_saved_send(
            wallet,
            session,
            account,
            trust,
            genesis,
            draft,
            revision,
            &signed,
            choices.clone(),
        )
        .unwrap();
    assert_eq!(format!("{plan:?}"), "NativeSendPlan([REDACTED])");
    let cec = network
        .publish_saved_send_plan(
            wallet,
            session,
            account,
            trust,
            genesis,
            &plan,
            &signed,
            |p| serde_json::to_value(p).unwrap(),
        )
        .unwrap();
    assert_eq!(
        cec["currentness"],
        "authenticated_retained_owner_cut_requires_current_spending_review"
    );
    assert_eq!(cec["plan"]["amount"], "993");
    assert_eq!(cec["plan"]["precision"], 0);
    assert_eq!(cec["plan"]["input_count"], 1);
    assert_eq!(cec["plan"]["change_output_count"], 0);
    assert_eq!(cec["plan"]["fee"]["value"]["atoms"], "7");
    assert_eq!(cec["plan"]["fee"]["availability"], "available");
    assert!(
        !serde_json::to_string(&cec)
            .unwrap()
            .contains("S02 installation-private note")
    );
    assert_eq!(
        network
            .draft(&network.token().unwrap(), account, draft)
            .unwrap()
            .fields
            .memo,
        "S02 recipient-visible message"
    );
    if !cec["plan"]["quote"].is_null() {
        assert_eq!(
            cec["plan"]["quote"]["memo"],
            "S02 recipient-visible message"
        );
    }
    assert!(cec["plan"]["quote"].is_null());
    assert!(
        cec["plan"]["constraints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sender_policy_unavailable")
    );
    assert_eq!(
        cec["plan"]["plan_valid_until"],
        cec["plan"]["recipient_valid_until"]
    );
    assert!(cec["plan"]["sender_valid_until"].is_null());
    assert!(cec["plan"]["baseline_quote_valid_until"].is_null());
    put(
        &receipt(
            root,
            if cold {
                "cold-cec-plan.json"
            } else {
                "cec-plan.json"
            },
        ),
        &serde_json::to_vec_pretty(&cec).unwrap(),
    );
    assert_eq!(financial_identity(&root.join("custody")), before);
    for (name, fee, deadline) in [
        ("zero", FeeChoice::Zero, DeadlineChoice::NoExpiration),
        (
            "suggested",
            FeeChoice::Suggested,
            DeadlineChoice::NoExpiration,
        ),
        ("default", FeeChoice::Zero, DeadlineChoice::Default),
        (
            "invalid_custom",
            FeeChoice::Custom { atoms: "01".into() },
            DeadlineChoice::NoExpiration,
        ),
        (
            "finite",
            FeeChoice::Zero,
            DeadlineChoice::ThroughHeight {
                height: "100".into(),
            },
        ),
    ] {
        let variant = network
            .plan_saved_send(
                wallet,
                session,
                account,
                trust,
                genesis,
                draft,
                revision,
                &signed,
                SendChoices {
                    maximum: true,
                    fee,
                    deadline,
                },
            )
            .unwrap();
        let data = network
            .publish_saved_send_plan(
                wallet,
                session,
                account,
                trust,
                genesis,
                &variant,
                &signed,
                |p| serde_json::to_value(p).unwrap(),
            )
            .unwrap();
        if name == "zero" {
            assert_eq!(data["plan"]["amount"], "1000");
            assert_eq!(data["plan"]["fee"]["value"]["atoms"], "0");
        } else {
            assert!(data["plan"]["quote"].is_null());
            assert!(data["plan"]["amount"].is_null());
            let unavailable = if matches!(name, "suggested" | "invalid_custom") {
                &data["plan"]["fee"]
            } else {
                &data["plan"]["admission"]
            };
            assert_eq!(unavailable["availability"], "unavailable");
        }
    }
    let mut foreign_network = context.network;
    foreign_network[0] ^= 0x80;
    let foreign_delivery = cec_crypto::pndr_nd1::Context::new(
        foreign_network,
        context.configuration,
        context.profile,
        context.genesis,
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let foreign_inputs = inputs(receiving, contact_key, &foreign_delivery);
    assert!(
        network
            .plan_saved_send(
                wallet,
                session,
                account,
                trust,
                genesis,
                draft,
                revision,
                &foreign_inputs,
                choices.clone()
            )
            .is_err()
    );
    assert!(
        network
            .plan_saved_send(
                wallet,
                session,
                account,
                trust,
                genesis,
                draft,
                revision,
                &[SignedInput::ContextUnestablished { bytes: receiving }],
                choices.clone()
            )
            .is_err()
    );
    // An edit invalidates the old opaque capability before any owner result
    // can be shown. A token is a separate asset and uses CEC fee funding.
    let token_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(revision),
            token_revision,
            fields(receiving, contact, TOKEN),
        )
        .unwrap();
    assert!(
        network
            .publish_saved_send_plan(
                wallet,
                session,
                account,
                trust,
                genesis,
                &plan,
                &signed,
                |_| ()
            )
            .is_err()
    );
    let token = network
        .plan_saved_send(
            wallet,
            session,
            account,
            trust,
            genesis,
            draft,
            token_revision,
            &signed,
            choices.clone(),
        )
        .unwrap();
    let token_data = network
        .publish_saved_send_plan(
            wallet,
            session,
            account,
            trust,
            genesis,
            &token,
            &signed,
            |p| serde_json::to_value(p).unwrap(),
        )
        .unwrap();
    assert_eq!(token_data["plan"]["amount"], "1400");
    assert_eq!(token_data["plan"]["precision"], 2);
    let precision = Precision::new(
        token_data["plan"]["precision"]
            .as_u64()
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(precision.parse_note("14.00").unwrap(), 1400);
    assert!(Precision::new(0).unwrap().parse_note("0.1").is_err());
    assert!(
        Amount::parse_canonical("18446744073709551616")
            .unwrap()
            .note()
            .is_err()
    );
    assert_eq!(token_data["plan"]["input_count"], 2);
    assert_eq!(token_data["plan"]["change_output_count"], 1);
    assert!(token_data["plan"]["quote"].is_null());
    assert!(
        token_data["plan"]["constraints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sender_policy_unavailable")
    );
    let shortfall = network
        .plan_saved_send(
            wallet,
            session,
            account,
            trust,
            genesis,
            draft,
            token_revision,
            &signed,
            SendChoices {
                maximum: true,
                fee: FeeChoice::Custom {
                    atoms: "1001".into(),
                },
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap();
    let shortfall = network
        .publish_saved_send_plan(
            wallet,
            session,
            account,
            trust,
            genesis,
            &shortfall,
            &signed,
            |p| serde_json::to_value(p).unwrap(),
        )
        .unwrap();
    assert!(shortfall["plan"]["amount"].is_null() && shortfall["plan"]["quote"].is_null());
    put(
        &receipt(
            root,
            if cold {
                "cold-token-plan.json"
            } else {
                "token-plan.json"
            },
        ),
        &serde_json::to_vec_pretty(&token_data).unwrap(),
    );
    assert_eq!(financial_identity(&root.join("custody")), before);
    network.select(random(), FOREIGN).unwrap();
    network.select(random(), installed).unwrap();
    assert!(
        network
            .publish_saved_send_plan(
                wallet,
                session,
                account,
                trust,
                genesis,
                &token,
                &signed,
                |_| ()
            )
            .is_err()
    );
    // Cold continuation starts with a CEC draft, so the child makes an explicit
    // new calculation from the saved original rather than importing a plan.
    revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            account,
            draft,
            Some(token_revision),
            revision,
            fields(receiving, contact, NATIVE),
        )
        .unwrap();
    let lock_plan = network
        .plan_saved_send(
            wallet, session, account, trust, genesis, draft, revision, &signed, choices,
        )
        .unwrap();
    assert_eq!(financial_identity(&root.join("custody")), before);
    assert!(
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        network
            .publish_saved_send_plan(
                wallet,
                session,
                account,
                trust,
                genesis,
                &lock_plan,
                &signed,
                |_| ()
            )
            .is_err()
    );
    (draft, revision)
}

fn cold(resume_planning: bool) {
    let root = Path::new(ROOT);
    let recover_missing_fixture = resume_planning && !root.join("fixture.json").exists();
    let saved: Value = serde_json::from_slice(
        &fs::read(root.join(if recover_missing_fixture {
            "setup-request.json"
        } else {
            "fixture.json"
        }))
        .unwrap(),
    )
    .unwrap();
    let get_id = |name: &str| -> Id { serde_json::from_value(saved[name].clone()).unwrap() };
    let (helper, _) = pin("CEC_S02_HELPER");
    let (archive, archive_sha) = pin("CEC_S02_ARCHIVE_WORKER");
    let (worker, worker_sha) = pin("CEC_S02_CONTACT_WORKER");
    let engine = root.join("native/engine-genesis.json");
    let blocks = root.join("native/blocks");
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("profile")).unwrap();
    let context = AccountContext {
        network: get_id("network"),
        configuration: get_id("configuration"),
        profile: get_id("profile"),
        genesis: get_id("genesis"),
    };
    let genesis = Arc::new(
        ApplicationGenesis::load_nam(
            &helper,
            &engine,
            get_id("engine_sha256"),
            context.configuration,
            profile.artifacts(),
            profile.trust(),
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256: archive_sha,
        },
    };
    let binding = AccountBinding {
        backend: serde_json::from_value(saved["backend"].clone()).unwrap(),
        context,
    };
    let directory = root.join("custody");
    let vault = get_id("vault");
    let request = CreateWallet {
        command_id: serde_json::from_value(saved["command_id"].clone()).unwrap(),
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    let installed = if recover_missing_fixture {
        // An existing protected selection can be observed even when the host's
        // candidate configuration does not list its ID. No selection/default
        // write occurs. Reopen with that authenticated ID and require available.
        let mut discovery = NativeNetwork::open_saved(
            &directory,
            vault,
            credential(),
            configuration(context, [0x44; 32]),
            None,
        )
        .unwrap();
        discovery.attach_native(&wallet, &session).unwrap();
        let selected = discovery.cached_view().unwrap().selected;
        drop(discovery);
        selected
    } else {
        get_id("installed")
    };
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(context, installed),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let selected = network.cached_view().unwrap();
    assert!(selected.available && selected.selected == installed);
    let mut trust = wallet
        .open_recipient_trust(&session, credential(), &worker, worker_sha)
        .unwrap();
    let current = network
        .working_draft(&network.token().unwrap(), &account)
        .unwrap()
        .expect("retained current draft");
    assert_eq!(current.fields.rows.len(), 1);
    let receiving: Vec<u8> = if recover_missing_fixture {
        current.fields.rows[0].input.clone()
    } else {
        serde_json::from_value(saved["receiving"].clone()).unwrap()
    };
    let contact_owned = if recover_missing_fixture {
        current.fields.rows[0].payment.root_hex.clone()
    } else {
        saved["contact"].as_str().unwrap().to_owned()
    };
    let contact = contact_owned.as_str();
    assert!(
        wallet
            .recipient_contact(
                &session,
                &mut trust,
                &network,
                &network.token().unwrap(),
                contact
            )
            .unwrap()
            .is_some()
    );
    if !recover_missing_fixture {
        assert_eq!(
            current.id,
            get_id("draft"),
            "retain the same original draft"
        );
    }
    assert_eq!(current.fields.rows.len(), 1);
    assert_eq!(current.fields.rows[0].input, receiving);
    assert_eq!(current.fields.rows[0].payment.root_hex, contact);
    assert!(
        current.fields == fields(&receiving, contact, NATIVE)
            || current.fields == fields(&receiving, contact, TOKEN),
        "continue only this fixture's exact original fields"
    );
    if recover_missing_fixture {
        put(&root.join("fixture.json"), &serde_json::to_vec(&json!({"vault":vault,"installed":installed,"backend":binding.backend,"command_id":request.command_id,"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis,"engine_sha256":env.genesis.engine_sha256(),"receiving":receiving,"contact":contact,"draft":current.id,"revision":current.revision})).unwrap());
    }
    let revision = if current.fields == fields(&receiving, contact, NATIVE) {
        current.revision
    } else {
        // A failed earlier assertion may have stopped at this test's token
        // edit. Continue by an explicit CAS against that retained revision.
        let revision = random();
        network
            .edit_draft(
                &network.token().unwrap(),
                &account,
                current.id,
                Some(current.revision),
                revision,
                fields(&receiving, contact, NATIVE),
            )
            .unwrap();
        revision
    };
    exercise(
        root,
        &wallet,
        &session,
        &mut network,
        &account,
        &mut trust,
        &env.genesis,
        &receiving,
        contact,
        installed,
        current.id,
        revision,
        true,
    );
    drop(trust);
    wallet.close().unwrap();
    println!(
        "S02_NORMAL_PLANNING_COLD PASS genuine_reopen=1 fresh_calculation=1 financial_dispatch=0"
    );
}

// Small bounded protocol adapter to the existing independently compiled Go
// signed-header fixture. Retain exact private duties before signing calls.
struct Driver {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    root: PathBuf,
    stdout: fs::File,
    sequence: u32,
}
impl Driver {
    fn new(binary: &Path, root: &Path, diagnostics: &Path) -> Self {
        // The Go fixture authenticates an empty signed-root before init. Keep
        // every host duty and diagnostic outside that separately owned root.
        assert!(fs::read_dir(root).unwrap().next().is_none());
        mkdir(diagnostics);
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS07SignedEvidenceFixture$",
                "-test.v=true",
                "-test.timeout=180s",
            ])
            .env("CEC_S07_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(diagnostics.join("driver-stderr"))
                    .unwrap(),
            )
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            root: diagnostics.into(),
            stdout: fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(diagnostics.join("driver-stdout"))
                .unwrap(),
            sequence: 0,
        }
    }
    fn call(&mut self, request: Value) -> Value {
        put(
            &self.root.join(format!("{:03}-request.json", self.sequence)),
            &serde_json::to_vec(&request).unwrap(),
        );
        serde_json::to_writer(&mut self.input, &request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "signed fixture stopped"
            );
            assert!(line.len() <= 131072);
            if let Some(raw) = line.strip_prefix("S07:") {
                let response: Value = serde_json::from_str(raw).unwrap();
                put(
                    &self
                        .root
                        .join(format!("{:03}-response.json", self.sequence)),
                    &serde_json::to_vec(&response).unwrap(),
                );
                self.sequence += 1;
                return response;
            }
            self.stdout.write_all(line.as_bytes()).unwrap();
            self.stdout.flush().unwrap();
        }
    }
    fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn genesis(
    root: &Path,
    owner: Id,
    helper: &Path,
    fixture: &Path,
) -> (Arc<ApplicationGenesis>, PathBuf, PathBuf) {
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let admission = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let bootstrap = Bootstrap {
        network: random(),
        native_precision: 0,
        admission_key: admission,
    }
    .encode()
    .unwrap();
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &[TokenRecord {
            asset: TOKEN,
            precision: 2,
            issuer: admission,
            policy: SupplyPolicy::LifetimeCap(1400),
            lifetime_issued: 1400,
            burned: 0,
            authority_nonce: 0,
        }],
    )
    .unwrap();
    let owner = FieldBytes::new(owner).unwrap();
    let remainder = FieldBytes::new(cec_wallet::nam_owner_from_seed(&random()).unwrap()).unwrap();
    let allocations = supply::encode_allocations(&[
        Allocation {
            asset: NATIVE,
            ordinal: 0,
            amount: 1000,
            owner,
        },
        Allocation {
            asset: NATIVE,
            ordinal: 1,
            amount: u64::try_from(supply::GENESIS_CEC).unwrap() - 1000,
            owner: remainder,
        },
        Allocation {
            asset: TOKEN,
            ordinal: 0,
            amount: 1400,
            owner,
        },
    ])
    .unwrap();
    let bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let genesis_trust = genesis::Trust {
        artifact: genesis::artifact_identity(&bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let native: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let roster = native.iter().map(|key| json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&random()).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(key.verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes(random()).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let descriptor = cec_core::cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(genesis_trust.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}})).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let profile = root.join("profile");
    mkdir(&profile);
    put(&profile.join("initialization-trust.json"), &serde_json::to_vec(&json!({"schema":"cec-nam-initialization-trust-v1", "genesis_artifact":hex::encode(trust.genesis.artifact), "proof":hex::encode(trust.genesis.proof), "policy":hex::encode(trust.genesis.policy), "descriptor":hex::encode(trust.descriptor)})).unwrap());
    put(
        &profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        &profile.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        &profile.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &bytes,
        &trust,
    )
    .unwrap();
    let state = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: bytes,
        config_hash: ledger.context().config,
    };
    let init = json!({"op":"init","chain_id":state.chain_id(),"app_state_hex":hex::encode(state.encode().unwrap()),"app_hash_hex":hex::encode(ledger.state_hash()),"validators":native.iter().map(|k|json!({"seed_hex":hex::encode(k.to_bytes()),"power":10})).collect::<Vec<_>>()});
    drop(native);
    put(
        &root.join("initialization-request.json"),
        &serde_json::to_vec(&init).unwrap(),
    );
    run_genesis(
        root,
        helper,
        fixture,
        ledger,
        artifacts,
        &trust,
        init,
        "driver-initial",
    )
}

#[allow(clippy::too_many_arguments)]
fn run_genesis(
    root: &Path,
    helper: &Path,
    fixture: &Path,
    ledger: Ledger,
    artifacts: Arc<Artifacts>,
    trust: &InitializationTrust,
    init: Value,
    diagnostics: &str,
) -> (Arc<ApplicationGenesis>, PathBuf, PathBuf) {
    let native_root = root.join("native");
    mkdir(&native_root);
    let mut driver = Driver::new(fixture, &native_root, &root.join(diagnostics));
    let initialized = driver.call(init);
    let engine = native_root.join("engine-genesis.json");
    let blocks = native_root.join("blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam(
            helper,
            &engine,
            hex::decode(initialized["genesis_sha256"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            ledger.context().config,
            artifacts,
            trust,
        )
        .unwrap(),
    );
    driver.call(json!({"op":"block","height":1,"header_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":[],"evidence_case":"none","time_seconds":100,"time_nanos":123}));
    let replay = VerifiedReplay::replay(&genesis, helper, &engine, &blocks, 1).unwrap();
    assert_eq!(replay.ledger().height(), 1);
    let second = driver.call(json!({"op":"block","height":2,"header_app_hash_hex":hex::encode(replay.ledger().state_hash()),"entries_hex":[],"evidence_case":"none","time_seconds":112,"time_nanos":123}));
    assert_eq!(second["height"], 2);
    // The signed fixture authenticates H2 and finish verifies its full/suffix
    // equality. Enrollment deliberately reuses the already checked H1 target.
    driver.finish();
    (genesis, engine, blocks)
}

fn resume_genesis(
    root: &Path,
    owner: Id,
    helper: &Path,
    fixture: &Path,
) -> (Arc<ApplicationGenesis>, PathBuf, PathBuf) {
    let failed = root.join("native");
    let mut entries = fs::read_dir(&failed)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(
        entries,
        [
            std::ffi::OsString::from("000-request.json"),
            std::ffi::OsString::from("driver-stderr")
        ]
    );
    assert_eq!(fs::metadata(failed.join("driver-stderr")).unwrap().len(), 0);
    assert!(!root.join("custody/account").exists() && !root.join("fixture.json").exists());
    let raw = fs::read(failed.join("000-request.json")).unwrap();
    assert!(raw.len() <= 131072);
    let init: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(serde_json::to_vec(&init).unwrap(), raw);
    assert_eq!(init["op"], "init");
    let state = EngineAppState::decode(
        &hex::decode(init["app_state_hex"].as_str().unwrap()).unwrap(),
        cec_abci::genesis::GenesisLimits {
            app_state_bytes: 65536,
            descriptor_bytes: 32768,
            genesis_bytes: 32768,
        },
    )
    .unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("profile")).unwrap();
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        profile.artifacts(),
        &state.network_descriptor,
        &state.nam_genesis,
        profile.trust(),
    )
    .unwrap();
    assert_eq!(ledger.context().config, state.config_hash);
    assert_eq!(init["chain_id"], state.chain_id());
    assert_eq!(init["app_hash_hex"], hex::encode(ledger.state_hash()));
    let allocations = ledger
        .descriptor()
        .nam_genesis()
        .allocations()
        .allocations();
    assert_eq!(
        allocations
            .iter()
            .filter(|a| a.owner.bytes() == owner)
            .count(),
        2
    );
    assert!(
        allocations
            .iter()
            .any(|a| a.owner.bytes() == owner && a.asset == NATIVE && a.amount == 1000)
    );
    assert!(
        allocations
            .iter()
            .any(|a| a.owner.bytes() == owner && a.asset == TOKEN && a.amount == 1400)
    );
    // This specific failure predates any engine genesis or signed header. Keep
    // its full failed directory; only the exact retained init duty is retried.
    assert!(!root.join("native-init-attempt01").exists());
    fs::rename(&failed, root.join("native-init-attempt01")).unwrap();
    put(&root.join("initialization-request.json"), &raw);
    run_genesis(
        root,
        helper,
        fixture,
        ledger,
        profile.artifacts(),
        profile.trust(),
        init,
        "driver-resume-init01",
    )
}

fn main() {
    // Validate before opening custody or performing any fixture action.
    let _ = receipt_prefix();
    if std::env::args().nth(1).as_deref() == Some("--cold") {
        cold(false);
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--resume-planning") {
        cold(true);
        return;
    }
    let resume_init = std::env::args().nth(1).as_deref() == Some("--resume-init");
    let root = Path::new(ROOT);
    assert!(
        resume_init || !root.exists(),
        "fresh fixture only; retain failed or completed original"
    );
    let (helper, _) = pin("CEC_S02_HELPER");
    let (fixture, _) = pin("CEC_S02_SIGNED_FIXTURE");
    let (archive, archive_sha) = pin("CEC_S02_ARCHIVE_WORKER");
    let (worker, worker_sha) = pin("CEC_S02_CONTACT_WORKER");
    let (kem_fixture, _) = pin("CEC_S02_ND1_FIXTURE");
    if !resume_init {
        mkdir(root);
    }
    let directory = root.join("custody");
    let mut setup = if resume_init {
        let mut setup = NativeSetup::open(&root.join("setup")).unwrap();
        setup
            .resupply_creation_label("S02 native planning fixture")
            .unwrap();
        setup
    } else {
        let vault = random();
        let intent = SetupIntent::create(
            random(),
            vault,
            random(),
            random(),
            &directory,
            "S02 native planning fixture",
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap();
        NativeSetup::begin(&root.join("setup"), intent).unwrap()
    };
    let intent = serde_json::to_value(setup.intent()).unwrap();
    let vault: Id = serde_json::from_value(intent["vault"].clone()).unwrap();
    assert_eq!(
        intent["destination"],
        serde_json::to_value(&directory).unwrap()
    );
    let mut custody = setup
        .create_root(
            Protection::Password {
                slot: SLOT,
                password: PASSWORD,
            },
            credential(),
        )
        .unwrap();
    let owner = setup.public_owner(&custody).unwrap();
    let (genesis, engine, blocks) = if resume_init {
        resume_genesis(root, owner, &helper, &fixture)
    } else {
        genesis(root, owner, &helper, &fixture)
    };
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256: archive_sha,
        },
    };
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: BackendReference {
            opaque_id: random(),
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let request = CreateWallet {
        command_id: random()[..16].try_into().unwrap(),
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    put(&root.join("setup-request.json"), &serde_json::to_vec(&json!({"vault":vault,"owner":owner,"command_id":request.command_id,"backend":binding.backend,"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis,"original_height":1,"engine_sha256":env.genesis.engine_sha256()})).unwrap());
    let status = setup
        .initialize(&mut custody, credential(), &binding, &request, &env)
        .unwrap();
    let original: [u8; 160] = [
        context.network.as_slice(),
        context.configuration.as_slice(),
        context.profile.as_slice(),
        context.genesis.as_slice(),
        status.wallet_id.as_slice(),
    ]
    .concat()
    .try_into()
    .unwrap();
    let scope = cec_core::pndr_in_process::ComponentScope::create(
        &root.join("component-scope"),
        random(),
        original,
    )
    .unwrap();
    setup
        .enroll(&mut custody, credential(), &binding, &request, &env)
        .unwrap();
    scope.check_current().unwrap();
    let installed = random();
    let mut network = NativeNetwork::open(
        &mut custody,
        credential(),
        configuration(context, installed),
    )
    .unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    drop(setup);
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let (mut trust, receiving, contact) = recipient(
        &wallet,
        &session,
        &mut network,
        context,
        &worker,
        worker_sha,
        &kem_fixture,
    );
    let draft = random();
    let revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            draft,
            None,
            revision,
            fields(&receiving, &contact, NATIVE),
        )
        .unwrap();
    put(&root.join("fixture.json"), &serde_json::to_vec(&json!({"vault":vault,"installed":installed,"backend":binding.backend,"command_id":request.command_id,"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis,"engine_sha256":env.genesis.engine_sha256(),"receiving":receiving,"contact":contact,"draft":draft,"revision":revision})).unwrap());
    exercise(
        root,
        &wallet,
        &session,
        &mut network,
        &account,
        &mut trust,
        &env.genesis,
        &receiving,
        &contact,
        installed,
        draft,
        revision,
        false,
    );
    drop(trust);
    wallet.close().unwrap();
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .arg("--cold")
            .status()
            .unwrap()
            .success()
    );
    println!(
        "S02_NORMAL_PLANNER_FIXTURE protected_operational_owner=1 native_cec_input=1 native_token_input=1 financial_dispatch=0"
    );
}
