//! Normal-library genuine offline recipient trust. No proof, signed header,
//! validator signature, service, provider, daemon or financial command is run.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_crypto::{NativeCrypto, pndr_contacts::ContactIssuer};
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    fees::{ResourcePolicy, ResourceUsage},
    genesis,
    note::{self, FieldBytes, NATIVE},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use cec_wallet::{
    WalletError,
    native_network::{
        InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault,
    },
    native_session::{LifecycleEvent, NativeWallet},
    personal_records::{ContactProvenance, PersonalMutation, PersonalValue},
    pndr_api::{
        Command as ContactCommand, ContactAcceptanceState, ContactReview,
        Response as ContactResponse,
    },
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
    runtime_ipc::TypedRuntimeCommand,
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_wallet_catalog::{BackendReference, ImportedIdentity};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type Id = [u8; 32];
const VAULT: Id = [0x61; 32];
const SLOT: [u8; 16] = [0x62; 16];
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: b"S06 disposable offline custody",
    }
}
fn random() -> Id {
    cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap()
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn put(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect(name))
}
fn env_id(name: &str) -> Id {
    hex::decode(std::env::var(name).expect(name))
        .unwrap()
        .try_into()
        .unwrap()
}
fn pinned(name: &str, hash: &str) -> PathBuf {
    let path = env_path(name);
    assert!(path.is_absolute());
    assert!(<[u8; 32]>::from(Sha256::digest(fs::read(&path).unwrap())) == env_id(hash));
    path
}
fn xwing_public() -> Vec<u8> {
    let path = pinned("CEC_S06_ND1_FIXTURE", "CEC_S06_ND1_FIXTURE_SHA256");
    let mut child = Command::new(path)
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
    let output = Zeroizing::new(output.stdout);
    assert_eq!(output.len(), 32 + 1216);
    output[32..].to_vec()
}
fn public_owner(value: u8) -> Id {
    let mut raw = [0; 32];
    raw[0] = value;
    FieldBytes::from_field(note::owner(FieldBytes::new(raw).unwrap().field()).unwrap()).bytes()
}
/// Public genesis DATA conserves the mandatory supply at one unrelated fixed
/// public owner. The new wallet has no allocation. Only the required verifier
/// is derived: no Prover, proof or authorization signature is constructed.
fn genesis_fixture(root: &Path, helper: &Path) -> (Arc<ApplicationGenesis>, PathBuf, PathBuf) {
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
    let bootstrap = Bootstrap {
        network: [9; 32],
        native_precision: 0,
        admission_key: SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes(),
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
        &[],
    )
    .unwrap();
    let allocations = supply::encode_allocations(&[Allocation {
        asset: NATIVE,
        ordinal: 0,
        amount: supply::GENESIS_CEC.try_into().unwrap(),
        owner: FieldBytes::new(public_owner(11)).unwrap(),
    }])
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
    let roster = (0..4u8).map(|i| json!({
        "cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),
        "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+5;32]).verifying_key().to_bytes()),
        "transport_peer_id":Keypair::ed25519_from_bytes([i+21;32]).unwrap().public().to_peer_id().to_string()
    })).collect::<Vec<_>>();
    let descriptor = cec_core::cj::encode(&json!({
        "schema_version":"cec-network-nam-v1", "genesis_artifact":hex::encode(genesis_trust.artifact),
        "profile_id":hex::encode(artifacts.identity()),"roster":roster,
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,
            "max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}
    })).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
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
    let validators = (5..=8u8).map(|i| { let public = SigningKey::from_bytes(&[i;32]).verifying_key().to_bytes();
        json!({"address":hex::encode_upper(&Sha256::digest(public)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&public)},"power":"10","name":""})
    }).collect::<Vec<_>>();
    let engine = root.join("engine-genesis.json");
    let encoded = serde_json::to_vec(&json!({"genesis_time":"2026-01-01T00:00:00Z","chain_id":state.chain_id(),"initial_height":"1",
        "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
        "validators":validators,"app_hash":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<serde_json::Value>(&state.encode().unwrap()).unwrap()})).unwrap();
    put(&engine, &encoded);
    let genesis = ApplicationGenesis::load_nam(
        helper,
        &engine,
        Sha256::digest(&encoded).into(),
        ledger.context().config,
        artifacts,
        &trust,
    )
    .unwrap();
    assert_eq!(genesis.ledger().height(), 0);
    let blocks = root.join("empty-history");
    mkdir(&blocks);
    (Arc::new(genesis), engine, blocks)
}
fn signed(
    issuer: &ContactIssuer,
    context: AccountContext,
    generation: u64,
    parent: Id,
    destination: Id,
    issued: u64,
    until: u64,
    delivery: &[u8],
    recovery: &[u8],
) -> Vec<u8> {
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for x in [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
    ] {
        body.extend(x);
    }
    body.extend(generation.to_be_bytes());
    body.extend(parent);
    body.extend(issued.to_be_bytes());
    body.extend(until.to_be_bytes());
    body.push(4);
    body.extend(destination);
    body.extend(1u64.to_be_bytes());
    body.extend(delivery);
    body.extend(1u64.to_be_bytes());
    body.extend(recovery);
    body.push(0);
    for x in [0x647au16, 1, 3] {
        body.extend(x.to_be_bytes());
    }
    for x in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(x);
    }
    body.push(1);
    assert_eq!(body.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    body
}
fn bundle_id(raw: &[u8]) -> Id {
    // The canonical contact ID authenticates the signed body, excluding the
    // randomized signature; its public original definition owns this hash.
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
    h.update((cec_crypto::pndr_contacts::BUNDLE_BODY_LEN as u32).to_be_bytes());
    h.update(&raw[..cec_crypto::pndr_contacts::BUNDLE_BODY_LEN]);
    h.finalize().into()
}
fn configuration(context: AccountContext) -> NetworkConfiguration {
    let mut other = context;
    other.network = [0x75; 32];
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: [1; 32],
                label: "S06 selected fixture".into(),
                context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "S06 unrelated fixture".into(),
                context: other,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: [1; 32] },
    )
    .unwrap()
}
fn cold_child(root: &Path, worker: &Path, worker_hash: Id, selector: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            selector,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("CEC_S06_COLD_CASE", root.join("cold.json"))
        .env("CEC_S06_CONTACT_WORKER", worker)
        .env("CEC_S06_CONTACT_WORKER_SHA256", hex::encode(worker_hash))
        .status()
        .unwrap();
    assert!(status.success());
}
#[derive(Serialize, Deserialize)]
struct Cold {
    directory: PathBuf,
    network: Id,
    config: Id,
    profile: Id,
    genesis: Id,
    original: ContactReview,
    current: ContactReview,
    history: Vec<String>,
    label: String,
}
impl Cold {
    fn context(&self) -> AccountContext {
        AccountContext {
            network: self.network,
            configuration: self.config,
            profile: self.profile,
            genesis: self.genesis,
        }
    }
}

#[test]
fn normal_native_recipient_acceptance_maintenance_and_cold_reopen() {
    let base = env_path("CEC_S06_ROOT");
    assert!(base.is_absolute());
    let root = base.join(format!(
        "normal-recipient-{}-{}",
        std::process::id(),
        hex::encode(random())
    ));
    mkdir(&root);
    let helper = pinned("CEC_S06_HELPER", "CEC_S06_HELPER_SHA256");
    let worker = pinned("CEC_S06_CONTACT_WORKER", "CEC_S06_CONTACT_WORKER_SHA256");
    let worker_hash = env_id("CEC_S06_CONTACT_WORKER_SHA256");
    let (genesis, engine, blocks) = genesis_fixture(&root, &helper);
    let directory = root.join("custody");
    let mut custody = ProtectedSetup::create(
        &directory,
        VAULT,
        Protection::Password {
            slot: SLOT,
            password: b"S06 disposable offline custody",
        },
        [3; 32],
        [4; 32],
        "S06 offline trust",
    )
    .unwrap();
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 0,
        archive_worker: ArchiveWorkerPin {
            path: root.join("unused-archive-worker"),
            sha256: [0x31; 32],
        },
    };
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: BackendReference {
            opaque_id: [0x32; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let request = CreateWallet {
        command_id: [0x33; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    custody
        .initialize(credential(), &binding, &request, &env)
        .unwrap();
    drop(custody);
    // Initialize the existing advisory metadata owner before final native and
    // network capabilities. Its CURRENT transition must be authenticated anew.
    let (mut metadata_native, metadata_session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    drop(
        metadata_native
            .open_personal_records(&metadata_session, credential())
            .unwrap(),
    );
    metadata_native.close().unwrap();
    let mut custody = ProtectedSetup::open(&directory, VAULT, credential()).unwrap();
    let mut network =
        NativeNetwork::open(&mut custody, credential(), configuration(context)).unwrap();
    drop(custody);
    let (mut native, session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&native, &session).unwrap();
    let token = network.token().unwrap();
    let mut trust = native
        .open_recipient_trust(&session, credential(), &worker, worker_hash)
        .unwrap();
    // The actual financial-index writer is exclusive, even for this narrow
    // capability. A second opener receives no substitute store.
    assert!(
        native
            .open_recipient_trust(&session, credential(), &worker, worker_hash)
            .is_err()
    );
    let records = native
        .open_personal_records(&session, credential())
        .unwrap();
    let delivery = xwing_public();
    let recovery = xwing_public();
    let issuer = ContactIssuer::generate().unwrap();
    let contact = hex::encode(issuer.public_key().contact_exchange_bytes());
    let destination = public_owner(17);
    let issued = time() - 1;
    let until = issued + 3600;
    let first = signed(
        &issuer,
        context,
        1,
        [0; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let first_history = vec![cec_api::encode(&first)];
    let metadata = native
        .mutate_personal_records(
            &session,
            &records,
            &PersonalMutation {
                request_id: [0x51; 32],
                record_id: [0x52; 32],
                expected_parent: None,
                value: Some(PersonalValue::Contact {
                    name: "selected recipient".into(),
                    recipient: destination,
                    identity: ImportedIdentity {
                        owner: [0x53; 32],
                        network: context.network,
                        configuration: context.configuration,
                        profile: context.profile,
                        genesis: context.genesis,
                    },
                    provenance: ContactProvenance::ImportedAdvisory,
                    additional_destinations: vec![],
                    favorite: true,
                    private_note: "S06 advisory marker".into(),
                }),
            },
        )
        .unwrap();
    let metadata_revision = metadata
        .records
        .iter()
        .find(|r| r.id == [0x52; 32])
        .unwrap()
        .revision;
    assert!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .unwrap()
            .is_none()
    );
    assert!(
        native
            .maintain_recipient_contact(
                &session,
                &mut trust,
                &network,
                &token,
                &contact,
                "advisory nickname",
                &first_history
            )
            .is_err()
    );
    // Genuine signed negative controls all use an independent unaccepted root;
    // they cannot poison the selected recipient's retained history.
    let control = ContactIssuer::generate().unwrap();
    let control_root = hex::encode(control.public_key().contact_exchange_bytes());
    let valid_control = signed(
        &control,
        context,
        1,
        [0; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let mut tampered = valid_control.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut wrong_context = context;
    wrong_context.profile = [0x54; 32];
    let wrong_context = signed(
        &control,
        wrong_context,
        1,
        [0; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let skipped = signed(
        &control,
        context,
        2,
        [0x55; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let expired = signed(
        &control,
        context,
        1,
        [0; 32],
        destination,
        issued - 100,
        issued,
        &delivery,
        &recovery,
    );
    let future = signed(
        &control,
        context,
        1,
        [0; 32],
        destination,
        issued + 100,
        until,
        &delivery,
        &recovery,
    );
    for (history, is_expired) in [
        (vec![cec_api::encode(&tampered)], false),
        (vec![cec_api::encode(&wrong_context)], false),
        (
            vec![cec_api::encode(&valid_control), cec_api::encode(&skipped)],
            false,
        ),
        (vec![cec_api::encode(&expired)], true),
        (vec![cec_api::encode(&future)], false),
    ] {
        let error = native
            .recipient_contact_preview(
                &session,
                &mut trust,
                &network,
                &token,
                random(),
                &control_root,
                "selected recipient",
                &history,
            )
            .unwrap_err();
        if is_expired {
            assert!(matches!(error, WalletError::ContactExpired));
        }
    }
    assert!(
        native
            .recipient_contact_preview(
                &session,
                &mut trust,
                &network,
                &token,
                random(),
                &contact,
                "selected recipient",
                &[cec_api::encode(&valid_control)]
            )
            .is_err()
    );
    let action = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x41; 32],
            &contact,
            "selected recipient",
            &first_history,
        )
        .unwrap();
    let (review, state) = native
        .recipient_contact_display(&session, &trust, &network, &action)
        .unwrap();
    assert!(state == ContactAcceptanceState::Unaccepted);
    assert_eq!(review.root_hex, contact);
    assert_eq!(review.destination_hex, hex::encode(destination));
    // Actual production typed IPC framing over the genuine signed offer,
    // without running a managed daemon or granting serialized DTO authority.
    let preview_command = ContactCommand::PreviewContact {
        root_hex: contact.clone(),
        label: "selected recipient".into(),
        history_b64: first_history.clone(),
    };
    let accept_command = ContactCommand::AcceptContact {
        acceptance_id_hex: hex::encode([0x41; 32]),
        review: review.clone(),
        label: "selected recipient".into(),
        history_b64: first_history.clone(),
    };
    for operation in [preview_command.clone(), accept_command.clone()] {
        let typed = TypedRuntimeCommand::ContactPayment { operation };
        let encoded = serde_json::to_vec(&typed).unwrap();
        let decoded: TypedRuntimeCommand = serde_json::from_slice(&encoded).unwrap();
        assert!(serde_json::to_vec(&decoded).unwrap() == encoded);
    }
    let preview_reply = ContactResponse::ContactPreview {
        review: review.clone(),
        acceptance: state,
    };
    assert!(preview_reply.valid_for(&preview_command));
    let changed_preview = ContactCommand::PreviewContact {
        root_hex: contact.clone(),
        label: "selected recipient".into(),
        history_b64: vec![cec_api::encode(&valid_control)],
    };
    assert!(!preview_reply.valid_for(&changed_preview));
    let accepted_reply = ContactResponse::ContactAccepted {
        acceptance_id_hex: hex::encode([0x41; 32]),
        review: review.clone(),
    };
    assert!(accepted_reply.valid_for(&accept_command));
    for field in 0..2 {
        let mut changed = review.clone();
        if field == 0 {
            changed.destination_hex = hex::encode(public_owner(19));
        } else {
            changed.config_hex = hex::encode([0x60; 32]);
        }
        assert!(!accepted_reply.valid_for(&ContactCommand::AcceptContact {
            acceptance_id_hex: hex::encode([0x41; 32]),
            review: changed,
            label: "selected recipient".into(),
            history_b64: first_history.clone()
        }));
    }
    let grant = native
        .approve(&session, action.authorization_preview())
        .unwrap();
    let other_action = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x42; 32],
            &control_root,
            "selected recipient",
            &[cec_api::encode(&valid_control)],
        )
        .unwrap();
    assert!(
        native
            .accept_recipient_contact(&session, &mut trust, &network, &other_action, &grant)
            .is_err()
    );
    let accepted = native
        .accept_recipient_contact(&session, &mut trust, &network, &action, &grant)
        .unwrap();
    assert!(accepted == review);
    let other_directory = root.join("wrong-wallet");
    drop(
        ProtectedSetup::create(
            &other_directory,
            [0x70; 32],
            Protection::Password {
                slot: SLOT,
                password: b"S06 disposable offline custody",
            },
            [0x71; 32],
            [0x72; 32],
            "S06 unrelated wallet",
        )
        .unwrap(),
    );
    let (other, other_session) = NativeWallet::begin_open(&other_directory, [0x70; 32])
        .unwrap()
        .open_methods(credential())
        .unwrap();
    assert!(
        other
            .open_recipient_trust(&other_session, credential(), &worker, worker_hash)
            .is_err()
    );
    assert!(
        native
            .recipient_contact_display(&other_session, &trust, &network, &action)
            .is_err()
    );
    other.close().unwrap();
    assert!(
        native
            .accept_recipient_contact(&session, &mut trust, &network, &action, &grant)
            .unwrap()
            == review
    );
    let mut altered = review.clone();
    altered.destination_hex = hex::encode(public_owner(19));
    assert!(
        native
            .recipient_acceptance_original(
                &session,
                &mut trust,
                &network,
                &token,
                [0x41; 32],
                &altered,
                "selected recipient",
                &first_history
            )
            .is_err()
    );
    assert!(
        native
            .recipient_acceptance_original(
                &session,
                &mut trust,
                &network,
                &token,
                [0x42; 32],
                &review,
                "selected recipient",
                &first_history
            )
            .is_err()
    );
    let second = signed(
        &issuer,
        context,
        2,
        bundle_id(&first),
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let second_history = vec![cec_api::encode(&first), cec_api::encode(&second)];
    native
        .maintain_recipient_contact(
            &session,
            &mut trust,
            &network,
            &token,
            &contact,
            "ignored routine nickname",
            &second_history,
        )
        .unwrap();
    let changed = signed(
        &issuer,
        context,
        3,
        bundle_id(&second),
        public_owner(19),
        issued,
        until,
        &delivery,
        &recovery,
    );
    let changed_history = vec![
        cec_api::encode(&first),
        cec_api::encode(&second),
        cec_api::encode(&changed),
    ];
    assert!(
        native
            .maintain_recipient_contact(
                &session,
                &mut trust,
                &network,
                &token,
                &contact,
                "selected recipient",
                &changed_history
            )
            .is_err()
    );
    let change = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x43; 32],
            &contact,
            "selected recipient",
            &changed_history,
        )
        .unwrap();
    let (changed_review, state) = native
        .recipient_contact_display(&session, &trust, &network, &change)
        .unwrap();
    assert!(state == ContactAcceptanceState::RequiresNewAcceptance);
    let grant = native
        .approve(&session, change.authorization_preview())
        .unwrap();
    native
        .accept_recipient_contact(&session, &mut trust, &network, &change, &grant)
        .unwrap();
    native
        .mutate_personal_records(
            &session,
            &records,
            &PersonalMutation {
                request_id: [0x56; 32],
                record_id: [0x52; 32],
                expected_parent: Some(metadata_revision),
                value: None,
            },
        )
        .unwrap();
    assert!(
        native
            .search_contacts(&session, &records, "selected recipient", false, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .unwrap()
            .unwrap()
            .bundle_generation,
        3
    );
    assert!(
        native
            .recipient_acceptance_original(
                &session,
                &mut trust,
                &network,
                &token,
                [0x41; 32],
                &review,
                "selected recipient",
                &first_history
            )
            .unwrap()
            == review
    );
    // A separate signed root with the same nickname/destination still requires
    // its own first-use approval. Genuine signed equivocation then stays an
    // explicit conflict, independently of the main accepted recipient.
    let control_history = vec![cec_api::encode(&valid_control)];
    let control_action = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x58; 32],
            &control_root,
            "selected recipient",
            &control_history,
        )
        .unwrap();
    let (_, control_state) = native
        .recipient_contact_display(&session, &trust, &network, &control_action)
        .unwrap();
    assert!(control_state == ContactAcceptanceState::Unaccepted);
    let control_grant = native
        .approve(&session, control_action.authorization_preview())
        .unwrap();
    native
        .accept_recipient_contact(
            &session,
            &mut trust,
            &network,
            &control_action,
            &control_grant,
        )
        .unwrap();
    let control_second = signed(
        &control,
        context,
        2,
        bundle_id(&valid_control),
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    native
        .maintain_recipient_contact(
            &session,
            &mut trust,
            &network,
            &token,
            &control_root,
            "selected recipient",
            &[
                cec_api::encode(&valid_control),
                cec_api::encode(&control_second),
            ],
        )
        .unwrap();
    let contradiction = signed(
        &control,
        context,
        2,
        bundle_id(&valid_control),
        public_owner(19),
        issued,
        until,
        &delivery,
        &recovery,
    );
    assert!(matches!(
        native.maintain_recipient_contact(
            &session,
            &mut trust,
            &network,
            &token,
            &control_root,
            "selected recipient",
            &[
                cec_api::encode(&valid_control),
                cec_api::encode(&contradiction)
            ]
        ),
        Err(WalletError::ContactConflicted)
    ));
    assert!(matches!(
        native.recipient_contact(&session, &mut trust, &network, &token, &control_root),
        Err(WalletError::ContactConflicted)
    ));
    // Availability is distinct from absence/refusal. Pin a fresh byte-identical
    // copy of the genuine worker, then make only that disposable copy
    // unexecutable while no child runs. Its unavailable transport cannot clear
    // or recreate accepted trust. The original immutable worker is untouched.
    drop(trust);
    let unavailable_worker = root.join("unavailable-contact-worker");
    fs::copy(&worker, &unavailable_worker).unwrap();
    fs::set_permissions(&unavailable_worker, fs::Permissions::from_mode(0o500)).unwrap();
    let mut unavailable = native
        .open_recipient_trust(&session, credential(), &unavailable_worker, worker_hash)
        .unwrap();
    fs::set_permissions(&unavailable_worker, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(matches!(
        native.recipient_contact(&session, &mut unavailable, &network, &token, &contact),
        Err(WalletError::ContactUnavailable)
    ));
    drop(unavailable);
    let mut trust = native
        .open_recipient_trust(&session, credential(), &worker, worker_hash)
        .unwrap();
    assert_eq!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .unwrap()
            .unwrap()
            .bundle_generation,
        3
    );
    let stale = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x44; 32],
            &contact,
            "selected recipient",
            &changed_history,
        )
        .unwrap();
    network.select(random(), [2; 32]).unwrap();
    network.select(random(), [1; 32]).unwrap();
    assert!(
        native
            .recipient_contact_display(&session, &trust, &network, &stale)
            .is_err()
    );
    let token = network.token().unwrap();
    let pending = native
        .recipient_contact_preview(
            &session,
            &mut trust,
            &network,
            &token,
            [0x59; 32],
            &contact,
            "selected recipient",
            &changed_history,
        )
        .unwrap();
    let pending_grant = native
        .approve(&session, pending.authorization_preview())
        .unwrap();
    let cold = Cold {
        directory: directory.clone(),
        network: context.network,
        config: context.configuration,
        profile: context.profile,
        genesis: context.genesis,
        original: review.clone(),
        current: changed_review,
        history: first_history.clone(),
        label: "selected recipient".into(),
    };
    put(&root.join("cold.json"), &serde_json::to_vec(&cold).unwrap());
    let (mut external, external_session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mut external_network = NativeNetwork::open_saved(
        &directory,
        VAULT,
        credential(),
        configuration(context),
        None,
    )
    .unwrap();
    external_network
        .attach_native(&external, &external_session)
        .unwrap();
    let external_token = external_network.token().unwrap();
    assert!(
        native
            .recipient_contact(
                &session,
                &mut trust,
                &external_network,
                &external_token,
                &contact
            )
            .is_err()
    );
    external_network.select(random(), [2; 32]).unwrap();
    external_network.select(random(), [1; 32]).unwrap();
    // The original token's local generation did not change. Authenticated
    // snapshot comparison still refuses this independent A -> B -> A writer.
    assert!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .is_err()
    );
    assert!(
        native
            .accept_recipient_contact(&session, &mut trust, &network, &pending, &pending_grant)
            .is_err()
    );
    drop(external_network);
    let mutation = external
        .preview_method(
            &external_session,
            random(),
            MethodChange::AddPassword {
                slot: [0x57; 16],
                password: b"S06 independent CURRENT addition",
            },
        )
        .unwrap();
    external
        .change_method(&external_session, &mutation, credential())
        .unwrap();
    external.close().unwrap();
    assert!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .is_err()
    );
    assert!(
        native
            .accept_recipient_contact(&session, &mut trust, &network, &pending, &pending_grant)
            .is_err()
    );
    assert!(
        native
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        native
            .recipient_contact(&session, &mut trust, &network, &token, &contact)
            .is_err()
    );
    assert!(
        native
            .accept_recipient_contact(&session, &mut trust, &network, &pending, &pending_grant)
            .is_err()
    );
    drop(trust);
    drop(records);
    native.close().unwrap();
    drop(network);
    cold_child(&root, &worker, worker_hash, "recipient_trust_cold");
    // Terminal corruption control: retain the healthy ciphertext separately,
    // alter the closed original index at its VALID owning path, preserve file
    // modes, and never restore/reset that failed root.
    let originals = root.join("tamper-original-ciphertext");
    mkdir(&originals);
    let objects = directory.join("account/wallet/indexed-objects-v2/objects");
    let mut count = 0;
    let mut physical_objects = BTreeSet::new();
    for entry in fs::read_dir(&objects).unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let path = entry.path();
        let metadata = fs::metadata(&path).unwrap();
        // Immutable publication retains aliases. Alter each actual ciphertext
        // once, rather than undoing the corruption through its second path.
        if !physical_objects.insert((metadata.dev(), metadata.ino())) {
            continue;
        }
        let permissions = metadata.permissions();
        fs::copy(&path, originals.join(entry.file_name())).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        assert!(!bytes.is_empty());
        let interior = bytes.len() / 2;
        bytes[interior] ^= 1;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        fs::set_permissions(&path, permissions).unwrap();
        count += 1;
    }
    assert!(count > 0);
    let selected = directory.join("account/keyring/current-head");
    let selected_bytes = fs::read(&selected).unwrap();
    cold_child(
        &root,
        &worker,
        worker_hash,
        "recipient_trust_ciphertext_refusal",
    );
    assert!(fs::read(&selected).unwrap() == selected_bytes);
}

#[test]
#[ignore = "only the fresh parent invokes this isolated cold process"]
fn recipient_trust_cold() {
    let cold: Cold =
        serde_json::from_slice(&fs::read(env_path("CEC_S06_COLD_CASE")).unwrap()).unwrap();
    assert!(
        NativeWallet::begin_open(&cold.directory, VAULT)
            .unwrap()
            .open_methods(Credential::Password {
                slot: SLOT,
                password: b"wrong"
            })
            .is_err()
    );
    let mut network = NativeNetwork::open_saved(
        &cold.directory,
        VAULT,
        credential(),
        configuration(cold.context()),
        None,
    )
    .unwrap();
    let (mut native, session) = NativeWallet::begin_open(&cold.directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&native, &session).unwrap();
    let token = network.token().unwrap();
    let worker = pinned("CEC_S06_CONTACT_WORKER", "CEC_S06_CONTACT_WORKER_SHA256");
    let mut trust = native
        .open_recipient_trust(
            &session,
            credential(),
            &worker,
            env_id("CEC_S06_CONTACT_WORKER_SHA256"),
        )
        .unwrap();
    assert!(
        native
            .recipient_acceptance_original(
                &session,
                &mut trust,
                &network,
                &token,
                [0x41; 32],
                &cold.original,
                &cold.label,
                &cold.history
            )
            .unwrap()
            == cold.original
    );
    let current = native
        .recipient_contact(
            &session,
            &mut trust,
            &network,
            &token,
            &cold.current.root_hex,
        )
        .unwrap()
        .unwrap();
    assert_eq!(current.bundle_generation, cold.current.bundle_generation);
    assert_eq!(current.bundle_id_hex, cold.current.bundle_id_hex);
    native
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(
        native
            .recipient_contact(
                &session,
                &mut trust,
                &network,
                &token,
                &cold.current.root_hex
            )
            .is_err()
    );
    drop(trust);
    native.close().unwrap();
}

#[test]
#[ignore = "only the fresh parent invokes this terminal corruption control"]
fn recipient_trust_ciphertext_refusal() {
    let cold: Cold =
        serde_json::from_slice(&fs::read(env_path("CEC_S06_COLD_CASE")).unwrap()).unwrap();
    let (native, session) = NativeWallet::begin_open(&cold.directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let worker = pinned("CEC_S06_CONTACT_WORKER", "CEC_S06_CONTACT_WORKER_SHA256");
    // The index may authenticate selected metadata eagerly and tree rows on
    // use. Either boundary must refuse the corrupt selected contact; successful
    // absence is never an acceptable corruption observation.
    if let Ok(mut trust) = native.open_recipient_trust(
        &session,
        credential(),
        &worker,
        env_id("CEC_S06_CONTACT_WORKER_SHA256"),
    ) {
        let mut network = NativeNetwork::open_saved(
            &cold.directory,
            VAULT,
            credential(),
            configuration(cold.context()),
            None,
        )
        .unwrap();
        network.attach_native(&native, &session).unwrap();
        let token = network.token().unwrap();
        assert!(
            native
                .recipient_contact(
                    &session,
                    &mut trust,
                    &network,
                    &token,
                    &cold.current.root_hex
                )
                .is_err()
        );
        assert!(
            native
                .recipient_acceptance_original(
                    &session,
                    &mut trust,
                    &network,
                    &token,
                    [0x41; 32],
                    &cold.original,
                    &cold.label,
                    &cold.history
                )
                .is_err()
        );
    }
    native.close().unwrap();
}

/// Reuse the existing offline native initialization, without enrolling a policy,
/// starting an actor or attaching a provider. All signer identities are fresh.
fn s08_initialize_payer(directory: &Path, env: &SetupEnvironment<'_>, ordinal: u8) {
    let mut custody = ProtectedSetup::create(
        directory,
        VAULT,
        Protection::Password {
            slot: SLOT,
            password: b"S06 disposable offline custody",
        },
        random(),
        random(),
        "S08 offline request payer",
    )
    .unwrap();
    let context = AccountContext::from_setup(env);
    let binding = AccountBinding {
        backend: BackendReference {
            opaque_id: [ordinal; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    custody
        .initialize(
            credential(),
            &binding,
            &CreateWallet {
                command_id: [ordinal; 16],
                directory: directory.join("account"),
                transport: TransportMode::Off,
            },
            env,
        )
        .unwrap();
    drop(custody);
    // The advisory owner creates its existing CURRENT metadata transition before
    // acquiring the final session/network/trust capabilities below.
    let (mut metadata, session) = NativeWallet::begin_open(directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    drop(
        metadata
            .open_personal_records(&session, credential())
            .unwrap(),
    );
    metadata.close().unwrap();
}

#[test]
fn normal_native_s08_signed_request_two_payer_unapproved_intake() {
    use cec_crypto::{
        pndr_contacts::{FixedRequestBody, PayerRule, RequestContext},
        pndr_nd1::{Context, Purpose},
    };
    use std::cell::Cell;

    let base = std::env::var_os("CEC_S08_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| env_path("CEC_S06_ROOT"));
    assert!(base.is_absolute());
    let root = base.join(format!(
        "normal-s08-intake-{}-{}",
        std::process::id(),
        hex::encode(random())
    ));
    mkdir(&root);
    let helper = pinned("CEC_S06_HELPER", "CEC_S06_HELPER_SHA256");
    let worker = pinned("CEC_S06_CONTACT_WORKER", "CEC_S06_CONTACT_WORKER_SHA256");
    let worker_hash = env_id("CEC_S06_CONTACT_WORKER_SHA256");
    let (genesis, engine, blocks) = genesis_fixture(&root, &helper);
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 0,
        archive_worker: ArchiveWorkerPin {
            path: root.join("unused-archive-worker"),
            sha256: [0x31; 32],
        },
    };
    let context = AccountContext::from_setup(&env);
    let expected_delivery = Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let issuer = ContactIssuer::generate().unwrap();
    let root_key = issuer.public_key();
    let contact = hex::encode(root_key.contact_exchange_bytes());
    let delivery = xwing_public();
    let recovery = xwing_public();
    let destination = public_owner(17);
    let issued = time() - 1;
    let until = issued + 3600;
    let package = signed(
        &issuer,
        context,
        1,
        [0; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let body = FixedRequestBody {
        context: RequestContext {
            network: context.network,
            config: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
        },
        requester: root_key,
        payer_rule: PayerRule::AnyPayer,
        receiving_bundle_id: bundle_id(&package),
        receiving_bundle_generation: 1,
        receiving_policy_commitment: [9; 32],
        destination,
        asset: NATIVE,
        amount: 42,
        memo: b"public request terms; no approval".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: issued,
        expires_at: until,
    };
    let signed_request = issuer.sign_fixed_request(body.clone()).unwrap();
    let signed_bytes = signed_request.encode().unwrap();
    let mut restricted = body.clone();
    restricted.request_id = FixedRequestBody::unpredictable_id().unwrap();
    restricted.payer_rule =
        PayerRule::RestrictedPayer(ContactIssuer::generate().unwrap().public_key());
    let restricted = issuer
        .sign_fixed_request(restricted)
        .unwrap()
        .encode()
        .unwrap();
    let mut foreign_context = context;
    foreign_context.genesis[0] ^= 1;
    let foreign_package = signed(
        &issuer,
        foreign_context,
        1,
        [0; 32],
        destination,
        issued,
        until,
        &delivery,
        &recovery,
    );
    let mut invalid_package = package.clone();
    let last = invalid_package.len() - 1;
    invalid_package[last] ^= 1;

    // Each protected allocation independently derives its own payer contact key.
    // Both inspect the same immutable signed request and independent recipient
    // expectations. No request bytes are rewritten to fit either payer.
    for ordinal in [0x71, 0x72] {
        let directory = root.join(format!("payer-{ordinal}"));
        s08_initialize_payer(&directory, &env, ordinal);
        let mut custody = ProtectedSetup::open(&directory, VAULT, credential()).unwrap();
        let mut network =
            NativeNetwork::open(&mut custody, credential(), configuration(context)).unwrap();
        drop(custody);
        let (native, session) = NativeWallet::begin_open(&directory, VAULT)
            .unwrap()
            .open_methods(credential())
            .unwrap();
        network.attach_native(&native, &session).unwrap();
        let token = network.token().unwrap();
        let mut trust = native
            .open_recipient_trust(&session, credential(), &worker, worker_hash)
            .unwrap();
        assert!(
            native
                .recipient_contact(&session, &mut trust, &network, &token, &contact)
                .unwrap()
                .is_none()
        );
        let proposal = native
            .inspect_fixed_request(
                &session,
                &mut trust,
                &network,
                &token,
                &signed_bytes,
                root_key,
                &expected_delivery,
                destination,
                &package,
            )
            .unwrap();
        let published = proposal
            .publish(&native, &session, &mut trust, &network, |data| {
                assert!(data.request().body() == &body);
                assert_eq!(data.receiving().destination(), destination);
                (
                    data.request().encode().unwrap(),
                    data.receiving().export().to_vec(),
                )
            })
            .unwrap();
        assert_eq!(published.0.as_slice(), signed_bytes.as_slice());
        assert_eq!(published.1, package);
        // Native inspection creates no S06 acceptance. The user still needs the
        // explicit recipient acceptance action before any financial proposal.
        assert!(
            native
                .recipient_contact(&session, &mut trust, &network, &token, &contact)
                .unwrap()
                .is_none()
        );
        for (request, bundle) in [
            (restricted.as_slice(), package.as_slice()),
            (signed_bytes.as_slice(), invalid_package.as_slice()),
            (signed_bytes.as_slice(), foreign_package.as_slice()),
        ] {
            assert!(
                native
                    .inspect_fixed_request(
                        &session,
                        &mut trust,
                        &network,
                        &token,
                        request,
                        root_key,
                        &expected_delivery,
                        destination,
                        bundle,
                    )
                    .is_err()
            );
        }
        let published_late = Cell::new(false);
        network.select(random(), [2; 32]).unwrap();
        network.select(random(), [1; 32]).unwrap();
        assert!(
            proposal
                .publish(&native, &session, &mut trust, &network, |_| published_late
                    .set(true))
                .is_err()
        );
        assert!(!published_late.get());
        let token = network.token().unwrap();
        let proposal = native
            .inspect_fixed_request(
                &session,
                &mut trust,
                &network,
                &token,
                &signed_bytes,
                root_key,
                &expected_delivery,
                destination,
                &package,
            )
            .unwrap();
        assert!(
            native
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap()
        );
        assert!(
            proposal
                .publish(&native, &session, &mut trust, &network, |_| published_late
                    .set(true))
                .is_err()
        );
        assert!(!published_late.get());
        assert!(
            native
                .inspect_fixed_request(
                    &session,
                    &mut trust,
                    &network,
                    &token,
                    &signed_bytes,
                    root_key,
                    &expected_delivery,
                    destination,
                    &package,
                )
                .is_err()
        );
        drop(trust);
        native.close().unwrap();
        drop(network);
    }
    assert_eq!(env.genesis.ledger().height(), 0);
}
