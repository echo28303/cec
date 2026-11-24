//! Normal-library S08 actor owner. The separate private fixture preparer calls
//! actual enrollment APIs; this process links cec-wallet without fault features.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-send-candidate"
))]
use cec_crypto::{
    pndr_contacts::{ContactIssuer, ContactPublicKey, SignedFixedRequest},
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_network::{
        InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault,
    },
    native_session::NativeWallet,
    pndr_api::{Command as Request, FixedPayerRule, FixedRequestState, Response},
    pndr_owner_runtime::OwnerRuntimeConfig,
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    runtime_client::{RetainedCommand, RuntimeClient},
    runtime_ipc::TypedRuntimeCommand,
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
type Id = [u8; 32];
#[derive(Deserialize)]
struct Owner {
    source: PathBuf,
    vault_id: Id,
    slot: [u8; 16],
    command: [u8; 16],
    backend: cec_wallet_catalog::BackendReference,
    network: Id,
    configuration: Id,
    profile: Id,
    genesis: Id,
    receive_root: Id,
    destination: Id,
    issued_at: u64,
    valid_until: u64,
    history_target: u64,
}
#[derive(Serialize, Deserialize)]
struct Originals {
    any_command: String,
    restricted_command: String,
    any: Vec<u8>,
    restricted: Vec<u8>,
    payer_a: Id,
    payer_b: Id,
    expires: u64,
}
fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S08_FRESH_ROOT").expect("FRESH_PRIVATE_LAUNCHER_REQUIRED"))
}
fn followup_case() -> bool {
    std::env::var("CEC_S08_REQUEST_CASE").as_deref() == Ok("followup-01")
}
fn followup_serial() -> u8 {
    match std::env::var("CEC_S08_FOLLOWUP_SERIAL").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("1") => 1,
        Ok("2") => 2,
        Ok("3") => 3,
        _ => panic!("EXPLICIT_AUTHORIZED_FOLLOWUP_SERIAL_REQUIRED"),
    }
}
fn case_root() -> PathBuf {
    if followup_case() {
        root().join(match followup_serial() {
            3 => "followup-03",
            2 => "followup-02",
            _ => "followup-01",
        })
    } else {
        root()
    }
}
fn id(v: &Value) -> Id {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn owner() -> Owner {
    serde_json::from_slice(&fs::read(root().join("owner.json")).unwrap()).unwrap()
}
fn credential<'a>(f: &Owner, password: &'a [u8]) -> Credential<'a> {
    Credential::Password {
        slot: f.slot,
        password,
    }
}
fn binding(f: &Owner) -> AccountBinding {
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: f.backend.opaque_id,
            version: f.backend.version,
            genesis: f.backend.genesis,
            configuration: f.backend.configuration,
            profile: f.backend.profile,
        },
        context: AccountContext {
            network: f.network,
            configuration: f.configuration,
            profile: f.profile,
            genesis: f.genesis,
        },
    }
}
fn role(name: &str) -> (PathBuf, Id) {
    let roles: Value =
        serde_json::from_slice(&fs::read(std::env::var_os("CEC_S01B_ROLES").unwrap()).unwrap())
            .unwrap();
    let r = &roles["roles"][name];
    (r["path"].as_str().unwrap().into(), id(&r["sha256_hex"]))
}
fn genesis() -> Arc<cec_abci::genesis::ApplicationGenesis> {
    let r = root();
    let auth = fs::read(r.join("native/pndr-local-authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&auth).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&r.join("native/profile")).unwrap();
    let g = cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local(
        &role("helper").0,
        &r.join("native/public/engine-genesis.json"),
        id(&permit["engine_genesis_sha256_hex"]),
        id(&permit["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &auth,
    )
    .unwrap();
    assert_eq!(g.ledger().staking().unwrap().config().epoch_blocks(), 5);
    Arc::new(g)
}
fn open(
    f: &Owner,
    g: Arc<cec_abci::genesis::ApplicationGenesis>,
) -> (NativeWallet, cec_wallet::native_session::Session) {
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let r = root();
    let (archive, sha) = role("archive");
    let helper = role("helper").0;
    let env = SetupEnvironment {
        genesis: g,
        history_helper: &helper,
        engine_genesis: &r.join("native/public/engine-genesis.json"),
        history_blocks: &r.join("native/public/blocks"),
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256: sha,
        },
    };
    let request = CreateWallet {
        command_id: f.command,
        directory: f.source.join("account"),
        transport: TransportMode::Off,
    };
    let (mut wallet, session) = NativeWallet::begin_open(&f.source, f.vault_id)
        .unwrap()
        .open(credential(f, &password), &binding(f), &request, &env)
        .expect("ACTUAL_SELECTED_ENROLLED_OWNER");
    let config: OwnerRuntimeConfig =
        serde_json::from_slice(&fs::read(r.join("runtime.json")).unwrap()).unwrap();
    wallet
        .start(&session, config, Instant::now() + Duration::from_secs(120))
        .expect("NORMAL_PUBLISHED_ACTOR_START");
    (wallet, session)
}
fn client(
    wallet: &NativeWallet,
    session: &cec_wallet::native_session::Session,
    f: &Owner,
    cold: bool,
) -> RuntimeClient {
    let path = f.source.join("account/runtime-client");
    if cold {
        assert!(path.is_dir(), "COLD_ORIGINAL_CLIENT_STATE_REQUIRED");
    } else {
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    }
    wallet
        .runtime_client(session, &root().join("o"), &path)
        .unwrap()
}
use std::os::unix::fs::DirBuilderExt;
fn typed(operation: Request) -> TypedRuntimeCommand {
    TypedRuntimeCommand::ContactPayment { operation }
}
fn read(client: &RuntimeClient, operation: Request) -> Response {
    let retained = client.retain(typed(operation)).unwrap();
    let result = client.deliver_once(&retained).unwrap();
    assert!(result.valid_for(retained.command()));
    result
        .contact_payment
        .expect("EXCLUSIVE_TYPED_REQUEST_RESPONSE")
}
fn safe_response(label: &str, response: &cec_wallet::runtime_ipc::RuntimeResponse) {
    eprintln!(
        "S08_REQUEST_RESPONSE phase={} status={} error={}",
        label,
        serde_json::to_string(&response.status).unwrap(),
        serde_json::to_string(&response.error_code).unwrap()
    );
}
fn safe_timeout_status(client: &RuntimeClient) {
    match client.status_details() {
        Ok(status) => eprintln!(
            "S08_REQUEST_TIMEOUT paused={} pending={} sync={}",
            status.paused,
            status.pending_commands,
            serde_json::to_string(&status.sync_phase).unwrap()
        ),
        Err(_) => eprintln!("S08_REQUEST_TIMEOUT status_unavailable"),
    }
}
fn create(
    wallet: &NativeWallet,
    session: &cec_wallet::native_session::Session,
    client: &RuntimeClient,
    command: String,
    rule: FixedPayerRule,
    amount: u64,
    memo: &str,
    until: u64,
) -> RetainedCommand {
    let retained = client
        .retain_fixed_payment_request(
            command,
            rule,
            hex::encode(cec_nam::note::NATIVE),
            amount,
            memo.into(),
            until,
        )
        .unwrap();
    let preview = wallet.preview_command(session, retained.command()).unwrap();
    let authorization = wallet.approve(session, &preview).unwrap();
    let response = client
        .deliver_once_authorized(&retained, &authorization)
        .expect("NORMAL_NATIVE_CONSENT_CREATE");
    safe_response("create", &response);
    assert!(response.valid_for(retained.command()));
    if response.status == cec_wallet::runtime_ipc::ResponseStatus::Unknown {
        // A lost/late delivery reply never permits another ID or a changed
        // original. Query the exact retained command before any continuation.
        if let TypedRuntimeCommand::ContactPayment {
            operation:
                Request::CreateFixedRequest {
                    command_id,
                    payer_rule,
                    amount,
                    memo,
                    valid_until,
                    ..
                },
        } = retained.command()
        {
            return query_existing_creation(
                wallet,
                session,
                client,
                command_id,
                payer_rule.clone(),
                *amount,
                memo,
                *valid_until,
            );
        }
        panic!("UNKNOWN_CREATE_REQUIRES_EXACT_RETAINED_ORIGINAL");
    }
    assert!(
        response.status == cec_wallet::runtime_ipc::ResponseStatus::Accepted
            && response.error_code.is_none()
            && matches!(
                response.contact_payment,
                Some(Response::FixedRequest { .. })
            ),
        "CREATE_REQUIRES_ACTUAL_ACCEPTED_FIXED_REQUEST"
    );
    retained
}
fn retained_client_request(f: &Owner, command: &str) -> bool {
    match fs::symlink_metadata(
        f.source
            .join("account/runtime-client")
            .join(format!("{command}.request.json")),
    ) {
        Ok(metadata) => {
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => panic!("ORIGINAL_CLIENT_REQUEST_METADATA_UNAVAILABLE"),
    }
}
fn query_existing_creation(
    wallet: &NativeWallet,
    session: &cec_wallet::native_session::Session,
    client: &RuntimeClient,
    command: &str,
    rule: FixedPayerRule,
    amount: u64,
    memo: &str,
    expires: u64,
) -> RetainedCommand {
    let retained = client
        .load(command)
        .expect("EXISTING_ORIGINAL_CLIENT_CREATION_REQUIRED");
    let expected = typed(Request::CreateFixedRequest {
        command_id: command.into(),
        payer_rule: rule,
        asset_hex: hex::encode(cec_nam::note::NATIVE),
        amount,
        memo: memo.into(),
        valid_until: expires,
        receiving_policy_commitment_hex: None,
    });
    assert!(
        serde_json::to_vec(retained.command()).unwrap() == serde_json::to_vec(&expected).unwrap(),
        "EXACT_ORIGINAL_CREATE_TERMS_REQUIRED"
    );
    let response = client
        .query_original(&retained)
        .expect("QUERY_ORIGINAL_BEFORE_ANY_NEW_ACTION");
    assert!(response.valid_for(&typed(Request::Query {
        command_id: command.into()
    })));
    safe_response("original_query", &response);
    let pending = match &response.contact_payment {
        Some(Response::FixedRequest { request }) => match request.state {
            FixedRequestState::Pending => true,
            FixedRequestState::Retained => false,
            FixedRequestState::SigningUnknown => {
                panic!("ORIGINAL_SIGNING_UNKNOWN_FORBIDS_SECOND_SIGNATURE")
            }
        },
        _ => panic!("ORIGINAL_UNKNOWN_MUST_NOT_BE_RESENT"),
    };
    if pending {
        let preview = wallet.preview_command(session, retained.command()).unwrap();
        let authorization = wallet.approve(session, &preview).unwrap();
        let retry = client
            .retry_original_fixed_request_authorized(&retained, &authorization)
            .expect("EXACT_EXISTING_CREATE_WITH_CURRENT_NATIVE_CONSENT");
        safe_response("same_original_retry", &retry);
        assert!(retry.valid_for(retained.command()));
    }
    retained
}
fn wait_export(client: &RuntimeClient, command: &str) -> Vec<u8> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let response = client.command_status(command).unwrap();
        if !matches!(
            response.status,
            cec_wallet::runtime_ipc::ResponseStatus::Accepted
                | cec_wallet::runtime_ipc::ResponseStatus::Observed
        ) {
            safe_response("query_refused_or_unknown", &response);
            safe_timeout_status(client);
            panic!("QUERY_MUST_OBSERVE_ACTUAL_FIXED_ORIGINAL");
        }
        assert!(
            matches!(
                response.contact_payment,
                Some(Response::FixedRequest { .. })
            ),
            "QUERY_REQUIRES_FIXED_REQUEST_VARIANT"
        );
        if let Some(Response::FixedRequest { request }) = &response.contact_payment {
            match request.state {
                FixedRequestState::Retained => break,
                FixedRequestState::Pending => (),
                // During this still-running create, the durable dispatch
                // marker can precede its one original worker result.
                FixedRequestState::SigningUnknown => (),
            }
        }
        if Instant::now() >= end {
            safe_response("wait_timeout", &response);
            if let Some(Response::FixedRequest { request }) = &response.contact_payment {
                eprintln!(
                    "S08_REQUEST_TIMEOUT request_state={}",
                    serde_json::to_string(&request.state).unwrap()
                );
            }
            safe_timeout_status(client);
            panic!("BOUNDED_ACTUAL_REQUEST_SIGN_PERSIST");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    match read(
        client,
        Request::ExportFixedRequest {
            command_id: command.into(),
        },
    ) {
        Response::FixedRequestExport {
            signed_request_b64, ..
        } => cec_api::decode(
            &signed_request_b64,
            cec_crypto::pndr_contacts::FIXED_REQUEST_LEN,
        )
        .unwrap(),
        _ => panic!("EXACT_TYPED_SIGNED_EXPORT"),
    }
}
/// Same actual exported signature and receiving package cross the normal native
/// trust boundary for two independently protected payer identities. No payer
/// policy enrollment, service, financial actor, proof or command is selected.
fn native_intake_two_payers(
    f: &Owner,
    g: Arc<cec_abci::genesis::ApplicationGenesis>,
    signed: &[u8],
    package: &[u8],
) {
    let r = root();
    let payer_root = case_root().join("payers");
    if !payer_root.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&payer_root)
            .unwrap();
    }
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let helper = role("helper").0;
    let engine = r.join("native/public/engine-genesis.json");
    let history = r.join("native/public/blocks");
    let (archive, archive_sha) = role("archive");
    let env = SetupEnvironment {
        genesis: g,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &history,
        original_height: 0,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256: archive_sha,
        },
    };
    let context = AccountContext::from_setup(&env);
    let delivery = Context::new(
        f.network,
        f.configuration,
        f.profile,
        f.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let issuer = ContactPublicKey::parse(f.receive_root).unwrap();
    let parsed = SignedFixedRequest::parse(signed).unwrap();
    let (worker, sha) = role("contact");
    for ordinal in [0x91u8, 0x92] {
        let directory = payer_root.join(format!("payer-{ordinal}"));
        let slot = [ordinal; 16];
        let initialize_command = [ordinal; 16];
        let backend_id = [ordinal; 32];
        let intent_path = payer_root.join(format!("payer-{ordinal}-intent.json"));
        let (vault_id, allocation, namespace) = if intent_path.exists() {
            let intent: Value = serde_json::from_slice(&fs::read(&intent_path).unwrap()).unwrap();
            assert_eq!(
                intent["source"].as_str().unwrap(),
                directory.to_str().unwrap()
            );
            assert_eq!(intent["slot"], serde_json::json!(slot));
            assert_eq!(
                intent["initialize_command"],
                serde_json::json!(initialize_command)
            );
            assert_eq!(intent["backend_id"], serde_json::json!(backend_id));
            assert_eq!(
                intent["context"],
                serde_json::json!({"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis})
            );
            assert_eq!(intent["original_height"], 0);
            (
                serde_json::from_value::<Id>(intent["vault_id"].clone()).unwrap(),
                serde_json::from_value::<Id>(intent["allocation_command"].clone()).unwrap(),
                serde_json::from_value::<Id>(intent["namespace"].clone()).unwrap(),
            )
        } else {
            assert!(
                !directory.exists(),
                "PAYER_CUSTODY_WITHOUT_INTENT_FORBIDS_REPLACEMENT"
            );
            let vault_id = cec_crypto::pndr_contacts::FixedRequestBody::unpredictable_id().unwrap();
            let allocation =
                cec_crypto::pndr_contacts::FixedRequestBody::unpredictable_id().unwrap();
            let namespace =
                cec_crypto::pndr_contacts::FixedRequestBody::unpredictable_id().unwrap();
            let mut intent = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&intent_path)
                .unwrap();
            intent.write_all(&serde_json::to_vec(&serde_json::json!({"source":directory,"vault_id":vault_id,"slot":slot,
                "allocation_command":allocation,"namespace":namespace,"initialize_command":initialize_command,
                "context":{"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis},
                "backend_id":backend_id,"original_height":0})).unwrap()).unwrap();
            intent.sync_all().unwrap();
            (vault_id, allocation, namespace)
        };
        let current = || Credential::Password {
            slot,
            password: password.as_slice(),
        };
        let mut custody = if directory.exists() {
            ProtectedSetup::open(&directory, vault_id, current()).expect("SAME_PAYER_CUSTODY_ONLY")
        } else {
            ProtectedSetup::create(
                &directory,
                vault_id,
                Protection::Password {
                    slot,
                    password: password.as_slice(),
                },
                allocation,
                namespace,
                "S08 actual export intake payer",
            )
            .unwrap()
        };
        let binding = AccountBinding {
            context,
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [ordinal; 32],
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
        };
        let initialized = custody
            .initialize(
                current(),
                &binding,
                &CreateWallet {
                    command_id: [ordinal; 16],
                    directory: directory.join("account"),
                    transport: TransportMode::Off,
                },
                &env,
            )
            .expect("SAME_CONTEXT_PAYER_INITIALIZATION_WITH_ZERO_HEADERS");
        assert_eq!(initialized.verified_height, 0);
        let mut network = NativeNetwork::open_read_only(
            &custody,
            NetworkConfiguration::new(
                vec![InstalledNetwork {
                    id: [0x71; 32],
                    label: "S08 actual signed request context".into(),
                    context,
                    kind: NetworkKind::Testnet,
                    enabled: true,
                    release_qualified: true,
                }],
                ReleaseDefault::PublicTestnet {
                    testnet: [0x71; 32],
                },
            )
            .unwrap(),
        )
        .unwrap();
        drop(custody);
        let (mut native, session) = NativeWallet::begin_open(&directory, vault_id)
            .unwrap()
            .open_methods(current())
            .unwrap();
        network.attach_native(&native, &session).unwrap();
        let token = network.token().unwrap();
        let mut trust = native
            .open_recipient_trust(&session, current(), &worker, sha)
            .unwrap();
        let contact = hex::encode(f.receive_root);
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
                signed,
                issuer,
                &delivery,
                f.destination,
                package,
            )
            .expect("ACTUAL_OWNER_EXPORT_NATIVE_INTAKE");
        let exact = proposal
            .publish(&native, &session, &mut trust, &network, |data| {
                let leg = data.payment_proposal();
                assert_eq!(leg.root_hex, hex::encode(f.receive_root));
                assert_eq!(leg.asset_hex, hex::encode(parsed.body().asset));
                assert_eq!(leg.amount, parsed.body().amount);
                (
                    data.request().encode().unwrap().to_vec(),
                    data.receiving().export().to_vec(),
                )
            })
            .unwrap();
        assert_eq!(exact.0, signed);
        assert_eq!(exact.1, package);
        assert!(
            native
                .recipient_contact(&session, &mut trust, &network, &token, &contact)
                .unwrap()
                .is_none()
        );
        native.lock().unwrap();
        assert!(
            proposal
                .publish(&native, &session, &mut trust, &network, |_| ())
                .is_err()
        );
        drop(trust);
        native.close().unwrap();
    }
}
fn saved() -> Originals {
    serde_json::from_slice(&fs::read(case_root().join("originals.json")).unwrap()).unwrap()
}
#[test]
#[ignore = "fresh actual provider-protected S08 original launcher only"]
fn fresh_fixed_requests_and_cold() {
    run_fixed_requests(false);
}
#[test]
#[ignore = "same protected S08 request-intent originals after bounded correction"]
fn resume_fixed_requests_from_intent() {
    run_fixed_requests(true);
}
#[test]
#[ignore = "separate authorized17/19 request pair on same retained protected owner"]
fn followup_fixed_requests_and_cold() {
    assert!(followup_case(), "EXPLICIT_SEPARATE_REQUEST_CASE_REQUIRED");
    run_fixed_requests(false);
}
fn run_fixed_requests(resume: bool) {
    let f = owner();
    assert_eq!(f.history_target, 10);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(f.issued_at <= now && now < f.valid_until);
    let checked_genesis = genesis();
    let (mut wallet, session) = open(&f, checked_genesis.clone());
    let followup = followup_case();
    let client = client(&wallet, &session, &f, resume || followup);
    let case = case_root();
    if followup {
        // Observe the old failed original without resending or changing it.
        // No public API decrypts an initial receipt, so do not infer admission
        // merely from the retained transport record or this refusal.
        let prior = match followup_serial() {
            3 => root().join("followup-02"),
            2 => root().join("followup-01"),
            _ => root(),
        };
        let old: Originals =
            serde_json::from_slice(&fs::read(prior.join("request-intent.json")).unwrap()).unwrap();
        let retained = client.load(&old.any_command).unwrap();
        let observed = client.query_original(&retained).unwrap();
        safe_response("prior_original_query_only", &observed);
        if followup_serial() == 3 {
            if let Some(Response::FixedRequest { request }) = &observed.contact_payment {
                eprintln!(
                    "S08_PRIOR_ORIGINAL request_state={}",
                    serde_json::to_string(&request.state).unwrap()
                );
            }
            // Read only: old02 may remain Pending, Retained or SigningUnknown.
            // This separately approved request case never retries that original.
        } else {
            assert!(
                observed.status == cec_wallet::runtime_ipc::ResponseStatus::Refused,
                "PRIOR_REFUSED_ORIGINAL_REQUIRED"
            );
        }
        if !case.exists() {
            fs::DirBuilder::new().mode(0o700).create(&case).unwrap();
        }
    }
    let resume = resume || case.join("request-intent.json").exists();
    let (any_amount, restricted_amount, any_memo, restricted_memo) =
        if followup && followup_serial() == 3 {
            (
                37,
                39,
                "S08 final independent AnyPayer request terms",
                "S08 final independent restricted request terms",
            )
        } else if followup && followup_serial() == 2 {
            (
                27,
                29,
                "S08 second independent follow-up AnyPayer terms",
                "S08 second independent follow-up restricted terms",
            )
        } else if followup {
            (
                17,
                19,
                "S08 separate follow-up AnyPayer terms",
                "S08 separate follow-up restricted terms",
            )
        } else {
            (7, 9, "public AnyPayer terms", "public restricted terms")
        };
    let intent = if resume {
        serde_json::from_slice::<Originals>(&fs::read(case.join("request-intent.json")).unwrap())
            .unwrap()
    } else {
        let payer_a = ContactIssuer::generate().unwrap().public_key();
        let payer_b = ContactIssuer::generate().unwrap().public_key();
        assert!(payer_a != payer_b);
        let any_command = client.new_contact_command_id().unwrap();
        let restricted_command = client.new_contact_command_id().unwrap();
        let lifetime = if followup && followup_serial() == 3 {
            3600
        } else {
            600
        };
        let expires = (now + lifetime).min(f.valid_until);
        let intent = Originals {
            any_command,
            restricted_command,
            any: vec![],
            restricted: vec![],
            payer_a: payer_a.contact_exchange_bytes(),
            payer_b: payer_b.contact_exchange_bytes(),
            expires,
        };
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(case.join("request-intent.json"))
            .unwrap();
        file.write_all(&serde_json::to_vec(&intent).unwrap())
            .unwrap();
        file.sync_all().unwrap();
        drop(file);
        intent
    };
    let payer_a = ContactPublicKey::parse(intent.payer_a).unwrap();
    let payer_b = ContactPublicKey::parse(intent.payer_b).unwrap();
    let expires = intent.expires;
    let any = if resume {
        query_existing_creation(
            &wallet,
            &session,
            &client,
            &intent.any_command,
            FixedPayerRule::AnyPayer,
            any_amount,
            any_memo,
            expires,
        )
    } else {
        create(
            &wallet,
            &session,
            &client,
            intent.any_command.clone(),
            FixedPayerRule::AnyPayer,
            any_amount,
            any_memo,
            expires,
        )
    };
    let exact = wait_export(&client, &intent.any_command);
    let signed = SignedFixedRequest::parse(&exact).unwrap();
    let issuer = ContactPublicKey::parse(f.receive_root).unwrap();
    for payer in [payer_a, payer_b] {
        signed
            .verify_for(issuer, &signed.body().context, payer, now)
            .unwrap();
    }
    let package = fs::read(root().join("receiving-package")).unwrap();
    let delivery = Context::new(
        f.network,
        f.configuration,
        f.profile,
        f.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    cec_wallet::native_requests::verify_fixed_request_proposal(
        &exact,
        issuer,
        &delivery,
        f.destination,
        &package,
        payer_a,
        now,
    )
    .unwrap();
    native_intake_two_payers(&f, checked_genesis, &exact, &package);
    let queried = client.query_original(&any).unwrap();
    assert!(queried.valid_for(&typed(Request::Query {
        command_id: intent.any_command.clone()
    })));
    assert!(
        client
            .retain_fixed_payment_request(
                intent.any_command.clone(),
                FixedPayerRule::RestrictedPayer {
                    root_hex: hex::encode(payer_a.contact_exchange_bytes())
                },
                hex::encode(cec_nam::note::NATIVE),
                any_amount,
                any_memo.into(),
                expires
            )
            .is_err(),
        "SAME_COMMAND_CANNOT_CHANGE_AUTHENTICATED_PAYER_RULE"
    );
    let restricted = if resume && retained_client_request(&f, &intent.restricted_command) {
        query_existing_creation(
            &wallet,
            &session,
            &client,
            &intent.restricted_command,
            FixedPayerRule::RestrictedPayer {
                root_hex: hex::encode(payer_a.contact_exchange_bytes()),
            },
            restricted_amount,
            restricted_memo,
            expires,
        )
    } else {
        // The explicit intent owns this still-unattempted command. A missing
        // request record with ANY attempt marker is uncertainty, never absence.
        for suffix in ["delivery.lock", "receipt.json"] {
            assert!(
                !f.source
                    .join("account/runtime-client")
                    .join(format!("{}.{suffix}", intent.restricted_command))
                    .exists(),
                "RESTRICTED_ATTEMPT_REQUIRES_ORIGINAL_QUERY"
            );
        }
        create(
            &wallet,
            &session,
            &client,
            intent.restricted_command.clone(),
            FixedPayerRule::RestrictedPayer {
                root_hex: hex::encode(payer_a.contact_exchange_bytes()),
            },
            restricted_amount,
            restricted_memo,
            expires,
        )
    };
    let restricted_bytes = wait_export(&client, &intent.restricted_command);
    let request = SignedFixedRequest::parse(&restricted_bytes).unwrap();
    request
        .verify_for(issuer, &request.body().context, payer_a, now)
        .unwrap();
    assert!(
        request
            .verify_for(issuer, &request.body().context, payer_b, now)
            .is_err()
    );
    match read(
        &client,
        Request::InspectFixedRequest {
            request_id: hex::encode(signed.body().request_id),
        },
    ) {
        Response::FixedRequest { request } => {
            assert_eq!(request.request_id, hex::encode(signed.body().request_id))
        }
        _ => panic!("TYPED_INSPECT_ORIGINAL"),
    }
    let originals = Originals {
        any: exact,
        restricted: restricted_bytes,
        ..intent
    };
    let original_bytes = serde_json::to_vec(&originals).unwrap();
    if case.join("originals.json").exists() {
        assert_eq!(
            fs::read(case.join("originals.json")).unwrap(),
            original_bytes
        );
    } else {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(case.join("originals.json"))
            .unwrap();
        file.write_all(&original_bytes).unwrap();
        file.sync_all().unwrap();
    }
    wallet.lock().unwrap();
    assert!(client.query_original(&any).is_err());
    assert!(client.query_original(&restricted).is_err());
    drop(client);
    wallet.close().unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "fresh_fixed_requests_cold",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "INDEPENDENT_COLD_PUBLISHED_OWNER");
}
#[test]
#[ignore = "parent-invoked cold original lookup only; no new signature"]
fn fresh_fixed_requests_cold() {
    let f = owner();
    let original = saved();
    let (mut wallet, session) = open(&f, genesis());
    let client = client(&wallet, &session, &f, true);
    for (command, bytes) in [
        (&original.any_command, &original.any),
        (&original.restricted_command, &original.restricted),
    ] {
        assert_eq!(&wait_export(&client, command), bytes);
        let parsed = SignedFixedRequest::parse(bytes).unwrap();
        match read(
            &client,
            Request::InspectFixedRequest {
                request_id: hex::encode(parsed.body().request_id),
            },
        ) {
            Response::FixedRequest { request } => assert_eq!(request.creation_command_id, *command),
            _ => panic!("COLD_EXACT_ORIGINAL_INSPECT"),
        }
    }
    wallet.lock().unwrap();
    drop(client);
    wallet.close().unwrap();
}
