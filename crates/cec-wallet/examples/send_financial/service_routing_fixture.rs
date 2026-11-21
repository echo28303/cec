//! Normal external host for one public history read through each real transport.
use super::*;
use cec_api::checkpoints;
use cec_core::pndr_private_routes::{self as route_wire, Binding, Manifest, Route, RouteRole};
use cec_wallet::native_network::{
    HistoryCheckpoint, HistoryRoute, ServiceOperation, ServicePurpose, ServiceRouteStatus,
    ServiceRoutes, ServiceTransport,
};
use cec_wallet::pndr_owner_runtime::{ArchiveCodecSettings, PinnedFile, ServiceSettings};
use ed25519_dalek::Signer;
use std::{
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt},
};

const HEIGHT: u64 = 4;
const PRIMARY: Id = [0x33; 32];
const FOREIGN: Id = [0x38; 32];
const ALIAS: &str = "s03-public-history";

fn configuration(context: AccountContext) -> NetworkConfiguration {
    let installed = |id, label: &str, context| InstalledNetwork {
        id,
        label: label.into(),
        context,
        kind: NetworkKind::Testnet,
        enabled: true,
        release_qualified: true,
    };
    NetworkConfiguration::new(
        vec![
            installed(PRIMARY, "S03 signed retained history", context),
            installed(
                FOREIGN,
                "S03 different context",
                AccountContext {
                    configuration: FOREIGN,
                    ..context
                },
            ),
        ],
        ReleaseDefault::PublicTestnet { testnet: PRIMARY },
    )
    .unwrap()
}

fn signed_route(
    binding: Binding,
    directory_key: &SigningKey,
    onion: &str,
    service_key: Id,
    role: RouteRole,
    operation: u16,
    start: u64,
    end: u64,
) -> Vec<u8> {
    let route = Route::new(
        role,
        service_key,
        ALIAS.into(),
        onion.into(),
        80,
        vec![operation],
    )
    .unwrap();
    let mut bytes = Manifest::new(binding, 1, [0; 32], start, end, vec![route])
        .unwrap()
        .encode()
        .unwrap();
    let message = route_wire::signature_message(&bytes).unwrap();
    bytes.extend(directory_key.sign(&message).to_bytes());
    bytes
}

fn fixture_mode(evidence: &Path, mode: &str) {
    let next = evidence.join("response-mode-next");
    put(&next, mode.as_bytes());
    fs::rename(next, evidence.join("response-mode")).unwrap();
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

struct UnavailableSocket<'a> {
    socket: &'a Path,
    parked: PathBuf,
}

impl<'a> UnavailableSocket<'a> {
    fn park(socket: &'a Path) -> Self {
        let parked = socket.with_file_name("socks.s03-unavailable");
        assert!(
            fs::symlink_metadata(socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert!(fs::symlink_metadata(&parked).is_err());
        fs::rename(socket, &parked).unwrap();
        Self { socket, parked }
    }
}

impl Drop for UnavailableSocket<'_> {
    fn drop(&mut self) {
        assert!(fs::symlink_metadata(self.socket).is_err());
        fs::rename(&self.parked, self.socket).unwrap();
    }
}

fn save_checkpoint(evidence: &Path, blocks: &Path, replay: &VerifiedReplay) {
    let signed = replay.blocks().last().unwrap();
    let ledger = replay.ledger();
    let block = fs::read(blocks.join(format!("block-{HEIGHT}.json"))).unwrap();
    let commit = fs::read(blocks.join(format!("commit-{HEIGHT}.json"))).unwrap();
    assert_eq!(Id::from(Sha256::digest(&block)), signed.block_file_sha256);
    assert_eq!(Id::from(Sha256::digest(&commit)), signed.commit_file_sha256);
    let page = checkpoints::Page::get(checkpoints::Checkpoint {
        height: HEIGHT,
        block: block.into(),
        commit: commit.into(),
        replay: checkpoints::Replay {
            state_hash: ledger.state_hash(),
            root: ledger.root(),
            tree_size: ledger.tree_size(),
            engine_block_hash: signed.block_hash,
        },
    });
    put(
        &evidence.join("checkpoint-v1.bin"),
        &checkpoints::encode(checkpoints::Operation::Get { height: HEIGHT }, Ok(page)).unwrap(),
    );
}

fn guarded_original(owner: &Owner, original: [u8; 16]) -> Value {
    let result = owner
        .wallet
        .fixture_guarded_original_disposition(&owner.session, fixture(), Role::Payer, original)
        .unwrap();
    assert_eq!(result.retained_public_height, HEIGHT);
    assert!(result.workflow_present && result.retained.is_some());
    serde_json::to_value(result).unwrap()
}

fn reopened_selector(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    routes: &ServiceRoutes,
) -> NativeNetwork {
    let mut network = NativeNetwork::open_saved(
        &root().join("custody/p"),
        owner.vault,
        credential(),
        configuration(AccountContext::from_setup(env)),
        None,
    )
    .unwrap();
    network
        .attach_native(&owner.wallet, &owner.session)
        .unwrap();
    network.bind_service_routes(routes).unwrap();
    network
}

fn guarded_legacy_entries(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    address: SocketAddr,
) {
    // Legacy services are outside this run. Missing pins cannot launch an
    // actor. The typed refusal must identify the selected Tor policy before
    // the owner checks those downstream service inputs.
    let unavailable = root().join("s03-unavailable-legacy-service");
    assert!(!unavailable.exists());
    let offline = PinnedFile {
        path: unavailable.clone(),
        sha256_hex: hex::encode(random()),
    };
    let settings = ServiceSettings {
        archive_codec: ArchiveCodecSettings::S28LocalV1,
        current_local_plan: None,
        endpoint_root: unavailable.clone(),
        enrollment: offline.clone(),
        receive_enrollment: offline.clone(),
        writer_context: offline.clone(),
        original: offline.clone(),
        replacement_bootstrap: None,
        recovery_backend: offline.clone(),
        clock: unavailable,
        recipients: Default::default(),
        sender_key_cipher: offline.clone(),
        discovery_original: offline.clone(),
        discovery_key_cipher: offline,
        archive_worker: workers.archive.clone(),
        archive_verifier: workers.verifier.clone(),
        envelope_worker: workers.envelope.clone(),
        provider_worker: workers.provider.clone(),
        current_discovery_worker: None,
        required_until: now() + 600,
    };
    let config = runtime_config_with_settings(owner, env, workers, None, Role::Payer, &settings);
    assert!(matches!(
        owner.wallet.start(&owner.session, config, deadline()),
        Err(cec_wallet::WalletError::ServiceTransportRequired)
    ));
    assert!(matches!(
        owner.wallet.prepare_public_history_repair(
            &owner.session,
            &owner.request,
            env,
            &settings,
            address,
            HEIGHT,
            deadline(),
        ),
        Err(cec_wallet::WalletError::ServiceTransportRequired)
    ));
}

pub(super) fn run(selected: &Value, workers: &Workers) {
    assert_eq!(fixture(), Fixture::S05AtomicRepair);
    let evidence = PathBuf::from(std::env::var_os("CEC_S03_ROUTE_EVIDENCE").unwrap());
    let copy = fs::metadata(evidence.join("custody-copy")).unwrap();
    let bound = fs::metadata(root()).unwrap();
    assert_eq!((copy.dev(), copy.ino()), (bound.dev(), bound.ino()));
    assert_ne!(root(), evidence.join("custody-copy"));
    let read_json =
        |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap()).unwrap() };
    let spec = read_json(&evidence.join("route-inputs.json"));
    let helper: cec_wallet::pndr_owner_runtime::PinnedFile =
        serde_json::from_value(selected["history_helper"].clone()).unwrap();
    checked_pin(&helper);
    checked_pin(&workers.archive);
    let (genesis, engine, blocks) = batch_fixture::retained_genesis(&helper.path);
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &helper.path,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: cec_api::id(&workers.archive.sha256_hex).unwrap(),
        },
    };
    let finality = read_json(&root().join("s05-financial-final.json"));
    let original: [u8; 16] = hex::decode(finality["parts"][0]["original_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let replay = VerifiedReplay::replay(&genesis, &helper.path, &engine, &blocks, HEIGHT).unwrap();
    let checkpoint = HistoryCheckpoint::authenticate(
        &genesis,
        &replay,
        &helper.path,
        &engine,
        &blocks,
        deadline(),
    )
    .unwrap();
    save_checkpoint(&evidence, &blocks, &replay);

    let address = spec["direct_socket"].as_str().unwrap().parse().unwrap();
    let timestamp = now();
    let direct_directory = SigningKey::from_bytes(&random());
    let direct_binding = Binding::new(
        genesis.ledger().context().network,
        HistoryRoute::onion_context(&genesis),
        random(),
        direct_directory.verifying_key().to_bytes(),
    )
    .unwrap();
    let direct_key = cec_api::id(spec["direct_key_hex"].as_str().unwrap()).unwrap();
    let mut enrollment = HistoryRoute::direct_enrollment_message(
        &direct_binding,
        address,
        direct_key,
        timestamp - 60,
        timestamp + 3600,
    )
    .unwrap();
    let directory_signature = direct_directory.sign(&enrollment);
    enrollment.extend(directory_signature.to_bytes());
    let enrollment_digest = Id::from(Sha256::digest(&enrollment));
    assert!(
        HistoryRoute::direct(
            &genesis,
            address,
            direct_binding.clone(),
            &enrollment,
            random()
        )
        .is_err()
    );
    let direct = HistoryRoute::direct(
        &genesis,
        address,
        direct_binding.clone(),
        &enrollment,
        enrollment_digest,
    )
    .unwrap();
    put(
        &evidence.join("direct-original-enrollment.bin"),
        &enrollment,
    );
    let direct_id = direct.id();
    put(
        &evidence.join("direct-binding.json"),
        &serde_json::to_vec(&json!({
            "network_hex": hex::encode(direct_binding.network),
            "context_hex": hex::encode(direct_binding.context),
            "enrollment_hex": hex::encode(direct_binding.enrollment),
            "directory_key_hex": hex::encode(direct_binding.directory_key),
            "enrollment_digest_hex": hex::encode(enrollment_digest),
            "direct_socket": address.to_string(),
        }))
        .unwrap(),
    );
    let directory_key = SigningKey::from_bytes(&random());
    let binding = Binding::new(
        genesis.ledger().context().network,
        HistoryRoute::onion_context(&genesis),
        random(),
        directory_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let onion = spec["onion_host"].as_str().unwrap();
    let service_key = cec_api::id(spec["onion_key_hex"].as_str().unwrap()).unwrap();
    let socks = Path::new(spec["socks_path"].as_str().unwrap());
    let signed = |role, operation, start, end| {
        signed_route(
            binding.clone(),
            &directory_key,
            onion,
            service_key,
            role,
            operation,
            start,
            end,
        )
    };
    let manifest = signed(
        RouteRole::PublicHistory,
        17,
        timestamp - 60,
        timestamp + 3600,
    );
    let candidate = |binding: Binding, bytes: &[u8], pin: Id, key: Id, socket: &Path| {
        HistoryRoute::tor_required(
            &genesis,
            binding,
            bytes,
            pin,
            key,
            ALIAS,
            socket,
            Duration::from_secs(12),
        )
    };
    let checked = |bytes: &[u8]| route_wire::signed_digest(bytes).unwrap();
    let tor_manifest_digest = checked(&manifest);
    let tor = candidate(
        binding.clone(),
        &manifest,
        tor_manifest_digest,
        service_key,
        socks,
    )
    .unwrap();
    put(&evidence.join("tor-original-manifest.bin"), &manifest);
    let tor_id = tor.id();
    for alternate in [
        signed(RouteRole::Submission, 17, timestamp - 60, timestamp + 3600),
        signed(
            RouteRole::PublicHistory,
            19,
            timestamp - 60,
            timestamp + 3600,
        ),
        signed(
            RouteRole::PublicHistory,
            17,
            timestamp - 600,
            timestamp - 60,
        ),
    ] {
        assert!(
            candidate(
                binding.clone(),
                &alternate,
                checked(&alternate),
                service_key,
                socks
            )
            .is_err()
        );
    }
    assert!(candidate(binding.clone(), &manifest, random(), service_key, socks).is_err());
    let foreign = Binding {
        context: random(),
        ..binding.clone()
    };
    assert!(candidate(foreign, &manifest, checked(&manifest), service_key, socks).is_err());
    assert!(
        candidate(
            binding.clone(),
            &manifest,
            checked(&manifest),
            random(),
            socks
        )
        .is_err()
    );
    let routes = ServiceRoutes::new(Some(direct), vec![tor]).unwrap();

    let mut owner = open_retained_role_with_configuration(&env, Role::Payer, configuration);
    owner.network.bind_service_routes(&routes).unwrap();
    let current_file = root().join("custody/p/vault-v1/CURRENT");
    let read = |owner: &Owner, routes: &ServiceRoutes| {
        // Scoped passive reads, including refusal after a service response,
        // leave the exact protected CURRENT bytes untouched.
        let before = sha(&current_file);
        let result = owner.network.read_service_checkpoint(
            &owner.wallet,
            &owner.session,
            &owner.account,
            routes,
            &checkpoint,
            deadline(),
        );
        assert_eq!(sha(&current_file), before);
        result
    };
    let before = guarded_original(&owner, original);
    let selected_route = |owner: &Owner, network: &NativeNetwork, routes: &ServiceRoutes| {
        network.service_route(
            &owner.wallet,
            &owner.session,
            &owner.account,
            routes,
            ServicePurpose::PublicHistory,
        )
    };
    let empty = ServiceRoutes::new(None, vec![]).unwrap();
    let unavailable_selector = reopened_selector(&owner, &env, &empty);
    let unavailable = selected_route(&owner, &unavailable_selector, &empty).unwrap();
    assert_eq!(unavailable.status, ServiceRouteStatus::NoQualifiedDefault);
    assert_eq!(unavailable.service_identity, None);
    assert_eq!(
        owner
            .network
            .service_route(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &routes,
                ServicePurpose::Provider,
            )
            .unwrap()
            .status,
        ServiceRouteStatus::UnsupportedPurpose
    );
    let choice = |owner: &Owner, route| {
        owner
            .network
            .review_service_route(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &routes,
                route,
            )
            .unwrap()
    };
    let set = |owner: &mut Owner, choice| {
        owner.network.select_service_route(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &routes,
            random(),
            choice,
        )
    };
    let initial = selected_route(&owner, &owner.network, &routes).unwrap();
    assert_eq!(initial.status, ServiceRouteStatus::Qualified);
    assert_eq!(initial.transport, ServiceTransport::Direct);
    assert_eq!(initial.purpose, ServicePurpose::PublicHistory);
    assert_eq!(initial.operation, Some(ServiceOperation::GetCheckpoint));
    assert_eq!(initial.selection, Some(direct_id));
    assert_eq!(initial.service_identity, Some(direct_key));
    assert_eq!(initial.original_binding, Some(enrollment_digest));
    assert_eq!(initial.last_verified_height, None);
    for secret in [
        onion,
        spec["direct_socket"].as_str().unwrap(),
        std::str::from_utf8(PASSWORD).unwrap(),
    ] {
        assert!(!format!("{initial:?}").contains(secret));
    }
    let first = read(&owner, &routes).unwrap();
    let publish = |owner: &Owner, result, expect| {
        owner.network.publish_service_checkpoint(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &routes,
            result,
            |view| {
                assert_eq!(view.transport, expect);
                assert_eq!(view.status, ServiceRouteStatus::Verified);
                assert_eq!(view.last_verified_height, Some(HEIGHT));
            },
        )
    };
    publish(&owner, &first, ServiceTransport::Direct).unwrap();
    for mode in ["untrusted", "redirect", "wrong-signer"] {
        fixture_mode(&evidence, mode);
        assert!(read(&owner, &routes).is_err(), "direct accepted {mode}");
    }
    fixture_mode(&evidence, "valid");
    let stale = choice(&owner, tor_id);
    owner.network.select(random(), FOREIGN).unwrap();
    assert!(read(&owner, &routes).is_err());
    owner.network.select(random(), PRIMARY).unwrap();
    assert!(set(&mut owner, stale).is_err());
    assert!(publish(&owner, &first, ServiceTransport::Direct).is_err());
    let private = choice(&owner, tor_id);
    set(&mut owner, private).unwrap();
    // Reopen protected state and session from disk. The caller provides the
    // same independent enrollment; the earlier selection remains saved.
    owner.wallet.close().unwrap();
    let mut owner = open_retained_role_with_configuration(&env, Role::Payer, configuration);
    owner.network.bind_service_routes(&routes).unwrap();
    let reopened = selected_route(&owner, &owner.network, &routes).unwrap();
    assert_eq!(reopened.status, ServiceRouteStatus::Qualified);
    assert_eq!(reopened.transport, ServiceTransport::TorRequired);
    assert_eq!(reopened.purpose, ServicePurpose::PublicHistory);
    assert_eq!(reopened.operation, Some(ServiceOperation::GetCheckpoint));
    assert_eq!(reopened.selection, Some(tor_id));
    assert_eq!(reopened.service_identity, Some(service_key));
    assert_eq!(reopened.original_binding, Some(tor_manifest_digest));
    assert_eq!(reopened.manifest_revision, Some(1));
    assert_eq!(reopened.last_verified_height, None);
    let unavailable_selector = reopened_selector(&owner, &env, &empty);
    assert_eq!(
        selected_route(&owner, &unavailable_selector, &empty)
            .unwrap()
            .status,
        ServiceRouteStatus::SavedRouteUnavailable
    );
    guarded_legacy_entries(&mut owner, &env, workers, address);
    let second = read(&owner, &routes).unwrap();
    publish(&owner, &second, ServiceTransport::TorRequired).unwrap();
    for mode in ["untrusted", "redirect"] {
        fixture_mode(&evidence, mode);
        assert!(read(&owner, &routes).is_err(), "Tor accepted {mode}");
    }
    fixture_mode(&evidence, "valid");
    {
        let _unavailable = UnavailableSocket::park(socks);
        assert_eq!(
            selected_route(&owner, &owner.network, &routes)
                .unwrap()
                .status,
            ServiceRouteStatus::TransportUnavailable
        );
        assert!(read(&owner, &routes).is_err());
    }
    assert_eq!(guarded_original(&owner, original), before);
    let mut external = reopened_selector(&owner, &env, &routes);
    external
        .set_hide_amounts(random(), !external.hide_amounts().unwrap())
        .unwrap();
    assert!(publish(&owner, &second, ServiceTransport::TorRequired).is_err());
    assert!(read(&owner, &routes).is_err());
    owner.network = external;
    let old = choice(&owner, direct_id);
    owner.wallet.lock().unwrap();
    assert!(set(&mut owner, old).is_err());
    assert!(read(&owner, &routes).is_err());

    let mut owner = open_retained_role_with_configuration(&env, Role::Payer, configuration);
    owner.network.bind_service_routes(&routes).unwrap();
    let old = choice(&owner, direct_id);
    let original_current = sha(&current_file);
    let held = current_file.with_file_name("s03-disposable-current");
    assert!(!held.exists());
    fs::rename(&current_file, &held).unwrap();
    put(&current_file, b"invalid CURRENT in disposable copy");
    let read_refused = read(&owner, &routes).is_err();
    let choice_refused = set(&mut owner, old).is_err();
    fs::rename(&held, &current_file).unwrap();
    assert!(read_refused && choice_refused);
    assert_eq!(sha(&current_file), original_current);
    owner.wallet.close().unwrap();

    put(
        &evidence.join("native-result.json"),
        &serde_json::to_vec_pretty(&json!({
            "selected_protected_derived": true, "signed_height": HEIGHT, "signed_successor": HEIGHT + 1,
            "direct_verified": true, "tor_verified": true, "reopened_tor_choice": true,
            "unsupported_purposes_unavailable": true, "saved_route_unavailable": true,
            "direct_response_refusals": 3, "tor_response_refusals": 2,
            "direct_original_enrollment_sha256": hex::encode(enrollment_digest),
            "tor_original_manifest_sha256": hex::encode(Sha256::digest(&manifest)),
            "tor_original_manifest_digest": hex::encode(tor_manifest_digest),
            "binding_and_enrollment_refusals": 7, "missing_tor_refused": true,
            "legacy_start_and_direct_repair_refused_by_saved_policy": true,
            "a_to_b_to_a_refused": true, "external_revision_refused": true,
            "lock_refused": true, "changed_vault_current_refused": true, "original_unchanged": true,
            "financial_dispatches": 0, "private_current_unchanged_during_reads": true,
        }))
        .unwrap(),
    );
}
