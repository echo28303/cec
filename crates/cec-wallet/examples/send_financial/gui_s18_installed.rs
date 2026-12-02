//! Independent disposable peer for the ordinary S18 installed desktop.
use super::*;
use cec_crypto::pndr_contacts::ContactPublicKey;
use cec_wallet::{
    installed_setup::InstalledSetup,
    native_network::{NativeOutgoingActivity, NativeOutgoingStatus},
    native_session::LifecycleEvent,
    native_share::{encode_complete_receiving, verify_complete_receiving},
    pndr_api::InitialProtection,
    receiving_package::ReceivingPackage,
    runtime_ipc::TypedRuntimeCommand,
};

#[path = "gui_s18_accounting.rs"]
mod accounting;
#[path = "gui_s22_payer.rs"]
mod s22;

const INCOMING: u64 = 50;
const ONWARD: u64 = 10;
const FEE: u64 = 1;
const OPENING: u64 = 1070;

pub(super) fn run(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    phase: &[String],
) {
    match phase {
        [flag, name] if flag == "--phase" && name == "gui-s18-stage" => {
            for role in [Role::Payer, Role::Onward] {
                let mut owner = enroll_owner(env, role);
                owner.wallet.close().unwrap();
            }
        }
        [flag, name] if flag == "--phase" && name == "gui-s18-protect-peer" => {
            protect_peer(env, workers, authorization);
        }
        [flag, name] if flag == "--phase" && name == "gui-s18-fund-installed" => {
            fund_installed(env, workers, authorization, false, None);
        }
        [flag, name] if flag == "--phase" && name == "gui-s19-fund-installed" => {
            fund_installed(env, workers, authorization, true, None);
        }
        [flag, name, candidate, inclusion] if flag == "--phase" && name == "gui-s18-intake" => {
            intake(env, workers, candidate, inclusion.parse().unwrap());
        }
        [flag, name, incoming, outgoing] if flag == "--phase" && name == "gui-s18-audit" => {
            accounting::audit(env, incoming, outgoing);
        }
        [flag, name, original, digest] if flag == "--phase" && name == "gui-s18-read-peer-original" => {
            read_peer_original(env, original, digest);
        }
        [flag, name, signed_height, signed_hash]
            if flag == "--phase" && name == "gui-s21-installed-expiry-audit" =>
        {
            accounting::installed_expiry_audit(env, signed_height.parse().unwrap(), signed_hash);
        }
        [flag, name, review, approval] if flag == "--phase" && name == "gui-s18-renew-peer" => {
            let path = root().join("continuation-05/peer-renewal-approved.json");
            renew_peer(
                env,
                review,
                approval,
                "cec-wallet-gui-s18-peer-renewal-approved-v1",
                || fs::read(&path).ok(),
            );
        }
        [flag, name, review, approval_path, approval_sha256]
            if flag == "--phase" && name == "gui-s20-renew-peer" =>
        {
            let path = root().join("s20-renewed-01/peer-renewal-approved.json");
            assert!(
                Path::new(approval_path).as_os_str() == path.as_os_str(),
                "expected the exact S20 peer renewal approval path"
            );
            renew_peer(
                env,
                review,
                approval_sha256,
                "cec-wallet-gui-s20-peer-renewal-approved-v1",
                || {
                    let canonical = path.canonicalize().ok()?;
                    if canonical.as_os_str() != path.as_os_str() {
                        return None;
                    }
                    fs::read(&path).ok()
                },
            );
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s18-installed-audit" =>
        {
            accounting::installed_audit(env, original, digest);
        }
        [flag, name, original, digest, change]
            if flag == "--phase" && name == "gui-s20-installed-retained-attempt" =>
        {
            accounting::installed_retained_attempt(env, original, digest, change);
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s18-installed-predispatch-audit" =>
        {
            accounting::installed_predispatch_audit(env, original, digest);
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s18-installed-outbox-audit" =>
        {
            accounting::installed_outbox_audit(env, original, digest);
        }
        [flag, name] if flag == "--phase" && name == "gui-s22-protect-peer" => {
            s22::protect_peer(env, workers, authorization);
        }
        [flag, name] if flag == "--phase" && name == "gui-s22-stage-initial-funding" => {
            s22::stage_initial_funding(env, authorization);
        }
        [flag, name] if flag == "--phase" && name == "gui-s23-preflight-initial-funding" => {
            s22::preflight_s23_initial_funding(env, workers);
        }
        [flag, name] if flag == "--phase" && name == "gui-s22-fund-installed" => {
            s22::fund_installed(env, workers, authorization);
        }
        [flag, name, copy, proposal, until]
            if flag == "--phase" && name == "gui-s22-pay-renewed" =>
        {
            s22::pay_renewed(env, workers, authorization, copy, proposal, until.parse().unwrap());
        }
        [flag, name, original, digest, height, copy]
            if flag == "--phase" && name == "gui-s22-reconcile-payer-history" =>
        {
            s22::reconcile_payer_history(
                env, workers, original, digest, Some((height.parse().unwrap(), copy)),
            );
        }
        [flag, name, original, digest, height, copy]
            if flag == "--phase" && name == "gui-s22-reconcile-released" =>
        {
            s22::reconcile_released(
                env, original, digest, Some((height.parse().unwrap(), copy)),
            );
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s22-reconcile-payer-history" =>
        {
            s22::reconcile_payer_history(env, workers, original, digest, None);
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s22-reconcile-released" =>
        {
            s22::reconcile_released(env, original, digest, None);
        }
        [flag, name, original, digest]
            if flag == "--phase" && name == "gui-s22-read-peer-renewed" =>
        {
            s22::read_peer_renewed(env, original, digest);
        }
        [flag, name, signed_height, signed_hash]
            if flag == "--phase" && name == "gui-s22-installed-receipt-audit" =>
        {
            accounting::installed_receipt_audit(env, signed_height.parse().unwrap(), signed_hash);
        }
        [flag, name, signed_height, signed_hash]
            if flag == "--phase" && name == "gui-s23-installed-receipt-audit" =>
        {
            accounting::installed_warm_audit(env, signed_height.parse().unwrap(), signed_hash);
        }
        _ => panic!("expected one selected S18 peer phase"),
    }
}

/// Independent native operator for the isolated installed profile. The
/// ordinary wallet creates and protects q on its own route.
pub(super) fn run_operational(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    phase: &[String],
) {
    let [flag, name, args @ ..] = phase else {
        panic!("expected an installed peer phase");
    };
    assert_eq!(flag, "--phase");
    match (name.as_str(), args) {
        ("gui-s18-stage", []) => {
            for role in [Role::Payer, Role::Onward] {
                assert!(enroll_owner(env, role).wallet.close().unwrap().is_none());
            }
        }
        ("installed-stage-retained", []) => {
            for role in [Role::Payer, Role::Onward] {
                let mut owner = open_retained_role(env, role);
                assert!(owner.wallet.runtime_is_finished());
                owner.wallet.fixture_prepare_services(&owner.session, fixture(), role, env).unwrap();
                assert!(owner.wallet.close().unwrap().is_none());
            }
        }
        ("installed-reproject-owner", [selection, issuer, instance]) => {
            accounting::reproject_owner(env, selection, issuer, instance);
        }
        ("gui-s18-protect-peer", []) => {
            protect_peer_until(env, workers, authorization, payer_until());
        }
        ("installed-fund", [share]) => {
            fund_installed(env, workers, authorization, true, Some(share));
        }
        ("gui-s18-intake", [candidate, inclusion]) => {
            intake(env, workers, candidate, inclusion.parse().unwrap());
        }
        ("gui-s18-read-peer-original", [original, digest]) => {
            read_peer_original(env, original, digest);
        }
        ("gui-s18-audit", [funding, onward]) => accounting::audit(env, funding, onward),
        ("installed-audit-empty", []) => accounting::audit_empty_installation(env),
        ("installed-audit-empty-owner", [selection, issuer, instance]) => {
            accounting::audit_empty_installed_owner(env, selection, issuer, instance);
        }
        ("installed-provider-horizon", []) => installed_provider_horizon(root()),
        ("installed-accounting", [selection, issuer, instance, original, request]) => {
            accounting::operational_installed_audit(env, selection, issuer, instance, original, request);
        }
        ("installed-final-peer-accounting", [original, request]) => {
            final_operational_peer_accounting(env, original, request);
        }
        _ => panic!("unsupported installed peer phase or arguments"),
    }
}

pub(super) fn run_s25(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    phase: &[String],
) {
    let [flag, name, arguments @ ..] = phase else {
        panic!("expected a selected S25 peer phase");
    };
    assert_eq!(flag, "--phase");
    let permit = env
        .genesis
        .ledger()
        .descriptor()
        .local_pndr_authorization()
        .expect("authenticated S25 permit")
        .manifest();
    assert!(permit == authorization);
    let profile = cec_core::pndr_wallet_gui_s25_binding::initial_action_profile(permit)
        .expect("authenticated S25 action profile");
    assert!(Some(&profile) == GUI_S25_INITIAL_ACTION_PROFILE.get());
    match (name.as_str(), arguments) {
        ("gui-s25-stage", []) => {
            for role in [Role::Payer, Role::Onward] {
                enroll_owner(env, role).wallet.close().unwrap();
            }
        }
        ("gui-s25-protect-peers", []) => {
            protect_peer_until(env, workers, authorization, payer_until());
        }
        ("gui-s25-preflight-recovery", []) => preflight_s25_recovery(env, authorization),
        ("gui-s25-stage-original-funding", []) => s22::stage_initial_funding(env, authorization),
        ("gui-s25-stage-retained-funding", []) => s22::stage_s25_retained_funding(env, authorization),
        ("gui-s25-fund-source", []) => s22::fund_installed(env, workers, authorization),
        ("gui-s25-resume-fund-source", []) => s22::resume_s25_funding(env, workers),
        ("gui-s25-read-payer-original", [original, digest]) => {
            read_peer_original(env, original, digest);
        }
        ("gui-s25-intake", [candidate, inclusion]) => {
            intake(env, workers, candidate, inclusion.parse().unwrap());
        }
        ("gui-s25-source-audit", [height, hash]) => {
            accounting::installed_s25_source_audit(env, height.parse().unwrap(), hash);
        }
        ("gui-s25-source-catalog", []) => accounting::installed_s25_source_catalog(env),
        ("gui-s25-create-recovered-trust", [height, digest]) => {
            create_recovered_trust(env, height.parse().unwrap(), digest);
        }
        ("gui-s25-recovered-audit", [selection_sha256]) => {
            let evidence = cec_wallet::s03_financial_fixture::gui_s25_recovered_audit(
                env,
                selection_sha256,
            )
            .unwrap();
            save("s25-recovered-stopped-accounting.json", &evidence);
        }
        ("gui-s25-audit", [incoming, outgoing]) => accounting::audit(env, incoming, outgoing),
        _ => panic!("unsupported S25 peer phase or arguments"),
    }
}

fn preflight_s25_recovery(env: &SetupEnvironment<'_>, authorization: &Value) {
    use cec_abci::{
        pndr_publication::{Authority, Floor, Transport},
        pndr_transport::{UnixTransport, request_deadline_scope},
    };
    use cec_core::{
        pndr_publication::{Committed, PUBLISH, Pair, Statement},
        pndr_s28_grant::{
            ReceiverEndpointExpectations, verify_dpos_receiver_endpoint_evidence,
            verify_local_archive_authority,
        },
        pndr_wallet_gui_s25_binding as s25,
    };
    use cec_wallet::pndr_owner_runtime::{
        ArchiveCodecSettings, OpenMode, OwnerRuntimeConfig, PinnedFile, ReleaseSettings, SCHEMA,
    };
    use ed25519_dalek::{Signature, VerifyingKey};
    use zeroize::Zeroizing;

    const MAX_ADMISSION: usize = 262_144;
    const MAX_RECEIVER_EVIDENCE: usize = 65_536;
    let run = root();
    let ledger = env.genesis.ledger();
    let descriptor = ledger.descriptor();
    assert!(
        s25::is_fixture_root(run)
            && descriptor.dpos_s06_local()
            && descriptor.network_admission_allowed()
    );
    assert!(descriptor.local_pndr_authorization().unwrap().manifest() == authorization);
    let binding = s25::verify_manifest(authorization).expect("verified S25 bootstrap permit");
    let provider = &binding.owners[1].endpoint_root;
    let installed = Path::new(s25::OWNER_ROOT);
    let coordinator = Path::new(s25::COORDINATOR);
    assert!(binding.owners[1].owner_root == installed && *provider == run.join("q"));
    let read = |name: &str, limit| {
        Zeroizing::new(
            cec_swap_core::private_io::read_private(&run.join(name), limit)
                .expect("bounded S25 preflight input"),
        )
    };
    let digest = |bytes: &[u8]| -> Id { Sha256::digest(bytes).into() };
    let setup = read("w/q/setup-admission", 160);
    assert!(setup.len() == 160);
    let [
        installation_id,
        owner,
        original_id,
        receive_root,
        change_root,
    ]: [Id; 5] = std::array::from_fn(|i| setup[i * 32..(i + 1) * 32].try_into().unwrap());
    assert!(owner != [0; 32] && binding.owners.iter().all(|role| role.owner_key != owner));
    assert!(receive_root != [0; 32] && change_root != [0; 32] && receive_root != change_root);
    let original: [u8; 160] = read("w/q/original", 160).as_slice().try_into().unwrap();
    let context = AccountContext::from_setup(env);
    let chain = [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
    ];
    assert!(digest(&original) == original_id && original[..128] == chain.concat());

    let installation = read("public-retained/installation.json", MAX_ADMISSION);
    let installed_selection: Value = serde_json::from_slice(&installation).unwrap();
    let bootstrap = read(
        "public-retained/pndr-local-authorization.json",
        MAX_ADMISSION,
    );
    assert!(cec_core::cj::parse(&bootstrap, MAX_ADMISSION).unwrap() == *authorization);
    let issuer = binding.owners[1].owner_key;
    let origin = u64::from_be_bytes(read("funding-origin", 8).as_slice().try_into().unwrap());
    let initial_action_seconds = GUI_S25_INITIAL_ACTION_PROFILE.get().unwrap().seconds();
    let valid_until = origin.checked_add(initial_action_seconds).unwrap();
    assert!(
        digest(&installation) == installation_id
            && installed_selection["schema"] == "cec-isolated-linux-managed-installation-v2"
            && installed_selection["bootstrap_permit_sha256"] == hex::encode(digest(&bootstrap))
            && installed_selection["admission_public_key"] == hex::encode(issuer)
            && installed_selection["clock_seconds"].as_u64() == Some(origin)
            && installed_selection["funded_until"].as_u64() == Some(valid_until)
            && installed_selection["initial_action_seconds"].as_u64()
                == Some(initial_action_seconds)
    );
    let signer = VerifyingKey::from_bytes(&issuer).unwrap();
    let history = read("admission/history-trust", MAX_ADMISSION);
    let runtime = read("admission/runtime.json", MAX_ADMISSION);
    let runtime_id = digest(&runtime);
    let mut message = b"CEC-ISOLATED-MANAGED-ADMISSION\x01".to_vec();
    message.extend(&setup[..96]);
    message.extend(digest(&history));
    message.extend(runtime_id);
    signer
        .verify_strict(
            &message,
            &Signature::from_slice(&read("admission/signature", 64)).unwrap(),
        )
        .expect("issuer signed the exact installed original admission");
    let admission_id = digest(&message);

    let retained: Value = serde_json::from_slice(&history).unwrap();
    let live = read("admission/live-authorization.json", MAX_ADMISSION);
    let mut expected_live = authorization.clone();
    expected_live["pndr_binding"]["owners"][1]["owner_key_hex"] = json!(hex::encode(owner));
    assert!(
        cec_core::cj::parse(&live, MAX_ADMISSION).unwrap() == expected_live
            && retained["schema"] == s25::HISTORY_SCHEMA
            && retained["history"]["profile"] == s25::PROFILE
            && retained["binding"] == expected_live["pndr_binding"]
            && retained["history"]["local_authorization_b64"] == cec_api::encode(&live)
    );
    let runtime: OwnerRuntimeConfig = serde_json::from_slice(&runtime).unwrap();
    let history_helper = &binding.workers["history_helper"];
    let [network, config, profile, genesis] = chain.map(hex::encode);
    assert!(
        runtime.schema == SCHEMA
            && runtime.owner_root == installed
            && matches!(runtime.open_mode, OpenMode::Published)
            && !runtime.receive_only
            && runtime.restored_indexed_directory.is_none()
            && runtime.s22_initial_funding.is_none()
            && runtime.services.endpoint_root == *provider
            && matches!(
                runtime.services.archive_codec,
                ArchiveCodecSettings::DposI5LocalV1
            )
            && runtime.services.clock == run.join("clock")
            && runtime.services.required_until == valid_until
            && runtime.services.original.path == installed.join("original")
            && runtime.services.original.sha256_hex == hex::encode(original_id)
            && runtime.own_contact_root_hex == hex::encode(receive_root)
            && runtime.own_change_root_hex == hex::encode(change_root)
            && runtime.expected.network_hex == network
            && runtime.expected.config_hex == config
            && runtime.expected.profile_hex == profile
            && runtime.expected.genesis_hex == genesis
            && runtime.history_helper.path == history_helper.path
            && runtime.history_helper.sha256_hex == hex::encode(history_helper.sha256)
            && installed_selection["history_helper"]["path"].as_str()
                == history_helper.path.to_str()
            && installed_selection["history_helper"]["sha256_hex"]
                == hex::encode(history_helper.sha256)
            && retained["history_helper_path"].as_str() == history_helper.path.to_str()
            && retained["history_helper_sha256_hex"] == hex::encode(history_helper.sha256)
    );
    let ReleaseSettings::Local {
        authorization: live_pin,
        ..
    } = &runtime.release
    else {
        panic!("expected the signed S25 local release purpose");
    };
    assert!(
        live_pin.path == run.join("admission/live-authorization.json")
            && live_pin.sha256_hex == hex::encode(digest(&live))
    );

    let enrollment = read("q/enrollment", 16_384);
    let kit = read("q/original-recovery-kit", 16_384);
    let configs = [read("q/sa/config", 16_384), read("q/sb/config", 16_384)];
    let capacity = cec_core::pndr_publication::Capacity::DposI5LocalV1;
    assert!(
        binding.capacity == capacity.identity()
            && runtime.services.enrollment.path == provider.join("enrollment")
            && runtime.services.enrollment.sha256_hex == hex::encode(digest(&enrollment))
    );
    let full = verify_local_archive_authority(
        &original,
        &enrollment,
        &kit,
        configs.each_ref().map(|bytes| bytes.as_slice()),
        binding.capacity,
    )
    .expect("both original provider grants and archive configs are authentic");
    drop(configs);

    let evidence = read(
        "admission/receiver-endpoint-evidence-initial-v1",
        MAX_RECEIVER_EVIDENCE,
    );
    let sidecar = read("admission/receiver-discovery-initial-v1.json", 8192);
    let sidecar: Value = serde_json::from_slice(&sidecar).unwrap();
    let worker: PinnedFile = serde_json::from_value(sidecar["worker"].clone()).unwrap();
    let expected_worker = &binding.workers["current_discovery"];
    let expected = ReceiverEndpointExpectations {
        original,
        original_kit_digest: digest(&kit),
        enrollment_digest: digest(&enrollment),
        evidence_digest: digest(&evidence),
    };
    let selected_worker = runtime.services.current_discovery_worker.as_ref().unwrap();
    assert!(
        sidecar["schema"] == "cec-gui-s18-receiver-discovery-initial-v1"
            && sidecar["evidence_sha256"] == hex::encode(expected.evidence_digest)
            && worker.path == expected_worker.path
            && worker.sha256_hex == hex::encode(expected_worker.sha256)
            && selected_worker.path == worker.path
            && selected_worker.sha256_hex == worker.sha256_hex
    );
    checked_pin(&worker);
    let mut message = b"CEC-GUI-S18-INITIAL-RECEIVER-DISCOVERY\x01".to_vec();
    message.extend(&setup[..96]);
    message.extend(admission_id);
    message.extend(runtime_id);
    message.extend(expected.evidence_digest);
    message.extend(expected_worker.sha256);
    message.extend(digest(worker.path.to_str().unwrap().as_bytes()));
    let signature = hex::decode(sidecar["signature_hex"].as_str().unwrap()).unwrap();
    signer
        .verify_strict(&message, &Signature::from_slice(&signature).unwrap())
        .expect("issuer signed the exact reduced receiver adjunct");
    let reduced = verify_dpos_receiver_endpoint_evidence(&evidence, &expected)
        .expect("the same original is independently admissible with reduced receiver rights");
    assert!(
        full.origin == origin
            && reduced.origin == origin
            && reduced.max_funded_until == full.max_funded_until
            && reduced.prepaid == full.prepaid
            && valid_until < full.max_funded_until
    );

    // The archive verifier authenticated this exact enrollment before using
    // its bounded first pair. A live challenge uses only the reduced grants.
    let pairs = enrollment.strip_prefix(b"PNDRS17EN\x01").unwrap();
    let length = u32::from_be_bytes(pairs[..4].try_into().unwrap()) as usize;
    assert!(length <= 4096);
    let pair = Pair::parse_for_capacity(&pairs[4..4 + length], capacity).unwrap();
    assert!(pair.original == original);
    let _deadline = request_deadline_scope(Instant::now() + Duration::from_secs(60));
    let transport = Arc::new(
        UnixTransport::new_for_capacity_with_receiver_evidence(
            coordinator,
            capacity,
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
            Arc::from(evidence.as_slice()),
            expected,
        )
        .expect("exact original reduced receiver transport"),
    );
    let publication = transport
        .current_publication()
        .expect("current paired publication");
    let statement = Statement::parse_for_capacity(&publication.statement, capacity).unwrap();
    let committed = Committed::verify(
        &pair,
        statement,
        publication.records.each_ref().map(Vec::as_slice),
    )
    .expect("both independent signed publication records");
    let statement = committed.statement();
    assert!(statement.kind == PUBLISH && statement.generation == 1);
    let mut floors = [Floor::genesis(&pair).unwrap(); 2];
    for record in committed.records() {
        let entry = record.fields();
        let floor = &mut floors[usize::from(entry.domain)];
        if entry.revision > floor.revision {
            *floor = Floor {
                revision: entry.revision,
                cut: record.identity(),
            };
        }
    }
    assert!(floors.iter().all(|floor| floor.revision > 0));
    let verifier = &binding.workers["verifier"];
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(
            &verifier.path,
            verifier.sha256,
            &run.join("trust"),
            30,
        )
        .expect("selected archive verification role"),
    );
    let observer = Authority::connect(
        pair,
        statement.generation,
        statement.session,
        floors,
        transport,
        verifier,
    )
    .expect("read-only original paired observation");
    assert!(
        observer
            .verified_current_head()
            .expect("current challenge signed by both original provider domains")
            == statement.native.head
    );
    let service_now = u64::from_be_bytes(read("clock", 8).as_slice().try_into().unwrap());
    assert!((origin..valid_until).contains(&service_now) && (origin..valid_until).contains(&now()));
    save(
        "s25-pre-funding-recovery-authority.json",
        &json!({
            "schema": "cec-wallet-gui-s25-pre-funding-recovery-authority-v1",
            "installation_sha256": hex::encode(installation_id),
            "admission_sha256": hex::encode(admission_id),
            "original_sha256": hex::encode(original_id),
            "enrollment_sha256": hex::encode(expected.enrollment_digest),
            "original_kit_sha256": hex::encode(expected.original_kit_digest),
            "receiver_evidence_sha256": hex::encode(expected.evidence_digest),
            "funding_origin": origin,
            "provider_funded_until": full.max_funded_until,
            "recovery_term_valid_until": valid_until,
            "verified_provider_domains": 2,
            "writer_generation": statement.generation,
        }),
    );
}

fn create_recovered_trust(env: &SetupEnvironment<'_>, height: u64, digest: &str) {
    use cec_abci::client_trust::{
        ClientTrustProfile, GuardedClientTrust, IndependentHeaderPin, SystemClock,
    };

    let path = root().join(format!("native/independent-pin-{height}.json"));
    let bytes = cec_swap_core::private_io::read_private(&path, 4096).unwrap();
    assert!(hex::encode(Sha256::digest(&bytes)) == digest, "independent header pin digest");
    let pin = IndependentHeaderPin::from_json(&bytes).unwrap();
    assert_eq!(pin.header_height(), height);
    let guard_path = root().join("trust/recovered-q-guard");
    let mut clock = SystemClock;
    let mut guard = GuardedClientTrust::bootstrap(
        ClientTrustProfile::WalletS06Local,
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        pin,
        &mut clock,
        Instant::now() + Duration::from_secs(120),
        &guard_path,
        GuardMode::Create,
    )
    .unwrap();
    let observation = guard.observe(&mut clock).unwrap();
    drop(guard);
    save(
        "s25-recovered-trust-created.json",
        &json!({
            "schema": "cec-wallet-gui-s25-recovered-trust-created-v1",
            "pin_sha256": digest,
            "header_height": height,
            "observation": observation,
        }),
    );
}

fn peer_installation() -> InstalledSetup {
    let descriptor = root().join("public-retained/installation.json");
    let installation = InstalledSetup::load(&descriptor, sha(&descriptor)).unwrap();
    if short_initial_action() {
        assert_eq!(
            installation.initial_managed_interval(),
            Some(original_action_interval())
        );
    }
    installation
}

fn renew_peer(
    env: &SetupEnvironment<'_>,
    proposal_sha256: &str,
    approval_sha256: &str,
    approval_schema: &str,
    read_approval: impl Fn() -> Option<Vec<u8>>,
) {
    let selected = read_approval().expect("read the exact peer renewal approval");
    assert!(
        hex::encode(Sha256::digest(&selected)) == approval_sha256,
        "peer renewal approval digest changed"
    );
    let approved: Value = serde_json::from_slice(&selected).unwrap();
    assert!(approved["schema"].as_str() == Some(approval_schema));
    assert!(approved["term_proposal_sha256"].as_str() == Some(proposal_sha256));
    let mut owner = open_retained_owner(env);
    let install = peer_installation();
    let review = install.review_managed_peer_term(&owner.wallet, &owner.session).unwrap();
    let terms = review.successor();
    assert_eq!(hex::encode(terms.proposal_sha256), proposal_sha256);
    assert!(approved["valid_until"].as_u64() == Some(terms.valid_until));
    let settled_candidate = hex::encode(terms.settled_candidate);
    assert!(approved["settled_candidate"].as_str() == Some(settled_candidate.as_str()));
    let valid_until = terms.valid_until;
    let original: Value = load("peer-receiving.json");
    if short_initial_action() {
        let (_, initial_until) = original_action_interval();
        assert_eq!(original["valid_until"], initial_until);
        assert!(terms.not_before >= initial_until);
    }
    let contact = cec_api::id(original["contact_root"].as_str().unwrap()).unwrap();
    let destination = cec_api::id(original["destination"].as_str().unwrap()).unwrap();
    let bytes = owner.wallet.renew_managed_peer_receiving(
        &owner.session,
        &install,
        review,
        || read_approval().is_some_and(|current| current == selected),
    ).unwrap();
    let policy = ReceivingPackage::verify(
        &bytes,
        ContactPublicKey::parse(contact).unwrap(),
        &payment_input_context(&owner),
        destination,
        now(),
    ).unwrap();
    assert!(policy.generation() > 1 && policy.records().len() == policy.generation() as usize);
    assert_eq!(policy.delivery_generation(), original["delivery_generation"].as_u64().unwrap());
    assert_eq!(policy.valid_until(), valid_until);
    save("peer-receiving-successor.json", &json!({
        "package_hex": hex::encode(encode_complete_receiving(&bytes).unwrap()),
        "contact_root": hex::encode(policy.root()), "destination": hex::encode(policy.destination()),
        "delivery_generation": policy.delivery_generation(), "policy_generation": policy.generation(),
        "bundle_id": hex::encode(policy.bundle_id()), "policy_commitment": hex::encode(policy.policy_commitment()),
        "valid_until": policy.valid_until(), "proposal_sha256": proposal_sha256,
    }));
    owner.wallet.close().unwrap();
}

fn read_peer_original(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    use cec_wallet::pndr_api::Command as ContactCommand;

    let prior: Value = load("peer-incoming-original.json");
    assert_eq!(prior["original"], original);
    assert_eq!(prior["request_sha256"], request_sha256);
    assert_eq!(
        prior["recipient_package_sha256"],
        hex::encode(sha(&root().join("exchange/receiving-share.bin")))
    );
    let mut owner = open_retained_owner(env);
    assert!(owner.wallet.runtime_is_finished());
    let actor = owner.request.directory.join("actor.sock");
    assert!(!actor.exists());
    let client = Arc::new(
        owner.wallet.runtime_client(
            &owner.session, &actor, &owner.request.directory.join("runtime-client"),
        ).unwrap(),
    );
    let route = owner.network.open_original_with_client(
        &owner.wallet, &owner.session, &owner.account, &client, original,
    ).unwrap();
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = retained.command() else { panic!("expected own exact peer payment approval"); };
    assert_eq!(command_id, original);
    let [recipient] = quote.legs.as_slice() else { panic!("expected single installed recipient"); };
    assert_eq!(recipient.payment.amount, INCOMING);
    assert_eq!(quote.fee, FEE);
    if short_initial_action() || matches!(fixture(), Fixture::GuiS25 | Fixture::InstalledWallet) {
        assert!(quote.valid_until <= original_action_interval().1);
    }
    let observed = owner.wallet.fixture_gui_s02_retained_observation(
        &owner.session, env, original, request_sha256,
    ).unwrap().unwrap();
    let candidate = observed.activity.transaction_id_hex.as_deref().unwrap();
    assert!(observed.proof_dispatched);
    let selection: Value = load("selection.json");
    let accounting_name = if fixture() == Fixture::InstalledWallet {
        Some(("installed-payer-initial-accounting.json", "cec-wallet-installed-payer-accounting-v1"))
    } else {
        match selection["qualification"]["schema"].as_str() {
        Some(S21_SELECTION) => Some(("s21-payer-stopped-accounting.json", "cec-wallet-gui-s21-payer-stopped-accounting-v1")),
        Some(S22_SELECTION) => Some(("s22-payer-initial-stopped-accounting.json", "cec-wallet-gui-s22-payer-initial-stopped-accounting-v1")),
        Some(S23_SELECTION) => Some(("s23-payer-stopped-accounting.json", "cec-wallet-gui-s23-payer-stopped-accounting-v1")),
        Some(S25_SELECTION) => Some(("s25-payer-stopped-accounting.json", "cec-wallet-gui-s25-payer-stopped-accounting-v1")),
            _ => None,
        }
    };
    if let Some((path, schema)) = accounting_name {
        let signed: Value = load("peer-incoming-settlement.json");
        let exact = owner.wallet.fixture_guarded_gui_s02_accounting(
            &owner.session, env, hex::decode(original).unwrap().try_into().unwrap(),
        ).unwrap();
        assert_eq!(hex::encode(exact.candidate), candidate);
        assert_eq!(exact.fees.original_request_sha256_hex, request_sha256);
        assert_eq!(exact.fees.approved_fee, quote.fee);
        assert_eq!(exact.fees.collected.as_ref().unwrap().checkpoint.height, signed["height"]);
        let remainder = u128::from(OPENING - recipient.payment.amount - quote.fee);
        assert_eq!(activity_fixture::cec_funding(&exact.balances), (remainder, 0, remainder));
        assert_eq!(owner.wallet.fixture_gui_s02_guarded_reservation_count(&owner.session).unwrap(), 0);
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        save(path, &json!({
            "schema": schema,
            "original": original, "request_sha256": request_sha256, "candidate": candidate,
            "approved_principal_atoms": recipient.payment.amount, "collected_fee_atoms": quote.fee,
            "opening_atoms": OPENING, "remainder_atoms": remainder, "reserved_atoms": 0,
            "balance_cut": exact.balances.cut, "auditor_dispatch_counts": [0, 0],
        }));
    }
    save("peer-incoming-stopped-observation.json", &json!({
        "original":original, "request_sha256":request_sha256, "candidate":candidate,
        "recipient_package_sha256":prior["recipient_package_sha256"],
        "principal":recipient.payment.amount,"fee":quote.fee,"proof_dispatched":observed.proof_dispatched,
        "owner_submission_receipt_retained":observed.submitted,
        "owner_inclusion":observed.inclusion,"owner_observed_height":observed.observation.height,
        "financial_state":observed.activity.financial,"protection":observed.activity.protection,
        "initial_protection":observed.activity.initial_protection,
    }));
    drop(route);
    drop(client);
    owner.wallet.close().unwrap();
}

fn final_operational_peer_accounting(env: &SetupEnvironment<'_>, original: &str, request: &str) {
    use cec_wallet::pndr_api::Command as ContactCommand;

    let funding: Value = load("peer-incoming-settlement.json");
    assert_eq!(funding["original"], original);
    assert_eq!(funding["request_sha256"], request);
    let intake: Value = load("peer-onward-intake.json");
    let audit: Value = load("s18-signed-accounting.json");
    let [first, second] = audit["payments"].as_array().unwrap().as_slice() else {
        panic!("expected the independently verified funding and onward payments");
    };
    assert_eq!(first["candidate"], funding["candidate"]);
    assert_eq!(second["candidate"], intake["incoming"]["transaction_id_hex"]);
    assert_eq!(intake["incoming"]["outputs"][0]["received_height"], second["height"]);
    assert_eq!(audit["funded_fee_atoms"], "2");
    let mut owner = open_retained_owner(env);
    assert!(owner.wallet.runtime_is_finished());
    let actor = owner.request.directory.join("actor.sock");
    assert!(!actor.exists());
    let client = Arc::new(
        owner.wallet.runtime_client(
            &owner.session, &actor, &owner.request.directory.join("runtime-client"),
        ).unwrap(),
    );
    let route = owner.network.open_original_with_client(
        &owner.wallet, &owner.session, &owner.account, &client, original,
    ).unwrap();
    assert_eq!(route.request_sha256_hex(), request);
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = retained.command() else { panic!("expected the exact peer funding approval"); };
    assert_eq!(command_id, original);
    assert_eq!(quote.fee, FEE);
    let [recipient] = quote.legs.as_slice() else { panic!("expected one funding recipient"); };
    assert_eq!(recipient.payment.amount, INCOMING);
    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), original);
    let exact = owner.wallet.fixture_guarded_gui_s02_accounting(&owner.session, env, id).unwrap();
    assert_eq!(hex::encode(exact.candidate), first["candidate"]);
    assert_eq!(exact.fees.original_request_sha256_hex, request);
    assert_eq!(exact.fees.approved_fee, FEE);
    let [funding_output, change] = exact.outputs.as_slice() else {
        panic!("expected original funding and peer change outputs");
    };
    assert!(!funding_output.change && change.change);
    assert_eq!(funding_output.atoms, INCOMING);
    assert_eq!(change.atoms, 1_000 - INCOMING - FEE);
    for output in &exact.outputs {
        assert_eq!(hex::encode(output.commitment), first["commitments"][usize::from(output.index)]);
    }
    let balance = u128::from(OPENING - INCOMING - FEE + ONWARD);
    assert_eq!(activity_fixture::cec_funding(&exact.balances), (balance, 0, balance));
    assert_eq!(owner.wallet.fixture_gui_s02_guarded_reservation_count(&owner.session).unwrap(), 0);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(route);
    drop(client);
    assert!(owner.wallet.close().unwrap().is_none());
    save("installed-payer-final-accounting.json", &json!({
        "schema": "cec-wallet-installed-payer-final-accounting-v1",
        "original": original, "request_sha256": request,
        "funding_candidate": first["candidate"], "onward_candidate": second["candidate"],
        "approved_principal_atoms": INCOMING, "collected_fee_atoms": FEE,
        "spent_genesis_input_atoms": 1_000, "unspent_genesis_atoms": OPENING - 1_000,
        "change_atoms": change.atoms, "onward_credit_atoms": ONWARD,
        "held_atoms": balance, "available_at_cut_atoms": balance, "reserved_atoms": 0,
        "balance_cut": exact.balances.cut, "auditor_financial_dispatches": 0,
    }));
}

fn enroll_owner(env: &SetupEnvironment<'_>, role: Role) -> Owner {
    let directory = root().join("custody").join(role.name());
    let vault = load(&format!("vault-{}.json", role.name()));
    let mut setup = NativeSetup::open(&root().join(format!("setup-{}", role.name()))).unwrap();
    let mut custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    setup.acquire_custody(&mut custody, credential()).unwrap();
    let context = AccountContext::from_setup(env);
    let backend = BackendReference {
        opaque_id: random(),
        version: 1,
        genesis: context.genesis,
        configuration: context.configuration,
        profile: context.profile,
    };
    let command_id: [u8; 16] = random()[..16].try_into().unwrap();
    save(
        &format!("owner-{}.json", role.name()),
        &json!({"vault":vault,"command_id":command_id,"backend":backend}),
    );
    let binding = AccountBinding { backend, context };
    let request = CreateWallet {
        command_id,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    setup
        .initialize(&mut custody, credential(), &binding, &request, env)
        .unwrap();
    setup
        .enroll(&mut custody, credential(), &binding, &request, env)
        .unwrap();
    let mut network =
        NativeNetwork::open(&mut custody, credential(), configuration(context)).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open(credential(), &binding, &request, env)
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    wallet
        .fixture_prepare_services(&session, fixture(), role, env)
        .unwrap();
    Owner {
        setup,
        wallet,
        session,
        account,
        request,
        network,
        vault,
        binding,
    }
}

fn short_initial_action() -> bool {
    GUI_S18_INITIAL_ACTION_SECONDS.get() == Some(&S20_SHORT_INITIAL_ACTION_SECONDS)
}

fn original_action_interval() -> (u64, u64) {
    let raw = fs::read(root().join("funding-origin")).unwrap();
    let origin = u64::from_be_bytes(raw.try_into().unwrap());
    let seconds = if fixture() == Fixture::GuiS25 {
        GUI_S25_INITIAL_ACTION_PROFILE
            .get()
            .expect("selected S25 action profile")
            .seconds()
    } else {
        *GUI_S18_INITIAL_ACTION_SECONDS.get().expect("selected initial peer action term")
    };
    (origin, origin.checked_add(seconds).unwrap())
}

fn active_initial_until() -> u64 {
    let (_, until) = original_action_interval();
    assert!(now() < until, "selected peer initial action term expired");
    until
}

fn payer_until() -> u64 {
    let (origin, original_until) = original_action_interval();
    if fixture() == Fixture::GuiS25 {
        origin.checked_add(3_600).unwrap()
    } else if fixture() == Fixture::InstalledWallet {
        origin.checked_add(*INSTALLED_PAYER_ACTION_SECONDS.get().unwrap()).unwrap()
    } else {
        original_until
    }
}

fn protect_peer(env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value) {
    protect_peer_until(env, workers, authorization, active_initial_until());
}

fn protect_peer_until(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    until: u64,
) {
    let keys = std::array::from_fn(|index| {
        cec_api::id(
            authorization["pndr_binding"]["owners"][index]["owner_key_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    });
    let mut owner = open_retained_role_inner(env, Role::Payer, configuration, true);
    let settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), Role::Payer, workers, until)
        .unwrap();
    let signed_observer = (fixture() == Fixture::GuiS25).then(|| {
        let binding = cec_core::pndr_wallet_gui_s25_binding::verify_manifest(authorization).unwrap();
        let helper = &binding.workers["history_helper"];
        let pin = cec_wallet::pndr_owner_runtime::PinnedFile {
            path: helper.path.clone(),
            sha256_hex: hex::encode(helper.sha256),
        };
        checked_pin(&pin);
        assert_eq!(sha(env.history_helper), helper.sha256);
        pin.path
    });
    // Keep the original Create/open observer alias while retaining portable
    // history under the distinct path appointed by the signed S25 permit.
    let history_environment = signed_observer.as_deref().map(|observer| SetupEnvironment {
        genesis: env.genesis.clone(),
        history_helper: observer,
        engine_genesis: env.engine_genesis,
        history_blocks: env.history_blocks,
        original_height: env.original_height,
        archive_worker: ArchiveWorkerPin {
            path: env.archive_worker.path.clone(),
            sha256: env.archive_worker.sha256,
        },
    });
    let history = owner
        .wallet
        .fixture_retain_history(
            &owner.session, fixture(), Role::Payer, history_environment.as_ref().unwrap_or(env), workers, keys,
        )
        .unwrap();
    let enrollment = owner
        .setup
        .protect(
            &owner.wallet,
            &owner.session,
            &owner.request,
            env,
            settings,
            history,
        )
        .unwrap();
    let saved = owner.request.directory.join("saved");
    mkdir(&saved);
    owner
        .setup
        .save_recovery(
            &owner.wallet,
            &owner.session,
            &enrollment,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    assert!(
        owner
            .wallet
            .fixture_protection_status(&owner.session, fixture(), Role::Payer, &enrollment,)
            .unwrap()
            .service_protection_verified
    );
    let receiving = owner
        .wallet
        .acquire_receiving(&owner.session, &owner.network, &owner.account)
        .unwrap();
    receiving
        .publish(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            |view, bytes| {
                let bytes = bytes.unwrap();
                let policy = ReceivingPackage::verify(
                    bytes,
                    ContactPublicKey::parse(view.contact_root).unwrap(),
                    &payment_input_context(&owner),
                    view.destination,
                    view.observed_at,
                )
                .unwrap();
                let package = encode_complete_receiving(bytes).unwrap();
                if fixture() == Fixture::GuiS25 {
                    assert_eq!(policy.generation(), 1);
                    put(&root().join("trust/recipient-bundle"), policy.signed_bundle());
                }
                let mut evidence = json!({
                    "package_hex": hex::encode(package),
                    "contact_root": hex::encode(view.contact_root),
                    "destination": hex::encode(view.destination),
                    "delivery_generation": view.delivery_generation.unwrap(),
                    "bundle_id": hex::encode(view.bundle_id.unwrap()),
                    "policy_commitment": hex::encode(policy.policy_commitment()),
                });
                if short_initial_action() || matches!(fixture(), Fixture::GuiS25 | Fixture::InstalledWallet) {
                    assert_eq!(policy.valid_until(), until);
                    evidence["valid_until"] = json!(policy.valid_until());
                }
                save("peer-receiving.json", &evidence);
            },
        )
        .unwrap();
    owner.wallet.close().unwrap();
}

fn connect(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    mode: GuardMode,
) -> Arc<RuntimeClient> {
    let renewed = if fixture() == Fixture::GuiS18 && mode == GuardMode::Open
        && root().join("admission/managed-successor-01.json").is_file()
    {
        let renewal: Value = load("peer-receiving-successor.json");
        let install = peer_installation();
        let review = install
            .review_managed_peer_term(&owner.wallet, &owner.session)
            .unwrap();
        let term = review.successor();
        assert_eq!(renewal["proposal_sha256"], hex::encode(term.proposal_sha256));
        assert_eq!(renewal["valid_until"], term.valid_until);
        let original: Value = load("peer-receiving.json");
        let contact = cec_api::id(original["contact_root"].as_str().unwrap()).unwrap();
        let destination = cec_api::id(original["destination"].as_str().unwrap()).unwrap();
        let bytes = hex::decode(renewal["package_hex"].as_str().unwrap()).unwrap();
        let verified = verify_complete_receiving(
            &bytes,
            ContactPublicKey::parse(contact).unwrap(),
            &payment_input_context(owner),
            destination,
            now(),
        )
        .unwrap();
        let policy = verified.receiving();
        let [parent, _] = policy.records() else {
            panic!("expected the exact peer receiving successor and its original");
        };
        assert_eq!(
            original["package_hex"],
            hex::encode(encode_complete_receiving(parent).unwrap())
        );
        assert_eq!(original["bundle_id"], hex::encode(policy.parent()));
        assert_eq!(original["delivery_generation"], policy.delivery_generation());
        assert_eq!(renewal["contact_root"], hex::encode(policy.root()));
        assert_eq!(renewal["destination"], hex::encode(policy.destination()));
        assert_eq!(renewal["policy_generation"], policy.generation());
        assert_eq!(renewal["delivery_generation"], policy.delivery_generation());
        assert_eq!(renewal["bundle_id"], hex::encode(policy.bundle_id()));
        assert_eq!(
            renewal["policy_commitment"],
            hex::encode(policy.policy_commitment())
        );
        assert_eq!(policy.issued_at(), term.not_before);
        assert_eq!(policy.valid_until(), term.valid_until);
        Some((install, review))
    } else {
        None
    };
    let height: u64 = load("peer-anchor.json");
    trust(owner, env, height, mode);
    let original_until = payer_until();
    let config = runtime_config_for_role(owner, env, workers, original_until, None, Role::Payer);
    let actor = config.socket.clone();
    let state = owner.request.directory.join("runtime-client");
    if !state.exists() {
        mkdir(&state);
    }
    let active_until = renewed
        .as_ref()
        .map_or(original_until, |(_, review)| review.successor().valid_until);
    let remaining = active_until
        .checked_sub(now())
        .filter(|seconds| *seconds > 0)
        .expect("selected peer's exact active service term");
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(remaining))
        .expect("bounded peer observation deadline");
    if let Some((install, review)) = renewed {
        owner
            .wallet
            .start_managed_peer_intake(&owner.session, &install, review, config, deadline)
            .unwrap();
    } else {
        owner.wallet.start(&owner.session, config, deadline).unwrap();
    }
    Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &actor, &state)
            .unwrap(),
    )
}

fn fund_installed(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    observe_before_sync: bool,
    operational_share: Option<&str>,
) {
    let short_action = short_initial_action() || fixture() == Fixture::GuiS25 || operational_share.is_some();
    assert!(!short_action || observe_before_sync);
    let until = active_initial_until();
    let mut owner = open_retained_owner(env);
    let admission = fs::read(root().join("w/q/setup-admission")).unwrap();
    assert_eq!(admission.len(), 160);
    if fixture() == Fixture::GuiS25 {
        assert!(
            !root().join("peer-incoming-original.json").exists(),
            "reconcile the retained payer original"
        );
        let installed = root().join("public-retained/installation.json");
        assert_eq!(admission[..32], sha(&installed));
        let installation: Value = serde_json::from_slice(&fs::read(installed).unwrap()).unwrap();
        let binding =
            cec_core::pndr_wallet_gui_s25_binding::verify_manifest(authorization).unwrap();
        let signer = binding.owners[1].owner_key;
        assert_eq!(installation["admission_public_key"], hex::encode(signer));
        // The bootstrap permit binds the admission signer. The separate
        // held admission binds the installed wallet's generated owner.
        let admitted = root().join("admission");
        let mut message = b"CEC-ISOLATED-MANAGED-ADMISSION\x01".to_vec();
        message.extend(&admission[..96]);
        message.extend(sha(&admitted.join("history-trust")));
        message.extend(sha(&admitted.join("runtime.json")));
        let signature =
            ed25519_dalek::Signature::from_slice(&fs::read(admitted.join("signature")).unwrap())
                .unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&signer)
            .unwrap()
            .verify_strict(&message, &signature)
            .unwrap();
    }
    let share_path = root().join("exchange/receiving-share.bin");
    let read_package = || {
        if operational_share.is_some() {
            cec_swap_core::private_io::read_private(&share_path, 32768).unwrap()
        } else {
            fs::read(&share_path).unwrap()
        }
    };
    let package = read_package();
    let package_id: Id = Sha256::digest(&package).into();
    let authenticate_operational_recipient = || {
        if let Some(share) = operational_share {
            let installation = root().join("public-retained/installation.json");
            assert!(!root().join("peer-incoming-original.json").exists(), "reconcile the retained payer original");
            assert_eq!(hex::encode(package_id), share);
            assert_eq!(read_package(), package);
            assert_eq!(sha(&root().join("selection.json")), *INSTALLED_PEER_SELECTION.get().unwrap());
            cec_wallet::s03_financial_fixture::fixture_verify_installed_receiver(
                env, sha(&installation), admission[32..64].try_into().unwrap(),
                admission[96..128].try_into().unwrap(), until,
            ).unwrap();
        }
    };
    authenticate_operational_recipient();
    let delivery = payment_input_context(&owner);
    let recipient = verify_complete_receiving(
        &package,
        ContactPublicKey::parse(admission[96..128].try_into().unwrap()).unwrap(),
        &delivery,
        admission[32..64].try_into().unwrap(),
        now(),
    )
    .unwrap();
    let receiving = recipient.receiving();
    assert_eq!(receiving.delivery_generation(), 1);
    if short_action {
        assert_eq!(receiving.valid_until(), until);
    }
    let settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), Role::Payer, workers, payer_until())
        .unwrap();
    let funding = owner
        .wallet
        .fixture_fee_funding(
            &owner.session,
            &owner.request,
            env,
            &settings,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    let client = connect(&mut owner, env, workers, GuardMode::Create);
    let [_, change] = owner
        .wallet
        .fixture_signed_policies(&owner.session, fixture(), Role::Payer)
        .unwrap();
    import_policy(&owner, &client, &change, "Peer change");
    sync(&owner, &client, env);
    let before = client.ordinary_balances().unwrap();
    assert_eq!(
        activity_fixture::cec_funding(&before),
        (OPENING.into(), 0, OPENING.into())
    );
    save("peer-before.json", &before);

    let draft = random();
    let revision = random();
    let bytes = receiving.export();
    let inputs = [payment_input(bytes, &delivery)];
    owner
        .network
        .edit_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            draft,
            None,
            revision,
            DraftFields {
                rows: vec![DraftRow {
                    input: bytes.to_vec(),
                    payment: PaymentLeg {
                        root_hex: hex::encode(receiving.root()),
                        asset_hex: hex::encode(NATIVE),
                        amount: INCOMING,
                    },
                }],
                memo: String::new(),
                private_note: String::new(),
                request_id: None,
                fee: FEE,
            },
        )
        .unwrap();
    import_policy(
        &owner,
        &client,
        receiving.signed_bundle(),
        "Installed recipient",
    );
    let plan = payment_plan(&owner, &client, draft, revision, &inputs);
    let mut review = owner
        .network
        .review_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            plan,
            &inputs,
        )
        .unwrap();
    let review_cutoff = owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &mut review,
            &inputs,
            |view| {
                assert_eq!(view.payment.atoms, INCOMING.to_string());
                assert_eq!(view.cec_fee.atoms, FEE.to_string());
                assert_eq!(view.total_cec_funding.atoms, (INCOMING + FEE).to_string());
                if operational_share.is_some() {
                    assert_eq!(view.recipient_destination_hex, hex::encode(receiving.destination()));
                    assert_eq!(view.recipient_root_hex, hex::encode(receiving.root()));
                    assert_eq!(view.recipient_bundle_hex, hex::encode(receiving.bundle_id()));
                    assert_eq!(view.recipient_valid_until, until);
                    assert_eq!(view.sender_valid_until, payer_until());
                    assert!(view.input_count == 1 && view.change_output_count == 1);
                    if let Some(changes) = view.changes.as_deref() {
                        let [change] = changes else { panic!("expected one exact peer change output"); };
                        assert_eq!(change.atoms, (1_000 - INCOMING - FEE).to_string());
                    }
                }
                save("peer-incoming-review.json", view);
                view.quote_valid_until.min(view.plan_valid_until)
            },
        )
        .unwrap();
    if let Some(share) = operational_share {
        let review_path = root().join("peer-incoming-review.json");
        let review_digest = hex::encode(sha(&review_path));
        save("installed-peer-approval-request.json", &json!({
            "schema": "cec-wallet-installed-peer-approval-request-v1",
            "selection_sha256": hex::encode(INSTALLED_PEER_SELECTION.get().unwrap()),
            "original": review.original_id(),
            "native_review_sha256": review_digest,
            "recipient_package_sha256": share,
            "principal": INCOMING, "fee": FEE,
            "expires": review_cutoff.min(until),
        }));
        // The separate payer operator supplies this review digest explicitly.
        // The digest cannot reconstruct the retained native review or authorize
        // a different recipient, owner or approval after this process retires.
        let mut confirm = Vec::new();
        use std::io::Read;
        std::io::stdin().lock().take(66).read_until(b'\n', &mut confirm).unwrap();
        if confirm.last() == Some(&b'\n') {
            confirm.pop();
        }
        assert!(confirm == review_digest.as_bytes(), "payer did not approve the exact review");
        assert!(now() < review_cutoff.min(until), "payer review expired");
        assert_eq!(hex::encode(sha(&review_path)), review_digest);
        authenticate_operational_recipient();
    }
    if fixture() == Fixture::GuiS25 {
        assert!(now() < until, "selected source receiving term expired");
    }
    let approved = owner
        .network
        .approve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            review,
            &inputs,
        )
        .unwrap_or_else(|failure| {
            if matches!(fixture(), Fixture::GuiS25 | Fixture::InstalledWallet) {
                save(
                    "peer-incoming-approval-failure.json",
                    &json!({
                        "original": failure.original_id,
                        "retention_may_have_completed": failure.retention_may_have_completed,
                        "request_sha256": failure
                            .retained_original
                            .as_ref()
                            .map(|route| route.request_sha256_hex()),
                    }),
                );
            }
            panic!("peer exact approval refused; inspect retained payer original")
        });
    save(
        "peer-incoming-original.json",
        &json!({
            "original": approved.original().local_request_id(),
            "request_sha256": approved.original().request_sha256_hex(),
            "recipient_package_sha256": hex::encode(Sha256::digest(&package)),
        }),
    );
    let delivery_result = approved.deliver_once(&client);
    let original = delivery_result.original;
    let receipt = original
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert!(matches!(
        receipt.status,
        ResponseStatus::Accepted | ResponseStatus::Unknown
    ));
    save("peer-incoming-receipt.json", &receipt);
    if observe_before_sync {
        // The receipt acknowledges the retained intent. Keep the same owner
        // and let proof application, protection and release run without Sync
        // advancing the protected history while they are in flight.
        let mut last_phase = None;
        wait("exact payer original release or terminal observation", || {
            if short_action {
                assert!(
                    now() < until,
                    "initial peer term expired before original release observation"
                );
            }
            let read = owner.network.check_original_status(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &original,
            );
            let phase = match &read {
                Ok(view) if view.status == NativeOutgoingStatus::Confirmed => "confirmed",
                Ok(view) if view.status == NativeOutgoingStatus::Refused => "refused",
                Ok(view) if view.status == NativeOutgoingStatus::RetiredUncollected => "retired",
                Ok(view) if view.submitted => "released",
                Ok(view) if view.initial_protection == InitialProtection::Established => {
                    "protected"
                }
                Ok(view) if view.candidate_prepared => "candidate_prepared",
                Ok(view) if view.proof_dispatched => "proof_dispatched",
                Ok(view) if view.approval_retained => "intent_retained",
                _ => "observation_unavailable",
            };
            if last_phase != Some(phase) {
                let lane = match fixture() {
                    Fixture::GuiS25 => "S25",
                    Fixture::InstalledWallet => "INSTALLED",
                    _ => "S19",
                };
                eprintln!("{lane}_PAYER_PHASE phase={phase}");
                last_phase = Some(phase);
            }
            let view = read.ok()?;
            assert!(
                !matches!(
                    view.status,
                    NativeOutgoingStatus::Refused | NativeOutgoingStatus::RetiredUncollected
                ),
                "payer original reached a terminal result without release"
            );
            (view.submitted || view.status == NativeOutgoingStatus::Confirmed).then_some(())
        });
    }
    let observation = wait("same admitted peer original signed confirmation", || {
        if short_action {
            assert!(
                now() < until,
                "initial peer term expired before original confirmation observation"
            );
        }
        sync(&owner, &client, env);
        let view = owner
            .network
            .observe_original_activity(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &original,
            )
            .unwrap();
        (view.status == NativeOutgoingStatus::Confirmed).then_some(view)
    });
    let after = client.ordinary_balances().unwrap();
    let remainder = u128::from(OPENING - INCOMING - FEE);
    assert_eq!(
        activity_fixture::cec_funding(&after),
        (remainder, 0, remainder)
    );
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    save("peer-after-funding.json", &after);
    let signed = signed_funding(env, &observation, &funding);
    save("peer-incoming-settlement.json", &signed);
    let peer = load::<Value>("peer-receiving.json");
    assert_eq!(
        peer["destination"],
        authorization_owner("p", authorization)
    );
    if fixture() != Fixture::GuiS25 {
        save(
            "exchange/funded.json",
            &json!({
                "schema":"cec-wallet-gui-s18-funded-v1",
                "candidate":signed["candidate"], "height":signed["height"], "output_index":0,
                "principal":INCOMING.to_string(), "fee":FEE.to_string(), "installed_initial_atoms":"0",
                "onward_principal":ONWARD.to_string(), "onward_fee":FEE.to_string(),
                "audit_sha256":hex::encode(sha(&root().join("peer-incoming-settlement.json"))),
                "peer_receiving":peer,
            }),
        );
    }
    drop(client);
    activity_fixture::lock(
        &mut owner,
        "peer-payment-joined.json",
        LifecycleEvent::WindowClosed,
    );
    owner.wallet.close().unwrap();
}

fn authorization_owner(role: &str, authorization: &Value) -> Value {
    authorization["pndr_binding"]["owners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|owner| {
            Path::new(owner["endpoint_root"].as_str().unwrap())
                .file_name()
                .unwrap()
                == role
        })
        .unwrap()["owner_key_hex"]
        .clone()
}

fn signed_funding(
    env: &SetupEnvironment<'_>,
    view: &NativeOutgoingActivity,
    funding: &BTreeMap<u64, Id>,
) -> Value {
    assert!(view.approval_retained && view.proof_dispatched && view.candidate_prepared);
    assert!(view.initial_protection == InitialProtection::Established);
    assert!(view.fees.collection.is_some());
    let included = &view.confirmation.as_ref().unwrap().inclusion;
    let height = included.height;
    let hash = cec_api::id(view.transaction_id_hex.as_deref().unwrap()).unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height,
    )
    .unwrap();
    let successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    let ledger = replay.ledger();
    assert_eq!(hex::encode(ledger.state_hash()), included.state_hash_hex);
    assert_eq!(ledger.applied().get(&hash).unwrap().0, height);
    assert_eq!(ledger.committed_payments().len(), 1);
    let committed = ledger.committed_payments().front().unwrap();
    let payment = committed.payment();
    assert_eq!(payment.tx_id(), &hash);
    assert_eq!(payment.fee(), FEE);
    assert_eq!(payment.commitments().len(), 2);
    assert_eq!(payment.nullifiers(), [funding[&1000]]);
    assert_eq!(ledger.spends().get(&funding[&1000]), Some(&hash));
    assert!(
        !ledger.spends().contains_key(&funding[&30])
            && !ledger.spends().contains_key(&funding[&40])
    );
    let candidate = Candidate::decode(payment.bytes()).unwrap();
    assert_eq!(candidate.identity().unwrap(), hash);
    assert!(matches!(candidate.body.kind, Kind::Transfer) && !candidate.proof.is_empty());
    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(height).unwrap();
    assert_eq!(funded.fee_atoms, FEE);
    assert_eq!(staking.funded_fee_atoms(), u128::from(FEE));
    assert_eq!(ledger.collected_fees(), 0);
    json!({
        "original":view.original_id, "request_sha256":hex::encode(view.request_hash),
        "candidate":hex::encode(hash),"candidate_sha256":hex::encode(Sha256::digest(payment.bytes())),
        "height":height, "output_index":0, "recipient_commitment":hex::encode(payment.commitments()[0]),
        "change_commitment":hex::encode(payment.commitments()[1]), "nullifier":hex::encode(funding[&1000]),
        "proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
        "initial_protection":view.initial_protection, "principal":INCOMING, "fee":FEE,
        "change":1000-INCOMING-FEE, "inclusion":included,
        "signed_successor":successor.height, "signed_successor_hash":hex::encode(successor.block_hash),
        "funded_subsidy_atoms":funded.reward_atoms,
    })
}

fn intake(env: &SetupEnvironment<'_>, workers: &Workers, candidate: &str, inclusion: u64) {
    let mut owner = open_retained_owner(env);
    let client = connect(&mut owner, env, workers, GuardMode::Open);
    sync(&owner, &client, env);
    let operation = TypedRuntimeCommand::ContactPayment {
        operation: WalletCommand::Discover {
            limit: cec_wallet::pndr_api::MAX_ACTIVITY,
        },
    };
    let request = client.retain(operation).unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, request.command())
        .unwrap();
    let approval = owner.wallet.approve(&owner.session, &preview).unwrap();
    let discovery = client.deliver_once_authorized(&request, &approval).unwrap();
    assert!(matches!(
        discovery.status,
        ResponseStatus::Accepted
            | ResponseStatus::Observed
            | ResponseStatus::Deferred
            | ResponseStatus::Unknown
    ));
    let incoming = wait("peer owning availability for exact onward original", || {
        let observed = owner
            .network
            .observe_incoming_activity(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                candidate,
            )
            .ok()?;
        (!observed.outputs.is_empty() && observed.availability_cut.is_some()).then_some(observed)
    });
    let [output] = incoming.outputs.as_slice() else {
        panic!("unexpected onward output census");
    };
    assert_eq!(output.output_index, 0);
    assert_eq!(output.asset, NATIVE);
    assert_eq!(output.received_height, inclusion);
    assert_eq!(
        output.amount.exact().unwrap().atomic().0,
        u128::from(ONWARD)
    );
    let after = client.ordinary_balances().unwrap();
    if matches!(fixture(), Fixture::GuiS25 | Fixture::InstalledWallet) {
        use cec_wallet::native_network::NativeIncomingStatus;

        assert_eq!(incoming.transaction_id_hex, candidate);
        assert_eq!(output.status, NativeIncomingStatus::Available);
        let availability = incoming.availability_cut.as_ref().unwrap();
        assert!(availability.verified_height >= inclusion);
        assert_eq!(availability.verified_height, availability.private_scan_height);
    }
    let remainder = u128::from(OPENING - INCOMING - FEE + ONWARD);
    assert_eq!(
        activity_fixture::cec_funding(&after),
        (remainder, 0, remainder)
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    save(
        "peer-onward-intake.json",
        &json!({"incoming":incoming,"balances":after,"discover_status":discovery.status}),
    );
    drop(client);
    activity_fixture::lock(
        &mut owner,
        "peer-intake-joined.json",
        LifecycleEvent::WindowClosed,
    );
    owner.wallet.close().unwrap();
}
