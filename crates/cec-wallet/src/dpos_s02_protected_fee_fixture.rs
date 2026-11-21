//! Disposable continuation through the actual protected wallet actor and its
//! selected provider archive. The controller owns the independent native node.
use super::{
    PROTECTED, RESPONSE_LIMIT, Request, TARGET, candidate, candidate_id, fee_file, hash, id,
    pinned, read, reserve_bytes, retain,
};
use crate::{
    WalletAdmissionPolicy,
    native_chain_trust::NativeTrustInput,
    native_session::NativeWallet,
    pndr_api::{self, Command, ContributionLimits, ContributionRequest, Response},
    pndr_owner_restore::{
        CURRENT_HISTORY_SOURCE_SCHEMA, DPOS_S02_HISTORY_SOURCE_SCHEMA, HISTORY_SOURCE_SCHEMA,
        OwnerRestoreRequest,
    },
    pndr_owner_runtime::{
        ArchiveCodecSettings, ContextBinding, OpenMode, OwnerRuntimeConfig, PinnedFile,
        RecipientServiceSettings, ReleaseSettings, ServiceSettings,
    },
    pndr_owner_setup::{CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
    protected_setup::{Credential, ProtectedSetup, SelectedOwner},
    runtime_client::{RetainedCommand, RuntimeClient},
    runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{Role, ServiceProcess, path_blob},
};
use cec_abci::client_trust::GuardMode;
use cec_core::{Id, conditional::FeeGroup, pndr_dpos_s02_binding as binding};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0xa7; 16];
const OFFER_FEE: u64 = 2;

fn physical_pin(path: &Path, maximum: usize) -> PinnedFile {
    let bytes = read(path, maximum);
    PinnedFile {
        path: path.into(),
        sha256_hex: hash(&bytes),
    }
}

fn selected_pin(selected: &SelectedOwner, name: &str, maximum: usize) -> PinnedFile {
    let path = selected.directory().join(name);
    let bytes = selected.read(&path, maximum).unwrap();
    PinnedFile {
        path,
        sha256_hex: hash(&bytes),
    }
}

fn role(services: &cec_core::pndr_p6_binding::Binding, name: &str) -> PinnedFile {
    let selected = &services.workers[name];
    PinnedFile {
        path: selected.path.clone(),
        sha256_hex: hex::encode(selected.sha256),
    }
}

fn services(
    root: &Path,
    selected: &SelectedOwner,
    coordinator: PinnedFile,
    provider: &cec_core::pndr_p6_binding::Binding,
    deadline: Instant,
) -> (ServiceProcess, ServiceSettings) {
    let endpoint = binding::endpoint_root(root);
    let staging = root.join("w/p");
    assert!(staging.is_dir() && endpoint.is_dir());
    assert_eq!(
        hash(&fs::read(&coordinator.path).unwrap()),
        coordinator.sha256_hex
    );
    let clock = root.join("clock");
    let origin_path = root.join("funding-origin");
    let origin = if origin_path.is_file() {
        u64::from_be_bytes(read(&origin_path, 8).try_into().unwrap())
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    for path in [&clock, &root.join("funding-origin")] {
        retain(path, &origin.to_be_bytes());
    }
    selected
        .with_service_bootstrap(|original, backend, receive, change, _| {
            for (label, bytes) in [
                ("original", original.as_slice()),
                ("recovery-backend", backend.as_slice()),
                ("receive-key.cipher", receive),
                ("change-key.cipher", change),
            ] {
                retain(&staging.join(label), bytes);
            }
            Ok(())
        })
        .unwrap();
    let archive = role(provider, "archive");
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(1);
    for path in [root, &clock, &archive.path] {
        path_blob(&mut plan, path);
    }
    plan.extend(id(&archive.sha256_hex));
    plan.extend([1, 0]);
    let plan_path = root.join("services.plan");
    retain(&plan_path, &plan);
    let mut process = ServiceProcess::start_at(
        root,
        &Role {
            path: coordinator.path,
            sha256_hex: coordinator.sha256_hex,
        },
        &[
            std::ffi::OsStr::new("--local-current"),
            plan_path.as_os_str(),
        ],
        "s02-protected-coordinator",
        selected,
        true,
    );
    process.wait_path(
        &endpoint.join("bootstrap-ready"),
        deadline.min(Instant::now() + Duration::from_secs(180)),
    );
    process.wait_path(&endpoint.join("c.sock"), deadline);
    let receive = selected_pin(selected, "receive-key.cipher", 65536);
    let receive_enrollment = physical_pin(&endpoint.join("own-receive-enrollment"), 16384);
    let settings = ServiceSettings {
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        current_local_plan: Some(physical_pin(&root.join("provider-setup-plan-p"), 16384)),
        endpoint_root: endpoint.clone(),
        enrollment: physical_pin(&endpoint.join("enrollment"), 16384),
        receive_enrollment: receive_enrollment.clone(),
        writer_context: physical_pin(&endpoint.join("writer-context"), 16384),
        original: selected_pin(selected, "original", 160),
        replacement_bootstrap: None,
        recovery_backend: selected_pin(selected, "recovery-backend", 234),
        clock,
        recipients: BTreeMap::from([(
            receive.sha256_hex.clone(),
            RecipientServiceSettings {
                enrollment: receive_enrollment,
                key_cipher: receive.clone(),
            },
        )]),
        sender_key_cipher: selected_pin(selected, "change-key.cipher", 65536),
        discovery_original: physical_pin(&endpoint.join("own-receive-original"), 160),
        discovery_key_cipher: receive,
        archive_worker: archive,
        archive_verifier: role(provider, "verifier"),
        envelope_worker: role(provider, "envelope"),
        provider_worker: role(provider, "provider"),
        current_discovery_worker: Some(role(provider, "current_discovery")),
        required_until: origin + cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1,
    };
    (process, settings)
}

struct Fixture<'a> {
    native: &'a Request,
    environment: SetupEnvironment<'a>,
    account: AccountBinding,
    request: CreateWallet,
    vault: Id,
    secret: Zeroizing<Vec<u8>>,
    helper: PinnedFile,
    services: ServiceSettings,
    provider: cec_core::pndr_p6_binding::Binding,
    card: KitTrust,
}
impl Fixture<'_> {
    fn credential(&self) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: &self.secret,
        }
    }

    fn runtime_config(&self) -> OwnerRuntimeConfig {
        let root = &self.native.root;
        let ledger = self.environment.genesis.ledger();
        let context = ledger.context();
        let owner = &self.request.directory;
        OwnerRuntimeConfig {
            schema: crate::pndr_owner_runtime::SCHEMA.into(),
            owner_root: owner.clone(),
            wallet_directory: owner.join("wallet"),
            restored_indexed_directory: None,
            keyring_directory: owner.join("keyring"),
            socket: root.join("o"),
            open_mode: OpenMode::Published,
            receive_only: false,
            receive_only_external_abort_trade_hex: None,
            expected: ContextBinding {
                network_hex: hex::encode(context.network),
                config_hex: hex::encode(context.config),
                profile_hex: hex::encode(context.profile),
                genesis_hex: hex::encode(ledger.genesis_hash()),
            },
            own_contact_root_hex: hex::encode(self.card.receive_root),
            own_change_root_hex: hex::encode(self.card.change_root),
            engine_genesis: PinnedFile {
                path: self.native.engine_genesis.clone().unwrap(),
                sha256_hex: self.native.engine_genesis_sha256_hex.clone().unwrap(),
            },
            profile_directory: self.native.profile_directory.clone().unwrap(),
            history_helper: self.helper.clone(),
            history_blocks: self.environment.history_blocks.into(),
            public_pages: owner.join("public-pages"),
            contact_history_worker: role(&self.provider, "contact"),
            seal_worker: role(&self.provider, "seal"),
            escrow_worker: None,
            swap_external: None,
            swap_claim_continuation: None,
            swap_fund_continuation: None,
            services: self.services.clone(),
            release: ReleaseSettings::Local {
                authorization: self.native.authorization.clone().unwrap(),
                api_address: self.native.api().to_string(),
                maximum_response_bytes: RESPONSE_LIMIT,
                timeout_ms: 30_000,
            },
            requests: None,
            startup_timeout_seconds: 300,
            proof_timeout_seconds: 300,
            seal_timeout_ms: 30_000,
            history_target: self.native.history_height,
        }
    }

    fn trust_input(&self, mode: GuardMode) -> NativeTrustInput {
        let pin = self.native.history_pin.as_ref().unwrap();
        NativeTrustInput::new(
            id(&pin.sha256_hex),
            "S02 signed and independently captured successor".into(),
            pin.path.clone(),
            self.environment.history_helper.into(),
            self.environment.engine_genesis.into(),
            self.environment.history_blocks.into(),
            self.native.root.join("owner-chain-guard"),
            mode,
        )
        .unwrap()
    }

    fn open(
        &self,
        deadline: Instant,
        mode: GuardMode,
    ) -> (NativeWallet, crate::interactive_authority::Session) {
        let (mut wallet, session) =
            NativeWallet::begin_open(&self.native.root.join("owner"), self.vault)
                .unwrap()
                .open(
                    self.credential(),
                    &self.account,
                    &self.request,
                    &self.environment,
                )
                .unwrap();
        wallet
            .provision_chain_trust(
                &session,
                self.environment.genesis.clone(),
                &self.trust_input(mode),
                deadline,
            )
            .unwrap();
        wallet
            .start(&session, self.runtime_config(), deadline)
            .unwrap();
        (wallet, session)
    }

    fn restore_request(&self, deadline: Instant) -> OwnerRestoreRequest {
        let root = &self.native.root;
        let timeout_seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
        assert!(timeout_seconds > 0);
        let worker = |name: &str| {
            let worker = &self.provider.workers[name];
            ArchiveWorkerPin {
                path: worker.path.clone(),
                sha256: worker.sha256,
            }
        };
        OwnerRestoreRequest {
            kit: KitCheckRequest {
                trust: self.card.clone(),
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.request.directory.join("saved/original-kit.cec"),
                worker: worker("archive"),
                workspace: root.join("restore-workspace"),
            },
            destination: binding::restored_root(root),
            coordinator: root.join("p/c.sock"),
            archive_verifier: worker("verifier"),
            envelope_worker: worker("envelope"),
            provider_worker: worker("provider"),
            history_helper: ArchiveWorkerPin {
                path: self.helper.path.clone(),
                sha256: id(&self.helper.sha256_hex),
            },
            engine_genesis: self.environment.engine_genesis.into(),
            clock: self.services.clock.clone(),
            archive_codec: ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds,
        }
    }
}

fn typed(operation: Command) -> TypedRuntimeCommand {
    TypedRuntimeCommand::ContactPayment { operation }
}

fn deliver(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    command: Command,
) -> (RetainedCommand, RuntimeResponse) {
    let retained = client.retain(typed(command)).unwrap();
    let preview = wallet.preview_command(session, retained.command()).unwrap();
    let approval = wallet.approve(session, &preview).unwrap();
    let response = client
        .deliver_once_authorized(&retained, &approval)
        .unwrap();
    (retained, response)
}

fn contribution(
    funding: &Id,
    fee: u64,
    slot: u8,
    target: &[u8],
    reserve: &[u8],
) -> ContributionRequest {
    ContributionRequest {
        admission: WalletAdmissionPolicy::NoExpiration,
        target_b64: cec_api::encode(target),
        reserve_b64: cec_api::encode(reserve),
        slot,
        certify_only: true,
        funding: vec![hex::encode(funding)],
        fee,
    }
}

fn selected_funding(
    selected: &SelectedOwner,
    request: &CreateWallet,
    environment: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    deadline: Instant,
) -> Vec<Id> {
    let mut current = selected
        .open_current(request, environment, settings, deadline)
        .unwrap();
    let genesis = environment.genesis.ledger().genesis_hash();
    let mut funding = Vec::new();
    for note in current.wallet.store.nam_notes(None, 64).unwrap() {
        let opening = note.opening().unwrap();
        if note.origin == genesis && opening.asset == cec_nam::note::NATIVE && opening.amount == 300
        {
            current
                .wallet
                .pndr_nam_eligible_data(&mut current.view, note.nullifier)
                .unwrap();
            funding.push(note.nullifier);
        }
    }
    funding.sort_unstable();
    assert_eq!(funding.len(), 2);
    funding
}

fn fee_evidence(
    client: &RuntimeClient,
    retained: &RetainedCommand,
    command: &str,
    deadline: Instant,
) -> pndr_api::FeeReleaseEvidence {
    while Instant::now() < deadline {
        if let Ok(response) = client.query_original(retained) {
            assert!(
                !matches!(response.status, ResponseStatus::Refused),
                "S02 approved original refused: {}",
                response_code(&response)
            );
            if let Ok(Response::FeeEvidence {
                command_id,
                evidence,
            }) = client.contact_payment(Command::FeeEvidence {
                command_id: command.into(),
            }) {
                assert_eq!(command_id, command);
                if evidence.group_b64.is_some() {
                    return evidence;
                }
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("S02 original protected contribution never acquired exact fee evidence");
}

fn response_code(response: &RuntimeResponse) -> String {
    serde_json::to_string(&response.error_code).unwrap()
}

fn check_refusal(response: &RuntimeResponse, expected: ResponseCode) {
    assert!(
        matches!(response.status, ResponseStatus::Refused) && response.error_code == Some(expected),
        "S02 unexpected refusal: {}",
        response_code(response)
    );
}

fn check_policy(client: &RuntimeClient, expected: Option<pndr_api::ContributionLimitsSelection>) {
    let Response::ContributionLimits { selection } =
        client.contact_payment(Command::ContributionLimits).unwrap()
    else {
        panic!("wrong native payer limits response");
    };
    assert_eq!(selection, expected);
}

fn recovered_budget(
    fixture: &Fixture<'_>,
    selection: pndr_api::ContributionLimitsSelection,
    original_command: &str,
    transaction: &str,
    blocked: ContributionRequest,
    deadline: Instant,
) -> Value {
    let started = Instant::now();
    let root = &fixture.native.root;
    let owner_root = root.join("owner");
    let restored = binding::restored_root(root);
    crate::pndr_owner_setup::private_directory(restored.parent().unwrap()).unwrap();
    let (mut recovery, session) = NativeWallet::begin_open(&owner_root, fixture.vault)
        .unwrap()
        .open_recovery(fixture.credential())
        .unwrap();
    let action = recovery
        .recovery_preview(
            &session,
            &fixture.account,
            &fixture.request,
            &fixture.environment,
            fixture.restore_request(deadline),
            &fixture.request.directory.join("saved/original-card.cec"),
            false,
        )
        .unwrap();
    recovery
        .restore(
            &session,
            action,
            fixture.credential(),
            &fixture.account,
            &fixture.request,
            &fixture.environment,
        )
        .unwrap();
    recovery.close().unwrap();
    let fence = read(&restored.join("same-pair-fence"), 262144);
    assert!(!fence.is_empty());
    assert!(restored.join("restore-complete").is_file());
    let source_recovery_ms = started.elapsed().as_millis();
    let opened = Instant::now();
    let (mut wallet, session) = NativeWallet::begin_open(&owner_root, fixture.vault)
        .unwrap()
        .open_recovered(
            fixture.credential(),
            &fixture.account,
            &fixture.request,
            &fixture.environment,
        )
        .unwrap();
    let config = wallet
        .selected(&session)
        .unwrap()
        .configure_restored(fixture.runtime_config())
        .unwrap();
    let settings = config.services.clone();
    let socket = config.socket.clone();
    assert_eq!(socket, root.join("r"));
    wallet
        .provision_chain_trust(
            &session,
            fixture.environment.genesis.clone(),
            &fixture.trust_input(GuardMode::Open),
            deadline,
        )
        .unwrap();
    let start = wallet
        .recovered_start_preview(
            &session,
            &fixture.request,
            &fixture.environment,
            &settings,
            false,
            deadline,
        )
        .unwrap();
    let grant = wallet
        .authorize_sensitive(
            &session,
            start.authorization_preview(),
            fixture.credential(),
        )
        .unwrap();
    wallet
        .start_recovered(
            &session,
            start,
            &grant,
            &fixture.request,
            &fixture.environment,
            &settings,
            config,
            deadline,
        )
        .unwrap();
    let client_root = restored.join("runtime-client");
    crate::pndr_owner_setup::new_directory(&client_root).unwrap();
    let client = wallet
        .runtime_client(&session, &socket, &client_root)
        .unwrap();
    check_policy(&client, Some(selection));
    let Response::Operation { operation } = client
        .contact_payment(Command::Query {
            command_id: original_command.into(),
        })
        .unwrap()
    else {
        panic!("S02 restored original operation unavailable")
    };
    assert_eq!(operation.command_id.as_deref(), Some(original_command));
    assert_eq!(operation.transaction_id_hex.as_deref(), Some(transaction));
    let refused = deliver(
        &wallet,
        &session,
        &client,
        Command::Contribute {
            command_id: client.new_contact_command_id().unwrap(),
            request: blocked,
        },
    )
    .1;
    check_refusal(&refused, ResponseCode::ContributionLimitExceeded);
    wallet.close().unwrap();
    json!({"same_pair_fence_sha256":hash(&fence),"restoration_ms":source_recovery_ms,
           "recovered_actor_open_and_budget_ms":opened.elapsed().as_millis(),"policy_generation":selection.generation,
           "exact_original_restored":true,"independently_funded_new_offer_refused":true})
}

fn exercise(fixture: &Fixture<'_>, funding: &[Id], deadline: Instant) -> Value {
    let root = &fixture.native.root;
    let custody = root.join("fee-custody");
    let target = candidate(&custody, TARGET);
    let reserve = reserve_bytes(&custody);
    let state_a = fixture.request.directory.join("runtime-client");
    let state_b = fixture.request.directory.join("runtime-client-concurrent");
    crate::pndr_owner_setup::new_directory(&state_a).unwrap();
    crate::pndr_owner_setup::new_directory(&state_b).unwrap();
    let (wallet, session) = fixture.open(deadline, GuardMode::Create);
    let client = wallet
        .runtime_client(&session, &root.join("o"), &state_a)
        .unwrap();
    let concurrent = wallet
        .runtime_client(&session, &root.join("o"), &state_b)
        .unwrap();
    check_policy(&client, None);
    let request = contribution(&funding[0], OFFER_FEE, 0, &target, &reserve);
    let fresh = |client: &RuntimeClient, request: ContributionRequest| Command::Contribute {
        command_id: client.new_contact_command_id().unwrap(),
        request,
    };
    let no_policy = deliver(&wallet, &session, &client, fresh(&client, request.clone())).1;
    check_refusal(&no_policy, ResponseCode::ContributionLimitsRequired);
    let selected = pndr_api::ContributionLimitsSelection {
        generation: 1,
        limits: ContributionLimits {
            window_blocks: 256,
            max_fee_atoms: OFFER_FEE,
            max_offers: 1,
            max_pending: 1,
        },
    };
    let set = deliver(
        &wallet,
        &session,
        &client,
        Command::SetContributionLimits {
            expected_generation: 0,
            limits: selected.limits,
        },
    )
    .1;
    assert!(
        !matches!(set.status, ResponseStatus::Refused),
        "S02 payer policy refusal: {}",
        response_code(&set)
    );
    check_policy(&client, Some(selected));
    let mut changed = request.clone();
    changed.fee += 1;
    let command = fresh(&client, request);
    let command_id = command.command_id().unwrap().to_owned();
    let original = client.retain(typed(command)).unwrap();
    assert!(client.deliver_once(&original).is_err());
    let changed = wallet
        .preview_command(
            &session,
            &typed(Command::Contribute {
                command_id: command_id.clone(),
                request: changed,
            }),
        )
        .unwrap();
    let wrong_grant = wallet.approve(&session, &changed).unwrap();
    assert!(
        client
            .deliver_once_authorized(&original, &wrong_grant)
            .is_err()
    );
    let preview = wallet
        .preview_command(&session, original.command())
        .unwrap();
    let grant = wallet.approve(&session, &preview).unwrap();
    let started = Instant::now();
    let cut =
        crate::runtime_client::test_drop_contact_reply_after_workflow(command_id.clone()).unwrap();
    let unknown = client.deliver_once_authorized(&original, &grant).unwrap();
    assert!(matches!(unknown.status, ResponseStatus::Unknown));
    let accepted = cut.lock().unwrap().take().unwrap();
    assert!(
        matches!(accepted.status, ResponseStatus::Accepted),
        "S02 protected offer refusal: {}",
        response_code(&accepted)
    );
    let receipt = client.receipt_file(&original).unwrap();
    let unknown_cipher = fs::read(&receipt).unwrap();
    let next = contribution(&funding[1], 1, 1, &target, &reserve);
    let denied = deliver(
        &wallet,
        &session,
        &concurrent,
        fresh(&concurrent, next.clone()),
    )
    .1;
    check_refusal(&denied, ResponseCode::ContributionLimitExceeded);
    let evidence = fee_evidence(&client, &original, &command_id, deadline);
    let protected_certified_ms = started.elapsed().as_millis();
    let request_id = original.local_request_id().to_owned();
    let digest = original.request_sha256_hex().to_owned();
    drop(concurrent);
    drop(client);
    wallet.close().unwrap();
    let restart = Instant::now();
    let (wallet, session) = fixture.open(deadline, GuardMode::Open);
    let client = wallet
        .runtime_client(&session, &root.join("o"), &state_a)
        .unwrap();
    let reopened = client.load(&request_id).unwrap();
    assert_eq!(reopened.request_sha256_hex(), digest);
    assert!(fs::read(&receipt).unwrap() == unknown_cipher);
    check_policy(&client, Some(selected));
    let after = fee_evidence(&client, &reopened, &command_id, deadline);
    assert_eq!(after.transaction_id_hex, evidence.transaction_id_hex);
    assert_eq!(after.group_b64, evidence.group_b64);
    assert!(client.deliver_once(&reopened).is_err());
    let denied = deliver(&wallet, &session, &client, fresh(&client, next.clone())).1;
    check_refusal(&denied, ResponseCode::ContributionLimitExceeded);
    let reopened_ms = restart.elapsed().as_millis();
    wallet.close().unwrap();
    let restoration = recovered_budget(
        fixture,
        selected,
        &command_id,
        &evidence.transaction_id_hex,
        next,
        deadline,
    );
    let raw = cec_api::decode(evidence.group_b64.as_deref().unwrap(), RESPONSE_LIMIT).unwrap();
    let group = FeeGroup::decode(&raw).unwrap();
    assert!(group.target == target && group.reserve == reserve);
    assert_eq!(group.additions.len(), 1);
    let addition = &group.additions[0];
    assert_eq!(addition.binding.slot, 0);
    let offered = cec_nam::operation::Candidate::decode(&addition.payment).unwrap();
    assert_eq!(offered.body.fee, OFFER_FEE);
    assert_eq!(offered.body.nullifiers.len(), 1);
    assert_eq!(offered.body.nullifiers[0].bytes(), funding[0]);
    assert_eq!(candidate_id(&addition.payment), evidence.transaction_id_hex);
    retain(&fee_file(&custody, PROTECTED, "group"), &raw);
    retain(
        &fee_file(&custody, PROTECTED, "candidate"),
        &addition.payment,
    );
    json!({"phase":"protected","ok":true,"approval_and_certificate_ms":protected_certified_ms,"same_runtime_reopen_ms":reopened_ms,
           "target_id":candidate_id(&target),"protected_id":evidence.transaction_id_hex,
           "group_sha256":hash(&raw),"group_bytes":raw.len(),"fee_atoms":OFFER_FEE,
           "no_policy_refused":true,"no_approval_refused":true,"changed_fee_grant_refused":true,
           "second_client_limit_refused":true,"reopened_actor_limit_refused":true,"same_original_retained":true,
           "original_reply_suppressed_after_accepted_workflow":true,"unknown_receipt_unchanged":true,
           "restored_generation":restoration})
}

#[test]
#[ignore = "requires selected S02 live chain and correctly isolated protected provider roles"]
fn phase() {
    let file =
        std::path::PathBuf::from(std::env::var_os("CEC_DPOS_S02_PROTECTED_REQUEST").unwrap());
    let mut value: Value = serde_json::from_slice(&read(&file, 64 * 1024)).unwrap();
    let coordinator: PinnedFile = serde_json::from_value(
        value
            .as_object_mut()
            .unwrap()
            .remove("coordinator")
            .unwrap(),
    )
    .unwrap();
    let native: Request = serde_json::from_value(value).unwrap();
    let root = &native.root;
    assert_eq!(native.phase, "protected");
    assert!(cec_core::dpos_s02_candidate::checked_run_root(root));
    assert!(file.starts_with(root) && file.canonicalize().unwrap() == file);
    crate::pndr_owner_setup::private_directory(root).unwrap();
    let timeout = native.timeout_seconds.unwrap_or(900);
    assert!((1..=1800).contains(&timeout));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let (genesis, profile) = native.load_genesis(deadline);
    let genesis = std::sync::Arc::new(genesis);
    assert!(genesis.ledger().descriptor().dpos_s02_candidate());
    let authorization = pinned(native.authorization.as_ref().unwrap(), root, 64 * 1024);
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let provider = binding::verify_manifest(&manifest).unwrap();
    let history = root.join("history");
    let helper_path = native.history_helper.as_deref().unwrap();
    let helper = PinnedFile {
        path: helper_path.into(),
        sha256_hex: manifest["native_artifacts"]["observer_sha256_hex"]
            .as_str()
            .unwrap()
            .to_owned(),
    };
    let archive = &provider.workers["archive"];
    let environment = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper_path,
        engine_genesis: native.engine_genesis.as_deref().unwrap(),
        history_blocks: &history,
        original_height: native.history_height.unwrap(),
        archive_worker: ArchiveWorkerPin {
            path: archive.path.clone(),
            sha256: archive.sha256,
        },
    };
    let owner = root.join("owner");
    let identity: Value =
        serde_json::from_slice(&read(&root.join("owner-identity.json"), 2048)).unwrap();
    let key = id(identity["owner_key_hex"].as_str().unwrap());
    assert_eq!(key, provider.owners[0].owner_key);
    assert_eq!(
        identity["network_id_hex"],
        hex::encode(genesis.ledger().context().network)
    );
    let secret = Zeroizing::new(read(&root.join("owner-password.bin"), 32));
    let credential = || Credential::Password {
        slot: SLOT,
        password: &secret,
    };
    let vault = id(identity["vault_id_hex"].as_str().unwrap());
    let mut setup = ProtectedSetup::open(&owner, vault, credential()).unwrap();
    let context = genesis.ledger().context();
    let account = AccountBinding {
        context: AccountContext::from_setup(&environment),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: id(identity["backend_id_hex"].as_str().unwrap()),
            version: 1,
            genesis: genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let create = CreateWallet {
        command_id: hex::decode(identity["setup_command_id_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        directory: binding::owner_root(root),
        transport: TransportMode::Off,
    };
    setup
        .initialize(credential(), &account, &create, &environment)
        .unwrap();
    let selected = setup
        .enroll(credential(), &account, &create, &environment)
        .unwrap();
    let (_process, service_settings) = services(root, &selected, coordinator, &provider, deadline);
    let history_trust = root.join("protected-history-trust.json");
    let trust = profile.trust();
    retain(&history_trust,&serde_json::to_vec(&json!({"schema":DPOS_S02_HISTORY_SOURCE_SCHEMA,
        "history":{"schema":CURRENT_HISTORY_SOURCE_SCHEMA,"profile":binding::PROFILE,
            "source":{"schema":HISTORY_SOURCE_SCHEMA,"address":native.api(),"engine_genesis_sha256_hex":native.engine_genesis_sha256_hex},
            "genesis_artifact_hex":hex::encode(trust.genesis.artifact),"proof_hex":hex::encode(trust.genesis.proof),
            "policy_hex":hex::encode(trust.genesis.policy),"descriptor_hex":hex::encode(trust.descriptor),
            "local_authorization_b64":cec_api::encode(&authorization)},
        "history_helper_path":helper.path,"history_helper_sha256_hex":helper.sha256_hex,"binding":manifest["pndr_binding"],
    })).unwrap());
    let ready = selected
        .protect(
            &create,
            &environment,
            service_settings.clone(),
            history_trust,
        )
        .unwrap();
    let saved = create.directory.join("saved");
    crate::pndr_owner_setup::new_directory(&saved).unwrap();
    let checked = selected
        .save_recovery(
            &ready,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    assert!(checked.report.read_back_authenticated);
    let status = selected.protection_status(&ready).unwrap();
    assert_eq!(status.state, SetupState::ReadyToReceive);
    assert!(status.service_protection_verified);
    let card = ready.recovery_card();
    let funding = selected_funding(
        &selected,
        &create,
        &environment,
        &service_settings,
        deadline,
    );
    drop(ready);
    drop(setup);
    let fixture = Fixture {
        native: &native,
        environment,
        account,
        request: create,
        vault,
        secret,
        helper,
        services: service_settings,
        provider,
        card,
    };
    let result = exercise(&fixture, &funding, deadline);
    println!("S02_FEE_RESULT {result}");
}
