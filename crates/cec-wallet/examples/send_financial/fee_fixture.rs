//! Managed S06 caller using the actual loopback node, original protected account,
//! durable writer certificates and independently replayed Comet checkpoints.
use super::*;
#[path = "activity_fixture.rs"]
mod activity_fixture;
#[path = "capacity_fixture.rs"]
mod capacity_fixture;
#[path = "direct_send.rs"]
mod direct_send;
#[path = "integrated_managed.rs"]
mod integrated_managed;
#[path = "gui_s02_accounting.rs"]
mod gui_s02_accounting;
#[path = "gui_s02_setup.rs"]
mod gui_s02_setup;
#[path = "gui_s05_original_audit.rs"]
mod gui_s05_original_audit;
#[path = "gui_s05_recipient_audit.rs"]
mod gui_s05_recipient_audit;
#[path = "gui_s18_installed.rs"]
mod gui_s18_installed;
use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode};
use cec_api::{Code, Request};
use cec_core::{conditional::FeeGroup, pndr_s28_capacity::DposS06Local};
use cec_nam::operation::{Candidate, Kind};
use cec_wallet::{
    WalletAdmissionPolicy,
    native_network::{DraftFields, DraftRow},
    native_network_input::SignedInput,
    native_send_planning::SendChoices,
    pndr_api::{
        Command as WalletCommand, ContributionRequest, PaymentLeg, Response as WalletResponse,
    },
    protected_setup::ProtectedSetup,
    runtime_client::{OriginalCommandRoute, RuntimeClient},
    runtime_ipc::ResponseStatus,
    send_plan_policy::{DeadlineChoice, FeeChoice},
};
use std::collections::BTreeMap;

const PIN_HEIGHT: u64 = 2 * DposS06Local::EPOCH_BLOCKS + 1;
const PRINCIPAL: u64 = 750;
const TARGET_FEE: u64 = 1;
const CONTRIBUTION_FEE: u64 = 9;
const FUNDED_SECONDS: u64 = 1800;
const WAIT_TIMEOUT: Duration = Duration::from_secs(1200);
const WAIT_POLL: Duration = Duration::from_secs(4);

fn save(name: &str, value: &impl serde::Serialize) {
    save_at(&root().join(name), value);
}

fn save_at(path: &Path, value: &impl serde::Serialize) {
    put(path, &serde_json::to_vec(value).unwrap());
}

fn load<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_slice(&fs::read(root().join(name)).unwrap()).unwrap()
}

fn wait<T>(label: &str, mut sample: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        if let Some(result) = sample() {
            return result;
        }
        assert!(Instant::now() < deadline, "{label}");
        std::thread::sleep(WAIT_POLL);
    }
}

fn identity() {
    let base = root().join("custody");
    mkdir(&base);
    let owners = [(0, "alice"), (1, "bob"), (2, "carol")]
        .into_iter()
        .filter(|(index, _)| !matches!(fixture(), Fixture::GuiS18 | Fixture::GuiS25) || *index != 1)
        .map(|(index, label)| {
            let directory = base.join(role(index).name());
            let vault = random();
            let mut setup = NativeSetup::begin(
                &root().join(format!("setup-{}", role(index).name())),
                SetupIntent::create(
                    random(),
                    vault,
                    random(),
                    random(),
                    &directory,
                    "S06 isolated contribution owner",
                    ProtectionChoice::Password { slot: SLOT },
                )
                .unwrap(),
            )
            .unwrap();
            let custody = setup
                .create_root(
                    Protection::Password {
                        slot: SLOT,
                        password: fixture_password(),
                    },
                    credential(),
                )
                .unwrap();
            save(&format!("vault-{}.json", role(index).name()), &vault);
            (
                label.into(),
                json!(hex::encode(setup.public_owner(&custody).unwrap())),
            )
        })
        .collect::<serde_json::Map<String, Value>>();
    save(
        "protected-owner-keys.json",
        &json!({
            "schema":"cec-wallet-w16-w20-s06-protected-owner-keys-v1","owners":owners
        }),
    );
    save(
        "identity-input.json",
        &json!({"schema":"cec-dpos-s06-identity-v1","root":root()}),
    );
}

fn enroll(
    env: &SetupEnvironment<'_>,
    source_owners: [Id; 3],
    workers: &Workers,
    mut prepare_payer: impl FnMut(&mut Owner),
) -> (Vec<Owner>, Services, WallClock) {
    for name in ["p", "q", "r"] {
        mkdir(&root().join("w").join(name));
    }
    let context = AccountContext::from_setup(env);
    let mut owners = Vec::new();
    let mut services = Vec::new();
    for index in 0..3 {
        let role = role(index);
        let directory = root().join("custody").join(role.name());
        let vault = load(&format!("vault-{}.json", role.name()));
        let mut setup = NativeSetup::open(&root().join(format!("setup-{}", role.name()))).unwrap();
        let mut custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
        setup.acquire_custody(&mut custody, credential()).unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), source_owners[index]);
        let owner_record = format!("owner-{}.json", role.name());
        let original = if root().join(&owner_record).exists() {
            load::<Value>(&owner_record)
        } else {
            let original = json!({
                "vault": vault, "command_id": <[u8; 16]>::try_from(&random()[..16]).unwrap(),
                "backend": BackendReference {
                    opaque_id: random(), version: 1, genesis: context.genesis,
                    configuration: context.configuration, profile: context.profile,
                },
            });
            save(&owner_record, &original);
            original
        };
        assert_eq!(
            serde_json::from_value::<Id>(original["vault"].clone()).unwrap(),
            vault
        );
        let binding = AccountBinding {
            backend: serde_json::from_value(original["backend"].clone()).unwrap(),
            context,
        };
        let request = CreateWallet {
            command_id: serde_json::from_value(original["command_id"].clone()).unwrap(),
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
        services.push(
            wallet
                .fixture_prepare_services(&session, fixture(), role, env)
                .unwrap(),
        );
        owners.push(Owner {
            setup,
            wallet,
            session,
            account,
            request,
            network,
            vault,
            binding,
        });
    }
    let time = now();
    put(&root().join("clock"), &time.to_be_bytes());
    put(&root().join("funding-origin"), &time.to_be_bytes());
    let service = Services::start(
        services.try_into().ok().unwrap(),
        workers,
        Instant::now() + Duration::from_secs(300),
    )
    .unwrap();
    let clock = WallClock::start();
    let funded_seconds = fixture().gui_payment_funded_seconds().unwrap_or(FUNDED_SECONDS);
    let required_until = time.checked_add(funded_seconds).unwrap();
    for index in [1, 2, 0] {
        let owner = &mut owners[index];
        // Recipients have published their signed policies. The payer's local
        // contact reader still owns the pre-protection writer boundary.
        if index == 0 {
            prepare_payer(owner);
        }
        let role = role(index);
        let settings = owner
            .wallet
            .fixture_service_settings(&owner.session, fixture(), role, workers, required_until)
            .unwrap();
        let history = owner
            .wallet
            .fixture_retain_history(&owner.session, fixture(), role, env, workers, source_owners)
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
        let status = owner
            .wallet
            .fixture_protection_status(&owner.session, fixture(), role, &enrollment)
            .unwrap();
        assert!(status.service_protection_verified);
        assert!(matches!(
            status.state,
            cec_wallet::pndr_owner_setup::SetupState::ReadyToReceive
        ));
        for (kind, bytes) in ["receive", "change"].into_iter().zip(
            owner
                .wallet
                .fixture_signed_policies(&owner.session, fixture(), role)
                .unwrap(),
        ) {
            put(
                &root().join(format!("{}-{kind}.public", role.name())),
                &bytes,
            );
        }
        eprintln!("S06 protected enrollment {}", role.name());
    }
    (owners, service, clock)
}

fn api(address: &str, request: Request) -> cec_api::Result<Value> {
    cec_api::http::post_blocking(
        address.parse().unwrap(),
        &request,
        1024 * 1024,
        Duration::from_secs(30),
    )?
    .into_result()
}

fn monetary_counts(genesis: &ApplicationGenesis) -> Value {
    let manifest = genesis
        .ledger()
        .descriptor()
        .local_pndr_authorization()
        .unwrap()
        .manifest();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rows = manifest["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let token = fs::read_to_string(
                root().join(format!("native/validators/v{index:03}/metrics-token")),
            )
            .unwrap();
            let authorization = format!("Bearer {}", token.trim());
            let raw = runtime
                .block_on(cec_api::http::post_raw(
                    row["api_address"].as_str().unwrap().parse().unwrap(),
                    "/v0",
                    serde_json::to_vec(&Request::GetMetrics).unwrap(),
                    1024 * 1024,
                    Duration::from_secs(30),
                    Some(&authorization),
                ))
                .unwrap();
            let metrics = serde_json::from_slice::<cec_api::Response>(&raw)
                .unwrap()
                .into_result()
                .unwrap();
            json!({"fee_market": metrics["fee_market_requests"], "ordinary": metrics["submitted"]})
        })
        .collect::<Vec<_>>();
    json!(rows)
}

fn fee_evidence(
    client: &RuntimeClient,
    route: &OriginalCommandRoute,
) -> cec_wallet::pndr_api::FeeReleaseEvidence {
    let command_id = fee_command_id(route);
    wait("original release evidence", || {
        read_fee_evidence(client, &command_id)
    })
}

fn fee_command_id(route: &OriginalCommandRoute) -> String {
    match route.load_original().unwrap().command() {
        cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation } => {
            operation.command_id().unwrap().to_owned()
        }
        _ => panic!("fee original"),
    }
}

fn read_fee_evidence(
    client: &RuntimeClient,
    command_id: &str,
) -> Option<cec_wallet::pndr_api::FeeReleaseEvidence> {
    match client.contact_payment(WalletCommand::FeeEvidence {
        command_id: command_id.to_owned(),
    }) {
        Ok(WalletResponse::FeeEvidence { evidence, .. }) => Some(evidence),
        _ => None,
    }
}

fn display(
    owner: &Owner,
    client: &RuntimeClient,
    route: &OriginalCommandRoute,
) -> cec_wallet::native_network::NativeFeeDisplay {
    owner
        .network
        .observe_original_fee(&owner.wallet, &owner.session, &owner.account, client, route)
        .unwrap()
}

fn sync(owner: &Owner, client: &RuntimeClient, env: &SetupEnvironment<'_>) {
    use cec_wallet::runtime_ipc::ResponseCode;

    let before = client.status_details().unwrap();
    let previous = before.verified_height;
    let acquire_history = || {
        let request = client.sync().unwrap();
        let preview = owner
            .wallet
            .preview_command(&owner.session, request.command())
            .unwrap();
        let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
        let response = client.deliver_once_authorized(&request, &grant).unwrap();
        if response.error_code == Some(ResponseCode::TransportBusy) {
            return None;
        }
        assert!(
            matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Unknown
            ),
            "signed owner history intake: {}",
            serde_json::to_string(&response.error_code).unwrap()
        );
        Some(response.status)
    };
    let height = if env
        .history_blocks
        .join(format!("commit-{}.json", previous + 2))
        .is_file()
    {
        if matches!(fixture(), Fixture::GuiS18 | Fixture::GuiS25) {
            let deadline = Instant::now() + WAIT_TIMEOUT;
            let mut observe_only = false;
            loop {
                assert!(
                    Instant::now() < deadline,
                    "installed peer signed history and private scan"
                );
                // A managed Status is evaluated on the same control lane as
                // Sync. Require an actual observation after a lost reply.
                if let Ok(status) = client.status_details() {
                    assert!(
                        status.verified_height >= previous
                            && status.private_scan_height >= before.private_scan_height,
                        "installed peer history regressed"
                    );
                    let advanced = status.verified_height > previous
                        || status.private_scan_height > before.private_scan_height;
                    if advanced && status.private_scan_height == status.verified_height {
                        break status.verified_height;
                    }
                    observe_only |= advanced;
                    if !observe_only && Instant::now() < deadline {
                        // Only reacquire nonfinancial history on an unchanged
                        // cut. Each attempt has its own native grant and receipt.
                        observe_only = acquire_history() == Some(ResponseStatus::Accepted);
                    }
                }
                std::thread::sleep(
                    WAIT_POLL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        } else {
            wait("own signed history intake", acquire_history);
            wait("signed owner history observation", || {
                let status = client.status_details().ok()?;
                (status.verified_height > previous
                    && status.private_scan_height == status.verified_height)
                    .then_some(status.verified_height)
            })
        }
    } else {
        previous
    };
    let live = serde_json::to_value(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .unwrap(),
    )
    .unwrap();
    if height > live["state_height"].as_u64().unwrap() {
        owner
            .wallet
            .renew_chain_trust(
                &owner.session,
                env.engine_genesis,
                env.history_blocks,
                height + 1,
                Instant::now() + Duration::from_secs(180),
            )
            .unwrap();
    }
}

fn contribution(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    request: ContributionRequest,
    name: &str,
    loss: Option<&reply_loss::ReplyLoss>,
) -> OriginalCommandRoute {
    let mut review = owner
        .network
        .review_contribution(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            request,
        )
        .unwrap();
    owner
        .network
        .publish_contribution_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut review,
            |view| save(&format!("{name}-exact-review.json"), view),
        )
        .unwrap();
    let approved = owner
        .network
        .approve_contribution(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            review,
        )
        .unwrap();
    save(
        &format!("{name}-original.json"),
        &json!({
            "original":approved.original().local_request_id(),
            "request_sha256":approved.original().request_sha256_hex(),
        }),
    );
    if let Some(proxy) = loss {
        let typed = approved.original().load_original().unwrap();
        let cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation } =
            typed.command()
        else {
            panic!("approved Contribute route")
        };
        proxy.withhold_once(operation.command_id().unwrap());
    }
    let dispatched = approved.deliver_once(client);
    let response = dispatched.result.unwrap();
    save(&format!("{name}-initial-transport.json"), &response);
    if let Some(proxy) = loss {
        assert!(proxy.dropped.load(std::sync::atomic::Ordering::Acquire));
        assert!(matches!(response.status, ResponseStatus::Unknown));
        // Query precisely this retained original before considering action.
        let queried = dispatched.original.query_original();
        match &queried {
            Ok(response) => save("first-query-after-lost-contribution-reply.json", response),
            Err(error) => save(
                "first-query-after-lost-contribution-reply.error.json",
                &error.to_string(),
            ),
        }
        queried.unwrap();
    } else {
        assert!(matches!(response.status, ResponseStatus::Accepted));
    }
    dispatched.original
}

fn request(group: &FeeGroup, funding: Id) -> ContributionRequest {
    ContributionRequest {
        admission: WalletAdmissionPolicy::NoExpiration,
        target_b64: cec_api::encode(&group.target),
        reserve_b64: cec_api::encode(&group.reserve),
        funding: vec![hex::encode(funding)],
        fee: CONTRIBUTION_FEE,
        slot: 0,
        certify_only: false,
        review: None,
    }
}

fn start_client(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    loss: bool,
) -> (Arc<RuntimeClient>, reply_loss::ReplyLoss) {
    let time = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let funded_until = time.checked_add(FUNDED_SECONDS).unwrap();
    let config = runtime_config(owner, env, workers, funded_until, None);
    let start = Instant::now();
    let deadline = if matches!(fixture(), Fixture::S06FeesR4 | Fixture::S06FeesR5) {
        let funded_wall = UNIX_EPOCH
            .checked_add(Duration::from_secs(funded_until))
            .unwrap();
        let remaining = funded_wall
            .duration_since(SystemTime::now())
            .expect("original S06 funded window expired");
        start.checked_add(remaining).unwrap()
    } else {
        start + Duration::from_secs(600)
    };
    owner
        .wallet
        .start(&owner.session, config, deadline)
        .unwrap();
    let state = owner.request.directory.join("runtime-client");
    if loss && !state.exists() {
        mkdir(&state);
    }
    let proxy = owner.request.directory.join("client.sock");
    let actor = owner.request.directory.join("actor.sock");
    let transport = if loss {
        reply_loss::ReplyLoss::contribution(
            &proxy,
            &actor,
            &root().join("lost-real-contribution-reply.json"),
        )
    } else {
        reply_loss::ReplyLoss::observe_only(
            &proxy,
            &actor,
            &root().join("cold-unexpected-dispatch.json"),
        )
    };
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &proxy, &state)
            .unwrap(),
    );
    (client, transport)
}

fn payment_draft(owner: &mut Owner, receiving: &[u8], memo: &str) -> (Id, Id) {
    let draft = random();
    let revision = random();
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
                    input: receiving.to_vec(),
                    payment: PaymentLeg {
                        root_hex: hex::encode(&receiving[11..43]),
                        asset_hex: hex::encode(NATIVE),
                        amount: PRINCIPAL,
                    },
                }],
                memo: memo.into(),
                private_note: String::new(),
                request_id: None,
                fee: TARGET_FEE,
            },
        )
        .unwrap();
    (draft, revision)
}

fn payment_input_context(owner: &Owner) -> cec_crypto::pndr_nd1::Context {
    let context = owner.binding.context;
    cec_crypto::pndr_nd1::Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap()
}

fn payment_input<'a>(
    receiving: &'a [u8],
    delivery: &'a cec_crypto::pndr_nd1::Context,
) -> SignedInput<'a> {
    SignedInput::Receiving {
        bytes: receiving,
        intended_contact: cec_crypto::pndr_contacts::ContactPublicKey::parse(
            receiving[11..43].try_into().unwrap(),
        )
        .unwrap(),
        expected_delivery: delivery,
    }
}

fn payment_plan(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    draft: Id,
    revision: Id,
    inputs: &[SignedInput<'_>],
) -> cec_wallet::native_send_planning::NativeSendPlan {
    owner
        .network
        .plan_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            draft,
            revision,
            inputs,
            SendChoices {
                maximum: false,
                fee: FeeChoice::Custom {
                    atoms: TARGET_FEE.to_string(),
                },
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap()
}

fn create_target(
    owner: &mut Owner,
    client: &Arc<RuntimeClient>,
    transport: &reply_loss::ReplyLoss,
    receiving: &[u8],
) -> OriginalCommandRoute {
    let (draft, revision) = payment_draft(owner, receiving, "S06 selected local original");
    let delivery = payment_input_context(owner);
    let inputs = [payment_input(receiving, &delivery)];
    let plan = || payment_plan(owner, client, draft, revision, &inputs);
    let mut review = owner
        .network
        .review_reserve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            plan(),
            &inputs,
        )
        .unwrap();
    let mut alternate = owner
        .network
        .review_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            plan(),
            &inputs,
        )
        .unwrap();
    assert_eq!(review.original_id(), alternate.original_id());
    owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut review,
            &inputs,
            |view| save("target-exact-reserve-only-review.json", view),
        )
        .unwrap();
    owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut alternate,
            &inputs,
            |view| save("alternate-confirm-review.json", view),
        )
        .unwrap();
    let approved = owner
        .network
        .approve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            review,
            &inputs,
        )
        .unwrap();
    let original = approved.original();
    let original_digest = original.request_sha256_hex().to_owned();
    let Err(refusal) = owner.network.approve_send(
        &owner.wallet,
        &owner.session,
        &owner.account,
        client,
        alternate,
        &inputs,
    ) else {
        panic!("alternate Confirm replaced the reviewed Reserve");
    };
    assert_eq!(refusal.original_id, original.local_request_id());
    assert!(refusal.retained_original.is_none());
    let retained = original.load_original().unwrap();
    assert!(matches!(
        retained.command(),
        cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: WalletCommand::Reserve { .. }
        }
    ));
    assert_eq!(retained.request_sha256_hex(), original_digest);
    assert_eq!(transport.financial_dispatches(), [0; 3]);
    assert_eq!(transport.contribution_dispatches(), 0);
    save(
        "alternate-confirm-refusal.json",
        &json!({"original":refusal.original_id, "request_sha256":original_digest,
            "confirm_refused":true, "reserve_still_exact":true, "financial_dispatches":[0, 0, 0]}),
    );
    save(
        "target-original.json",
        &json!({"original":approved.original().local_request_id(),
                                       "request_sha256":approved.original().request_sha256_hex()}),
    );
    let dispatched = approved.deliver_once(client);
    let response = dispatched.result.unwrap();
    save("target-initial-transport.json", &response);
    if !matches!(response.status, ResponseStatus::Accepted) {
        let observation = dispatched.original.query_original().unwrap();
        save("first-query-after-reserve-reply.json", &observation);
        assert!(matches!(response.status, ResponseStatus::Unknown));
    }
    dispatched.original
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    Create,
    Observe,
    Continue,
    ContinuePrepared,
    ReconcileProvedReserve,
}

impl TargetMode {
    fn continuing(self) -> bool {
        matches!(
            self,
            Self::Continue | Self::ContinuePrepared | Self::ReconcileProvedReserve
        )
    }
}

fn full(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    address: &str,
    resumed_anchor: Option<&Path>,
    target_mode: TargetMode,
) {
    let (anchor_path, trust_mode) = if let Some(path) = resumed_anchor {
        (path.to_owned(), GuardMode::Open)
    } else {
        save(
            "wallet-start-anchor-request.json",
            &json!({"original_height":env.original_height}),
        );
        (root().join("wallet-start-anchor.json"), GuardMode::Create)
    };
    let anchor = wait("fresh independently observed startup anchor", || {
        fs::read(&anchor_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<u64>(&bytes).ok())
    });
    trust(owner, env, anchor, trust_mode);
    let time = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(now() < time + FUNDED_SECONDS);
    let funding: BTreeMap<u64, Id> = if resumed_anchor.is_some() {
        load("authenticated-disjoint-funding.json")
    } else {
        let settings = owner
            .wallet
            .fixture_service_settings(
                &owner.session,
                fixture(),
                Role::Payer,
                workers,
                time + FUNDED_SECONDS,
            )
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
        save("authenticated-disjoint-funding.json", &funding);
        funding
    };
    let selected: Option<Value> =
        (target_mode != TargetMode::Create).then(|| load("target-original.json"));
    if target_mode.continuing() {
        let exact = selected.as_ref().unwrap()["original"].as_str().unwrap();
        let id = <[u8; 16]>::try_from(hex::decode(exact).unwrap()).unwrap();
        let disposition = owner
            .wallet
            .fixture_guarded_original_disposition(&owner.session, fixture(), Role::Payer, id)
            .unwrap();
        save_at(
            &resumed_anchor
                .unwrap()
                .parent()
                .unwrap()
                .join("guarded-target-before-continue.json"),
            &disposition,
        );
        assert!(disposition.workflow_present);
        let facts = disposition.retained.unwrap();
        use cec_wallet::s03_financial_fixture::S03GuardedIntentState;
        assert!(matches!(
            (target_mode, facts.intent, facts.send_request_present),
            (TargetMode::Continue, S03GuardedIntentState::Absent, false)
                | (
                    TargetMode::ContinuePrepared,
                    S03GuardedIntentState::Prepared,
                    true
                )
                | (
                    TargetMode::ReconcileProvedReserve,
                    S03GuardedIntentState::Proved,
                    true
                )
        ));
        if target_mode == TargetMode::ReconcileProvedReserve {
            assert!(
                facts.proof_dispatched && facts.outbox_present && facts.potential_external_exposure
            );
        } else {
            assert!(
                !facts.proof_dispatched
                    && !facts.outbox_present
                    && !facts.potential_external_exposure
                    && !facts.receipt_present
            );
        }
    }
    let (client, transport) = start_client(owner, env, workers, true);
    let mut reconciled_candidate = None;
    let retained_target = selected.map(|selected| {
        let route = owner
            .network
            .open_original_with_client(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                selected["original"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(
            route.request_sha256_hex(),
            selected["request_sha256"].as_str().unwrap()
        );
        assert!(matches!(
            route.load_original().unwrap().command(),
            cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::Reserve { .. }
            }
        ));
        let recorded = route.recorded_response_with_client(&client);
        let query = route.query_original();
        let evidence = read_fee_evidence(&client, &fee_command_id(&route));
        let status = client.status_details().unwrap();
        assert_eq!(transport.financial_dispatches(), [0; 3]);
        assert_eq!(transport.contribution_dispatches(), 0);
        let record = if target_mode.continuing() {
            resumed_anchor.unwrap().parent().unwrap().join("target-before-continue.json")
        } else {
            root().join("target-first-retained-readback.json")
        };
        save_at(
            &record,
            &json!({"initial_transport":recorded.as_ref().ok().and_then(Option::as_ref),
                "transport_error":recorded.as_ref().err().map(|error| error.to_string()),
                "owner_query":query.as_ref().ok(),
                "query_error":query.as_ref().err().map(|error| error.to_string()),
                "pending_commands":status.pending_commands, "reserve_evidence":evidence,
                "new_financial_dispatches":[0, 0, 0], "new_contribution_dispatches":0}),
        );
        let observation = query.unwrap();
        if target_mode.continuing() {
            assert!(evidence.is_none());
            assert_eq!(
                status.pending_commands,
                u32::from(target_mode != TargetMode::Continue)
            );
            assert!(matches!(recorded.unwrap().unwrap().status, ResponseStatus::Unknown));
            let Some(WalletResponse::Operation { operation }) = observation.contact_payment else {
                panic!("owning Query did not expose the retained Reserve workflow");
            };
            use cec_wallet::pndr_api::FinancialState;
            let expected_state = match target_mode {
                TargetMode::ContinuePrepared => FinancialState::Preparing,
                TargetMode::ReconcileProvedReserve => FinancialState::OutcomeUncertain,
                _ => FinancialState::IntentRetained,
            };
            assert!(operation.reserve_only && operation.financial == expected_state);
            if target_mode == TargetMode::ReconcileProvedReserve {
                let candidate = operation.transaction_id_hex.expect("prepared exact original candidate");
                let record = resumed_anchor.unwrap().parent().unwrap();
                if record.ends_with("retained-reserve-v3") {
                    let prior: Value = load("retained-reserve-v2/target-before-continue.json");
                    assert_eq!(
                        prior["owner_query"]["contact_payment"]["operation"]["transaction_id_hex"].as_str(),
                        Some(candidate.as_str())
                    );
                }
                save_at(&record.join("reconciled-candidate-id.json"), &candidate);
                reconciled_candidate = Some(candidate);
            } else {
                assert!(operation.transaction_id_hex.is_none());
            }
        } else {
            assert!(
                evidence.is_some(),
                "retained original has no authenticated Reserve; preserve the exact workflow before taking any further action (owner readback {})",
                serde_json::to_string(&observation.status).unwrap()
            );
        }
        (route, evidence)
    });
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let own_change = fs::read(root().join("p-change.public")).unwrap();
    if resumed_anchor.is_some() {
        for policy in [&own_change, &receiving] {
            let root_hex = hex::encode(&policy[11..43]);
            assert!(matches!(
                client.contact_payment(WalletCommand::Contact { root_hex }),
                Ok(WalletResponse::Contact { .. })
            ));
        }
    } else {
        import_policy(owner, &client, &own_change, "S06 exact change owner");
        import_policy(owner, &client, &receiving, "S06 protected recipient");
    }
    sync(owner, &client, env);
    let before = client.ordinary_balances().unwrap();
    assert_eq!(before.ordinary_cec(), 1070);
    if matches!(
        target_mode,
        TargetMode::ContinuePrepared | TargetMode::ReconcileProvedReserve
    ) {
        let cec = before
            .assets
            .iter()
            .find(|row| row.asset == NATIVE)
            .unwrap();
        assert_eq!(cec.reserved_inputs.atomic().0, 1000);
        assert_eq!(cec.available_at_cut.atomic().0, 70);
        save_at(
            &resumed_anchor
                .unwrap()
                .parent()
                .unwrap()
                .join("prepared-balances-before-continue.json"),
            &before,
        );
    }
    if target_mode == TargetMode::Create {
        save("before-balances.json", &before);
    }

    let reconcile_writer_counts =
        (target_mode == TargetMode::ReconcileProvedReserve).then(|| monetary_counts(&env.genesis));
    let (target, reserve) = if let Some((target, evidence)) = retained_target {
        let evidence = if let Some(evidence) = evidence {
            evidence
        } else {
            assert!(target_mode.continuing());
            assert!(now() < time + FUNDED_SECONDS);
            let command_id = target.local_request_id().to_owned();
            let request = client
                .retain(
                    cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                        operation: WalletCommand::Continue { command_id },
                    },
                )
                .unwrap();
            let review = owner
                .wallet
                .preview_command(&owner.session, request.command())
                .unwrap();
            let approval = owner.wallet.approve(&owner.session, &review).unwrap();
            let record = if target_mode != TargetMode::Continue {
                resumed_anchor.unwrap().parent().unwrap()
            } else {
                root()
            };
            if target_mode == TargetMode::ReconcileProvedReserve {
                let current = target.query_original().unwrap();
                assert!(matches!(current.status, ResponseStatus::Observed));
                let Some(WalletResponse::Operation { operation }) = &current.contact_payment else {
                    panic!("current owner did not rejoin exact Reserve workflow");
                };
                assert_eq!(
                    operation.command_id.as_deref(),
                    Some(target.local_request_id())
                );
                assert_eq!(
                    operation.original_request_sha256_hex.as_deref(),
                    Some(target.request_sha256_hex())
                );
                assert_eq!(
                    operation.transaction_id_hex.as_ref(),
                    reconciled_candidate.as_ref()
                );
                save_at(
                    &record.join("target-current-query-before-reconcile.json"),
                    &current,
                );
            }
            let response = client.deliver_once_authorized(&request, &approval).unwrap();
            save_at(&record.join("target-continue-transport.json"), &response);
            let readback = target.query_original();
            save_at(
                &record.join("target-after-continue-query.json"),
                &json!({
                    "response": readback.as_ref().ok(),
                    "error": readback.as_ref().err().map(|error| error.to_string()),
                }),
            );
            assert!(matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Unknown | ResponseStatus::Observed
            ));
            fee_evidence(&client, &target)
        };
        (target, evidence)
    } else {
        let target = create_target(owner, &client, &transport, &receiving);
        let reserve = fee_evidence(&client, &target);
        (target, reserve)
    };
    let target_id = cec_api::id(&reserve.transaction_id_hex).unwrap();
    if let Some(before_reconcile) = reconcile_writer_counts {
        let records = resumed_anchor.unwrap().parent().unwrap();
        let candidate = reconciled_candidate.unwrap();
        assert_eq!(candidate, reserve.transaction_id_hex);
        assert_eq!(monetary_counts(&env.genesis), before_reconcile);
        assert_eq!(transport.financial_dispatches(), [0, 0, 1]);
        assert_eq!(transport.contribution_dispatches(), 0);
        save_at(
            &records.join("reserve-reconciliation-effects.json"),
            &json!({
                "original":target.local_request_id(),
                "request_sha256":target.request_sha256_hex(),
                "candidate":candidate,
                "new_ipc_reserve":0, "exact_observation_continue":1,
                "network_counters_before_and_after":before_reconcile
            }),
        );
    }
    let group_data = api(
        address,
        Request::GetFeeGroup {
            target_id_hex: reserve.transaction_id_hex,
        },
    )
    .unwrap();
    let group = FeeGroup::decode(
        &cec_api::decode(
            group_data["group_b64"].as_str().unwrap(),
            cec_core::conditional::MAX_GROUP_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    let candidate = Candidate::decode(&group.target).unwrap();
    assert_eq!(candidate.identity().unwrap(), target_id);
    assert!(matches!(candidate.body.kind, Kind::Transfer));
    assert_eq!(candidate.body.fee, TARGET_FEE);
    assert_eq!(
        candidate
            .body
            .nullifiers
            .iter()
            .map(|row| row.bytes())
            .collect::<Vec<_>>(),
        [funding[&1000]]
    );
    assert_eq!(
        cec_api::encode(&group.reserve),
        reserve.reserve_b64.unwrap()
    );
    assert!(group.publish.is_none() && group.additions.is_empty());
    sync(owner, &client, env);
    let pending = display(owner, &client, &target);
    assert!(
        pending.network_reserve.is_some()
            && pending.funding_restriction.is_some()
            && pending.collection.is_none()
    );
    save("target-reserved-fee-state.json", &pending);
    save("exact-target-reserve.json", &group_data);
    let selected_request = request(&group, funding[&40]);
    let read_scope_before = transport.financial_dispatches();
    let network_before = monetary_counts(&env.genesis);
    assert!(network_before.as_array().unwrap().iter().all(
        |row| row["fee_market"]["conditional_votes"] == 0
            && row["fee_market"]["certify"] == 0
            && row["fee_market"]["submit_contribution"] == 0
            && row["fee_market"]["submit_group"] == 0
    ));
    // A durable Reserve remains pending even after its process-local worker
    // releases the lane. The exact owner preview refuses while that lane is
    // frozen and verifies the target restriction before returning this cue.
    let cue = wait("idle owner lane with useful exact Reserve", || {
        owner
            .network
            .acceleration_suggestion(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &selected_request,
            )
            .unwrap()
    });
    assert_eq!(cue, target_id);
    let pending_commands = client.status_details().unwrap().pending_commands;
    owner
        .network
        .dismiss_acceleration_suggestion(
            random(),
            &owner.wallet,
            &owner.session,
            &owner.account,
            target_id,
        )
        .unwrap();
    assert!(
        owner
            .network
            .acceleration_suggestion(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &selected_request
            )
            .unwrap()
            .is_none()
    );
    let check = owner
        .network
        .check_acceleration(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &selected_request,
        )
        .unwrap();
    assert!(matches!(
        check,
        cec_wallet::native_network::AccelerationCheck::Available
    ));
    let overlap_request = request(&group, funding[&1000]);
    let overlap = owner
        .network
        .check_acceleration(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &overlap_request,
        )
        .unwrap();
    assert_eq!(
        overlap,
        cec_wallet::native_network::AccelerationCheck::Unavailable
    );
    let mut declined = owner
        .network
        .review_contribution(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            selected_request.clone(),
        )
        .unwrap();
    owner
        .network
        .publish_contribution_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &mut declined,
            |view| save("declined-exact-review.json", view),
        )
        .unwrap();
    drop(declined);
    assert_eq!(transport.financial_dispatches(), read_scope_before);
    assert_eq!(transport.contribution_dispatches(), 0);
    assert_eq!(monetary_counts(&env.genesis), network_before);
    save(
        "acceleration-read-only.json",
        &json!({"cue_before_dismiss":cue,"check_after_dismiss":check,"target_input_overlap":overlap,
                                              "owner_work_lane_naturally_idle":true,
                                              "pending_commands":pending_commands,
                                              "confirmed_financial_dispatch":read_scope_before,
                                              "contribution_dispatch":0,"selected_writer_counters":network_before}),
    );

    let selected = contribution(
        owner,
        &client,
        selected_request.clone(),
        "selected",
        Some(&transport),
    );
    let selected_cert = fee_evidence(&client, &selected);
    save("selected-network-certificate.json", &selected_cert);
    let receipt = selected
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.status, ResponseStatus::Unknown));

    let at = wait("signed successor of normally selected fee group", || {
        let head = client.status_details().ok()?.verified_height;
        let after = head + 1;
        if !env
            .history_blocks
            .join(format!("commit-{}.json", after + 1))
            .is_file()
        {
            return None;
        }
        sync(owner, &client, env);
        display(owner, &client, &selected)
            .collection
            .map(|collection| collection.checkpoint.height)
    });
    let accounting = signed_accounting(env, at, &group, &selected_cert, &funding);
    let terminal = display(owner, &client, &target);
    let added = display(owner, &client, &selected);
    assert_eq!(terminal.collection.as_ref().unwrap().checkpoint.height, at);
    assert_eq!(added.collection.as_ref().unwrap().checkpoint.height, at);
    assert!(matches!(
        owner
            .network
            .check_acceleration(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &selected_request
            )
            .unwrap(),
        cec_wallet::native_network::AccelerationCheck::Unavailable
    ));
    for (name, view) in [("target", terminal), ("selected", added)] {
        save(&format!("{name}-terminal-fee-state.json"), &view);
    }
    let balances = client.ordinary_balances().unwrap();
    let cec = balances
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .unwrap();
    assert_eq!(
        cec.ordinary_held.atomic().0,
        u128::from(1070 - PRINCIPAL - TARGET_FEE - CONTRIBUTION_FEE)
    );
    assert_eq!(cec.reserved_inputs.atomic().0, 0);
    assert_eq!(cec.available_at_cut, cec.ordinary_held);
    save("final-balances.json", &balances);
    save("signed-accounting.json", &accounting);
    let observation = serde_json::to_value(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .unwrap(),
    )
    .unwrap();
    let anchor_height = observation["anchor_height"].as_u64().unwrap();
    save(
        &format!("native/independent-pin-{anchor_height}.json"),
        &json!({
            "schema":"cec-s07-independent-header-pin-v1","chain_id":observation["chain_id"],
            "engine_genesis_sha256":observation["engine_genesis_sha256"],"cec_genesis_hash":observation["cec_genesis_hash"],
            "descriptor":observation["descriptor"],"config_hash":observation["config_hash"],"local_profile":observation["local_profile"],
            "header_height":anchor_height,"header_hash":observation["anchor_hash"],
        }),
    );
    save("cold-anchor-height.json", &anchor_height);
    assert_eq!(
        transport.financial_dispatches(),
        [
            0,
            usize::from(target_mode == TargetMode::Create),
            usize::from(target_mode.continuing()),
        ]
    );
    assert_eq!(transport.contribution_dispatches(), 1);
    drop(client);
    drop(transport);
    let report = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(
        report.proof_jobs_started,
        if matches!(
            target_mode,
            TargetMode::Observe | TargetMode::ReconcileProvedReserve
        ) {
            1
        } else {
            2
        }
    );
    assert_eq!(report.unfinished_workers, 0);
    save("live-owner-report.json", &report);
}

/// Join the already signed group to the ledger's payment and funding records.
fn signed_accounting(
    env: &SetupEnvironment<'_>,
    at: u64,
    group: &FeeGroup,
    selected_cert: &cec_wallet::pndr_api::FeeReleaseEvidence,
    funding: &BTreeMap<u64, Id>,
) -> Value {
    let target_id = Candidate::decode(&group.target)
        .unwrap()
        .identity()
        .unwrap();
    let selected_id = cec_api::id(&selected_cert.transaction_id_hex).unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        at,
    )
    .unwrap();
    let following = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    let ledger = replay.ledger();
    assert_eq!(ledger.applied().get(&target_id).unwrap().0, at);
    assert_eq!(ledger.applied().get(&selected_id).unwrap().0, at);
    assert!(!ledger.spends().contains_key(&funding[&30]));
    let rows = ledger
        .committed_payments()
        .iter()
        .filter(|row| row.height() == at)
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().map(|row| row.payment().fee()).sum::<u64>(),
        TARGET_FEE + CONTRIBUTION_FEE
    );
    assert_eq!(ledger.spends().get(&funding[&1000]), Some(&target_id));
    assert_eq!(ledger.spends().get(&funding[&40]), Some(&selected_id));
    let collected_fees = rows
        .iter()
        .map(|row| u128::from(row.payment().fee()))
        .sum::<u128>();
    let cumulative_fees = ledger
        .committed_payments()
        .iter()
        .map(|row| u128::from(row.payment().fee()))
        .sum::<u128>();
    let residual_fee_holding = ledger.collected_fees();
    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(at).unwrap();
    assert_eq!(collected_fees, u128::from(TARGET_FEE + CONTRIBUTION_FEE));
    assert_eq!(funded.fee_atoms, TARGET_FEE + CONTRIBUTION_FEE);
    assert_eq!(staking.funded_fee_atoms(), cumulative_fees);
    let holding = ledger
        .fee_holding_checked(&replay.native_tip())
        .unwrap()
        .unwrap();
    assert_eq!(holding.amount, 0);
    assert_eq!(residual_fee_holding, 0);
    let block = fs::read(env.history_blocks.join(format!("block-{at}.json"))).unwrap();
    let included = api::signed_entries(
        &block,
        ledger.descriptor().limits().max_checkpoint_bytes,
        at,
    )
    .iter()
    .find_map(|entry| {
        let mut reader =
            cec_core::wire::Reader::new(entry, cec_core::conditional::MAX_GROUP_BYTES + 4).ok()?;
        let raw = reader.bytes(cec_core::conditional::MAX_GROUP_BYTES).ok()?;
        reader.finish().ok()?;
        FeeGroup::decode(raw).ok()
    })
    .expect("normal producer included the exact FeeGroup");
    assert_eq!(included.target, group.target);
    assert_eq!(included.reserve, group.reserve);
    assert!(included.publish.is_none() && included.additions.len() == 1);
    assert_eq!(included.additions[0].binding.contribution, selected_id);
    assert_eq!(
        cec_api::encode(&included.encode().unwrap()),
        selected_cert.group_b64.as_deref().unwrap()
    );
    assert_eq!(following.height, at + 1);
    json!({
        "checkpoint":at, "successor":following.height, "target":hex::encode(target_id),
        "selected":hex::encode(selected_id),
        "checkpoint_hash":hex::encode(replay.native_tip()),
        "checkpoint_state":hex::encode(ledger.state_hash()),
        "group_fee":TARGET_FEE + CONTRIBUTION_FEE,"principal":PRINCIPAL,
        "collected_fees":collected_fees,"funded_fee":funded.fee_atoms,
        "funded_subsidy":funded.reward_atoms,"residual_fee_holding":residual_fee_holding,
        "target_change":1000 - PRINCIPAL - TARGET_FEE,
        "selected_change":40 - CONTRIBUTION_FEE,"untouched_input_unspent":30,
        "target_candidate_sha256":hex::encode(Sha256::digest(&included.target)),
        "reserve_sha256":hex::encode(Sha256::digest(&included.reserve)),
        "selected_candidate_sha256":hex::encode(Sha256::digest(&included.additions[0].payment)),
        "certificate_sha256":hex::encode(Sha256::digest(&included.additions[0].certificate)),
    })
}

fn cold(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    server: &cec_wallet::pndr_owner_runtime::PinnedFile,
) {
    let service = Services::resume_fixture(
        fixture(),
        workers,
        server,
        Instant::now() + Duration::from_secs(300),
    )
    .unwrap();
    let _clock = WallClock::start();
    let mut owner = open_retained_owner(env);
    trust(
        &owner,
        env,
        load("cold-anchor-height.json"),
        GuardMode::Open,
    );
    let (client, transport) = start_client(&mut owner, env, workers, false);
    for name in ["target", "selected"] {
        let selected: Value = load(&format!("{name}-original.json"));
        let route = owner
            .network
            .open_original_with_client(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                selected["original"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(
            route.request_sha256_hex(),
            selected["request_sha256"].as_str().unwrap()
        );
        let queried = route.query_original().unwrap();
        let view = display(&owner, &client, &route);
        assert!(view.collection.is_some());
        if name == "selected" {
            assert!(matches!(
                route
                    .recorded_response_with_client(&client)
                    .unwrap()
                    .unwrap()
                    .status,
                ResponseStatus::Unknown
            ));
        }
        save(
            &format!("{name}-cold-original.json"),
            &json!({"queried":queried,"fee_state":view}),
        );
    }
    let balances = client.ordinary_balances().unwrap();
    let cec = balances
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .unwrap();
    assert_eq!(
        balances.ordinary_cec(),
        u128::from(1070 - PRINCIPAL - TARGET_FEE - CONTRIBUTION_FEE)
    );
    assert_eq!(cec.reserved_inputs.atomic().0, 0);
    assert_eq!(cec.available_at_cut, cec.ordinary_held);
    save("cold-balances.json", &balances);
    assert_eq!(transport.financial_dispatches(), [0; 3]);
    assert_eq!(transport.contribution_dispatches(), 0);
    drop(client);
    drop(transport);
    let report = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
    assert_eq!(report.unfinished_workers, 0);
    save("cold-owner-report.json", &report);
    owner.wallet.close().unwrap();
    service.stop().unwrap();
}

/// Recheck the exact selected originals after the funded service window closes.
/// This phase has no resident owner actor, provider, or signing process.
fn guarded_settled_readback(
    env: &SetupEnvironment<'_>,
    output: &Path,
    prior_accounting_hash: Option<&str>,
    project_s07: bool,
) {
    let stopped: Value = load("native-stop.log");
    assert_eq!(stopped["status"], "STOPPED");
    assert_eq!(stopped["history_preserved"], true);
    if project_s07 {
        assert_eq!(fixture(), Fixture::S06FeesR5);
        let historical = Fixture::S07LifecycleR1
            .root()
            .parent()
            .unwrap()
            .join("historical-r5");
        assert!(output.canonicalize().unwrap().starts_with(historical));
        assert!(prior_accounting_hash.is_some());
    } else {
        assert!(output.starts_with(root().join("settled-readback")));
    }
    let at: Value = load("fee-optional-window.json");
    let at = at["height"].as_u64().unwrap();
    let accounting: Value = if let Some(digest) = prior_accounting_hash {
        let previous = fs::read(root().join("settled-readback/signed-accounting.json")).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&previous)), digest);
        serde_json::from_slice(&previous).unwrap()
    } else {
        let selected_cert = load("selected-network-certificate.json");
        let target_group: Value = load("exact-target-reserve.json");
        let group = FeeGroup::decode(
            &cec_api::decode(
                target_group["group_b64"].as_str().unwrap(),
                cec_core::conditional::MAX_GROUP_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        let funding = load("authenticated-disjoint-funding.json");
        let accounting = signed_accounting(env, at, &group, &selected_cert, &funding);
        save_at(&output.join("signed-accounting.json"), &accounting);
        accounting
    };
    assert_eq!(accounting["checkpoint"], at);

    let mut owner = open_retained_owner(env);
    let names = ["target", "selected"];
    let originals = names.map(|name| load::<Value>(&format!("{name}-original.json")));
    let original_id = |original: &Value| {
        <[u8; 16]>::try_from(hex::decode(original["original"].as_str().unwrap()).unwrap()).unwrap()
    };
    let ids = originals.each_ref().map(original_id);
    let socket = owner.request.directory.join("client.sock");
    let state = owner.request.directory.join("runtime-client");
    assert!(state.join("context.json").is_file());
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    let (readback, presentation) = if project_s07 {
        let (readback, presentation) = owner
            .wallet
            .fixture_guarded_s07_fee_display(
                &owner.session,
                env,
                ids,
                cec_wallet::s03_financial_fixture::S07HistoricalFeePresentation {
                    network: &owner.network,
                    account: &owner.account,
                    client: &client,
                },
            )
            .unwrap();
        assert_eq!(at, 69);
        assert_eq!(accounting["successor"], 70);
        assert_eq!(readback.balances.cut.verified_height, 70);
        assert_eq!(accounting["group_fee"], 10);
        assert_eq!(accounting["collected_fees"], 10);
        assert_eq!(accounting["funded_fee"], 10);
        assert_eq!(accounting["residual_fee_holding"], 0);
        assert_eq!(accounting["funded_subsidy"], 4_000_000);
        (readback, Some(presentation))
    } else {
        (
            owner
                .wallet
                .fixture_guarded_s06_fee_readback(&owner.session, fixture(), env, ids)
                .unwrap(),
            None,
        )
    };
    let cec = readback
        .balances
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .unwrap();
    assert_eq!(readback.balances.ordinary_cec(), 310);
    assert_eq!(cec.reserved_inputs.atomic().0, 0);
    assert_eq!(cec.available_at_cut, cec.ordinary_held);

    for (index, name) in names.into_iter().enumerate() {
        let original = &originals[index];
        let local = original["original"].as_str().unwrap();
        let hash = original["request_sha256"].as_str().unwrap();
        let facts = &readback.fees[index];
        let evidence = &readback.originals[index];
        assert_eq!(facts.command_id, local);
        assert_eq!(facts.original_request_sha256_hex, hash);
        assert_eq!(evidence.command_id, local);
        assert!(evidence.initial_protection && evidence.proof_dispatched);
        assert_eq!(
            Some(evidence.candidate_sha256_hex.as_str()),
            accounting[format!("{name}_candidate_sha256")].as_str(),
        );
        assert_eq!(
            facts.transaction_id_hex.as_deref(),
            accounting[name].as_str(),
        );
        let collected = facts.collected.as_ref().unwrap();
        assert_eq!(collected.checkpoint.height, at);
        assert_eq!(
            collected.checkpoint.block_hash_hex.as_deref(),
            accounting["checkpoint_hash"].as_str(),
        );
        assert_eq!(
            Some(collected.checkpoint.state_hash_hex.as_str()),
            accounting["checkpoint_state"].as_str(),
        );
        let fee = if name == "target" {
            TARGET_FEE
        } else {
            CONTRIBUTION_FEE
        };
        assert_eq!(collected.fee, fee);
        assert!(facts.locked_funding.is_none());
        let reserve = facts.reserve.as_ref().unwrap();
        assert_eq!(
            Some(reserve.target_id_hex.as_str()),
            accounting["target"].as_str()
        );
        let reserve_bytes = cec_api::decode(
            &reserve.reserve_b64,
            cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
        )
        .unwrap();
        assert_eq!(
            Some(hex::encode(Sha256::digest(reserve_bytes)).as_str()),
            accounting["reserve_sha256"].as_str(),
        );
        assert!(!facts.outcome_uncertain);
        if let Some(presentation) = &presentation {
            use cec_wallet::native_network::NativeFeeStatus;
            let projection = &presentation[index];
            for view in [&projection.selected, &projection.hidden] {
                assert_eq!(view.status(), NativeFeeStatus::Collected);
                assert!(matches!(
                    view.historical_transport,
                    Some(ResponseStatus::Unknown)
                ));
                assert_eq!(view.original_id, local);
                assert_eq!(hex::encode(view.request_hash), hash);
                assert_eq!(view.transaction_id_hex, facts.transaction_id_hex);
                assert_eq!(view.contribution_target_id_hex, facts.target_id_hex);
                assert_eq!(view.checkpoint.as_ref().unwrap().height, 70);
                assert_eq!(view.collection.as_ref().unwrap().checkpoint.height, 69);
                assert!(view.funding_restriction.is_none());
                assert!(view.released_uncollected.is_none());
                let reserve = view.network_reserve.as_ref().unwrap();
                assert_eq!(
                    Some(reserve.target_id_hex.as_str()),
                    accounting["target"].as_str()
                );
            }
            let selected = &projection.selected;
            let approved = selected
                .approved_fee_cec
                .exact()
                .map(|amount| amount.atomic().0);
            let collected = selected
                .collection
                .as_ref()
                .and_then(|collection| collection.fee_cec.exact().map(|amount| amount.atomic().0));
            assert!(approved.is_none() || approved == Some(u128::from(fee)));
            assert_eq!(approved, collected);
            let hidden = serde_json::to_value(&projection.hidden).unwrap();
            let redacted = json!({"visibility":"hidden"});
            assert_eq!(hidden["approved_fee_cec"], redacted);
            assert_eq!(hidden["collection"]["fee_cec"], redacted);
            assert!(hidden["network_reserve"].get("reserve_b64").is_none());
            save_at(&output.join(format!("{name}-hidden-fees.json")), &hidden);
        } else {
            let route = owner
                .network
                .open_original_with_client(
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    &client,
                    local,
                )
                .unwrap();
            assert_eq!(route.request_sha256_hex(), hash);
            let receipt = route
                .recorded_response_with_client(&client)
                .unwrap()
                .unwrap();
            assert!(matches!(receipt.status, ResponseStatus::Unknown));
            save_at(
                &output.join(format!("{name}-cold-original.json")),
                &json!({"fee_facts":facts,"protection":evidence,"historical_transport":receipt}),
            );
        }
    }
    if project_s07 {
        save_at(
            &output.join("historical-fee-evidence.json"),
            &json!({
                "scope":"FRESH_GUARDED_DATA",
                "inclusion_height":69,"guarded_observation_height":70,
                "both_historical_receipts_unknown":true,
                "payer_held_atoms":310,"payer_reserved_atoms":0,
                "gross_collected_fee_atoms":10,"fee_atoms_funded_into_staking":10,
                "separately_funded_subsidy_atoms":4_000_000,"residual_fee_holding_atoms":0,
                "approved_and_collected_display_redacted":true,
            }),
        );
    } else {
        save_at(&output.join("cold-balances.json"), &readback.balances);
    }
    drop(client);
    owner.wallet.close().unwrap();
    save_at(
        &output.join("guarded-cold-report.json"),
        &json!({
            "mode":"independent_guarded_owner_data",
            "approvals":0,"financial_dispatches":0,"proof_jobs":0,
            "financial_signing_jobs":0,"monetary_submissions":0,
            "resident_actor_started":false,"provider_started":false,
            "reconciled_in_live_run":true,"new_reconciliation":false,
        }),
    );
}

pub(super) fn run(workers: &Workers) {
    let phase = std::env::args().skip(2).collect::<Vec<_>>();
    if phase == ["--phase", "identity"] {
        identity();
        return;
    }
    let native = root().join("native");
    let profile = NamProfileFiles::load(&native.join("profile")).unwrap();
    let raw = fs::read(native.join("pndr-local-authorization.json")).unwrap();
    let authorization: Value = serde_json::from_slice(&raw).unwrap();
    let named = |name: &str| cec_api::id(authorization[name].as_str().unwrap()).unwrap();
    let helper = if fixture() == Fixture::GuiS25 {
        let selection: Value = load("selection.json");
        let pinned: cec_wallet::pndr_owner_runtime::PinnedFile =
            serde_json::from_value(selection["history_helper"].clone()).unwrap();
        let binding = cec_core::pndr_wallet_gui_s25_binding::verify_manifest(&authorization)
            .expect("selected S25 history binding");
        let signed = &binding.workers["history_helper"];
        assert!(
            pinned.path.as_os_str() == signed.path.as_os_str()
                && pinned.sha256_hex == hex::encode(signed.sha256),
            "the S25 observer must match the signed path and digest"
        );
        checked_pin(&pinned);
        pinned.path
    } else {
        native.join("bin/cec-engine-observer")
    };
    let engine = native.join("engine-genesis.json");
    let history = root().join("history");
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s06_local(
            &helper,
            &engine,
            named("engine_genesis_sha256_hex"),
            named("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &raw,
        )
        .unwrap(),
    );
    let config = genesis.ledger().staking().unwrap().config();
    assert_eq!(config.epoch_blocks(), DposS06Local::EPOCH_BLOCKS);
    assert_eq!(config.local_profile, DposS06Local::identity());
    assert!(genesis.ledger().descriptor().nam_fee_local());
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &history,
        original_height: PIN_HEIGHT - 1,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: cec_api::id(&workers.archive.sha256_hex).unwrap(),
        },
    };
    let selection = PathBuf::from(std::env::args_os().nth(1).unwrap());
    if fixture() == Fixture::GuiS18 {
        return gui_s18_installed::run(&env, workers, &authorization, &phase);
    }
    if fixture() == Fixture::GuiS25 {
        return gui_s18_installed::run_s25(&env, workers, &authorization, &phase);
    }
    if let [flag, name] = phase.as_slice() {
        if flag == "--phase" && home_assets_fixture::accepts_phase(name) {
            return home_assets_fixture::run(&env, &selection, name);
        }
    }
    let setup: Value = serde_json::from_slice(&fs::read(&selection).unwrap()).unwrap();
    if fixture().is_gui_s07() {
        match phase.as_slice() {
            [flag, name] if flag == "--phase" && name == "gui-s07-setup" => {
                return gui_s02_setup::run(&env, workers, &authorization);
            }
            [flag, name] if flag == "--phase" && name == "gui-s07-recipient-preflight" => {
                return gui_s02_accounting::s07_recipient_preflight(&env);
            }
            [flag, name, original, request_sha256]
                if flag == "--phase" && name == "gui-s07-accounting" && fixture() != Fixture::GuiS07R3 =>
            {
                return gui_s02_accounting::s07_accounting(
                    &env, original, request_sha256,
                );
            }
            [flag, name]
                if flag == "--phase" && name == "gui-s07-zero-accounting" && fixture() == Fixture::GuiS07R3 =>
            {
                return gui_s02_accounting::s07_zero_accounting(&env);
            }
            _ => panic!("expected an S07 phase for the selected fixture"),
        }
    }
    if fixture().is_gui_s05() {
        match phase.as_slice() {
            [flag, name] if flag == "--phase" && name == "gui-s05-setup" => {
                return gui_s02_setup::run(&env, workers, &authorization);
            }
            [flag, name] if flag == "--phase" && name == "gui-s05-resume-services" && fixture() == Fixture::GuiS05R1 => {
                return gui_s02_setup::resume_s05_services(&env, workers);
            }
            [flag, name] if flag == "--phase" && name == "gui-s05-recipient-preflight" => {
                return gui_s02_accounting::s05_recipient_preflight(&env);
            }
            [flag, name, evidence, sha256] if flag == "--phase" && name == "gui-s05-accounting" => {
                return gui_s02_accounting::s05_accounting(&env, Path::new(evidence), sha256);
            }
            [flag, name, evidence, sha256]
                if flag == "--phase" && name == "gui-s05-stopped-accounting" && fixture() == Fixture::GuiS05R2 =>
            {
                return gui_s02_accounting::s05_stopped_accounting(&env, Path::new(evidence), sha256);
            }
            [flag, name]
                if flag == "--phase" && name == "gui-s05-stopped-recipient-receipts" && fixture() == Fixture::GuiS05R2 =>
            {
                return gui_s05_recipient_audit::read(&env, workers);
            }
            [flag, name, original, request_sha256]
                if flag == "--phase" && name == "gui-s05-audit-original" && fixture() == Fixture::GuiS05R1 =>
            {
                return gui_s05_original_audit::audit(&env, original, request_sha256);
            }
            _ => panic!("unsupported GUI S05 phase"),
        }
    }
    if fixture() == Fixture::GuiS04R1 {
        match phase.as_slice() {
            [flag, name] if flag == "--phase" && name == "gui-s04-setup" => {
                return gui_s02_setup::run(&env, workers, &authorization);
            }
            [flag, name] if flag == "--phase" && name == "gui-s04-recipient-preflight" => {
                return gui_s02_accounting::s04_recipient_preflight(&env);
            }
            [flag, name, original, request_sha256, creation, other_creation, share_path]
                if flag == "--phase" && name == "gui-s04-accounting" =>
            {
                return gui_s02_accounting::s04_accounting(
                    &env, original, request_sha256, creation, other_creation, Path::new(share_path),
                );
            }
            [flag, name, evidence, sha256]
                if flag == "--phase" && name == "gui-s04-recipient-cold" =>
            {
                return gui_s02_accounting::s04_recipient_cold(&env, Path::new(evidence), sha256);
            }
            _ => panic!("expected an S04 setup, recipient preflight or accounting phase"),
        }
    }
    if fixture() == Fixture::GuiS03R1 {
        match phase.as_slice() {
            [flag, name] if flag == "--phase" && name == "gui-s03-setup" => {
                return gui_s02_setup::run(&env, workers, &authorization);
            }
            [flag, name] if flag == "--phase" && name == "gui-s03-resume-services" => {
                return gui_s02_setup::resume_services(workers);
            }
            [flag, name] if flag == "--phase" && name == "gui-s03-recipient-preflight" => {
                return gui_s02_accounting::s03_recipient_preflight(&env);
            }
            [flag, name, original, request_sha256]
                if flag == "--phase" && name == "gui-s03-accounting" =>
            {
                return gui_s02_accounting::s03_accounting(&env, original, request_sha256);
            }
            _ => panic!("expected an S03 setup, service resume, preflight or accounting phase"),
        }
    }
    if fixture().gui_payment_selection_schema().is_some() {
        match phase.as_slice() {
            [flag, name] if flag == "--phase" && name == "gui-s02-setup" => {
                return gui_s02_setup::run(&env, workers, &authorization);
            }
            [flag, name]
                if flag == "--phase"
                    && name == "gui-s02-recipient-preflight"
                    && fixture() == Fixture::GuiS02R3 =>
            {
                return gui_s02_accounting::recipient_preflight(&env);
            }
            [flag, name, original, request_sha256]
                if flag == "--phase"
                    && matches!(name.as_str(), "gui-s02-accounting" | "gui-s02-sender-accounting") =>
            {
                return gui_s02_accounting::run(
                    &env, original, request_sha256, name == "gui-s02-accounting",
                );
            }
            [flag, name, original, request_sha256]
                if flag == "--phase" && name == "gui-s02-audit-attempt" =>
            {
                return gui_s02_accounting::audit_attempt(&env, original, request_sha256);
            }
            [flag, name, evidence, sha256]
                if flag == "--phase" && name == "gui-s02-recipient-readback" =>
            {
                return gui_s02_accounting::recipient_readback(&env, Path::new(evidence), sha256);
            }
            _ => panic!("expected S02 setup or an exact original read"),
        }
    }
    let managed_schema = match fixture() {
        Fixture::W21ManagedBalance => Some("cec-wallet-w21-w27-s16-managed-balance-selection-v1"),
        Fixture::W21ManagedBalanceR2 => Some("cec-wallet-w21-w27-s16-managed-balance-r2-selection-v1"),
        _ => None,
    };
    if let Some(schema) = managed_schema {
        assert_eq!(phase, ["--phase", "w21-managed-balance"]);
        assert_eq!(setup["schema"], schema);
        return integrated_managed::run(&env, workers, &authorization);
    }
    if fixture().is_direct_fixture() {
        let schema = match fixture() {
            Fixture::S08DirectR1 => "cec-wallet-w16-w20-s08-direct-r1-selection-v1",
            Fixture::S08DirectR2 => "cec-wallet-w16-w20-s08-direct-r2-selection-v1",
            Fixture::W21Repeat => "cec-wallet-w21-w27-s13-repeat-selection-v1",
            Fixture::W21RepeatR2 => "cec-wallet-w21-w27-s13-repeat-r2-selection-v1",
            Fixture::W21RepeatR3 => "cec-wallet-w21-w27-s13-repeat-r3-selection-v1",
            _ => unreachable!(),
        };
        assert_eq!(setup["schema"], schema);
        direct_send::run(&env, workers, &selection, &authorization, &phase);
        return;
    }
    if fixture().is_lifecycle_fixture() {
        activity_fixture::run(&env, workers, &selection, &authorization, &phase);
        return;
    }
    let project_s07 = phase == ["--phase", "s07-historical-fee-projection"];
    if phase == ["--phase", "guarded-settled-readback"] || project_s07 {
        guarded_settled_readback(
            &env,
            selection.parent().unwrap(),
            setup["settled_readback"]["verified_accounting_sha256"].as_str(),
            project_s07,
        );
        return;
    }
    let server = setup
        .get("resume_server")
        .map(|pin| serde_json::from_value(pin.clone()).unwrap())
        .unwrap_or_else(|| workers.coordinator.clone());
    if phase == ["--phase", "cold"] {
        cold(&env, workers, &server);
    } else if phase == ["--phase", "resume"]
        || phase == ["--phase", "reconcile-target"]
        || phase == ["--phase", "continue-target"]
        || phase == ["--phase", "continue-prepared-target"]
        || phase == ["--phase", "reconcile-proved-reserve"]
    {
        let resumed_anchor = selection
            .parent()
            .unwrap()
            .join("wallet-resumed-anchor.json");
        let clock = WallClock::start();
        let service = Services::resume_fixture(
            fixture(),
            workers,
            &server,
            Instant::now() + Duration::from_secs(300),
        )
        .unwrap();
        let mut owner = open_retained_owner(&env);
        let address = authorization["nodes"][0]["api_address"].as_str().unwrap();
        full(
            &mut owner,
            &env,
            workers,
            address,
            Some(&resumed_anchor),
            if phase == ["--phase", "reconcile-target"] {
                TargetMode::Observe
            } else if phase == ["--phase", "continue-target"] {
                TargetMode::Continue
            } else if phase == ["--phase", "continue-prepared-target"] {
                TargetMode::ContinuePrepared
            } else if phase == ["--phase", "reconcile-proved-reserve"] {
                TargetMode::ReconcileProvedReserve
            } else {
                TargetMode::Create
            },
        );
        owner.wallet.close().unwrap();
        drop(clock);
        service.stop().unwrap();
    } else {
        assert_eq!(phase, ["--phase", "full"]);
        let owners = authorization["pndr_binding"]["owners"].as_array().unwrap();
        let owners = std::array::from_fn(|index| {
            cec_api::id(owners[index]["owner_key_hex"].as_str().unwrap()).unwrap()
        });
        let (mut wallets, service, clock) = enroll(&env, owners, workers, |_| {});
        let address = authorization["nodes"][0]["api_address"].as_str().unwrap();
        assert!(matches!(
            api(
                address,
                Request::GetFeeGroup {
                    target_id_hex: hex::encode(random())
                }
            ),
            Err(Code::NotFound)
        ));
        full(
            &mut wallets[0],
            &env,
            workers,
            address,
            None,
            TargetMode::Create,
        );
        for wallet in wallets {
            wallet.wallet.close().unwrap();
        }
        drop(clock);
        service.stop().unwrap();
    }
}
