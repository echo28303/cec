//! Genuine S09-R2 native request/output association. Private retained fixture;
//! no production activation and no claim of live consensus qualification.
use super::*;
use crate::{
    NamPaymentLeg, NamPaymentRequest,
    pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    pndr_contact_runtime::digest_quote,
    s09_r2_protection::{R2Pins, R2Protection},
    wallet_store::pndr_import::ImportDisposition,
};
use cec_crypto::pndr_contacts::{FixedRequestBody, PayerRule, RequestContext};
use serde::{Deserialize, Serialize};
use std::process::Command;

const SELECTOR: &str = "wallet_store::ordinary_balances_tests::s09_r2_native_tests::genuine_request_bound_native_transfer_and_cold_receiver";
const PASSWORD: &[u8] = b"S09-R2 disposable protected native fixture";
const NOW: u64 = 1000;
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [1; 16],
        password: PASSWORD,
    }
}
fn root() -> PathBuf {
    let root = PathBuf::from(std::env::var_os("CEC_W11_W15_S09_R2_ROOT").unwrap());
    assert_eq!(
        root,
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join(".local/w11-w15/s09-r2/native-01")
    );
    assert_eq!(root.canonicalize().unwrap(), root);
    assert_eq!(
        fs::symlink_metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    root
}
fn pin(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).unwrap());
    assert!(path.is_absolute());
    path
}
fn policy() -> cec_nam::fees::ResourcePolicy {
    cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage {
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
    }
}

// One prospective 4+996 split of the existing conserved liquid allocation.
// The genuine signed financial constructor owns all registration/bond proofs.
fn native_fixture(
    root: &Path,
    artifacts: Arc<Artifacts>,
    public: [Id; 4],
    native: &[SigningKey; 4],
    owner: FieldBytes,
    end: u64,
) -> f::Fixture {
    let base = f::Fixture::new_with_artifacts(public[0], artifacts);
    let operators: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let finalizer = SigningKey::from_bytes(&random());
    let bond_secret = crate::nam_spending_secret(&random()).unwrap();
    let remainder = FieldBytes::new(crate::nam_owner_from_seed(&random()).unwrap()).unwrap();
    assert!(remainder != owner);
    retain(&root.join("base-genesis.bin"), &base.genesis_bytes);
    retain(
        &root.join("genesis-finalizer-seed.bin"),
        &finalizer.to_bytes(),
    );
    retain(&root.join("genesis-bond-secret.bin"), &bond_secret.bytes());
    for (i, key) in operators.iter().enumerate() {
        retain(
            &root.join(format!("operator-seed-{i}.bin")),
            &key.to_bytes(),
        );
    }
    let keys = financial::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network: random(),
    };
    let duties = root.join("genesis-duties");
    mkdir(&duties);
    // Retain prospective terms and every selected public identity before the
    // constructor performs any genesis signature or ownership proof.
    retain(
        &root.join("prospective-genesis-inputs.json"),
        &serde_json::to_vec_pretty(&json!({
            "purpose":"cec-w11-w15-s09-r2-native-receiver-v1",
            "owner_amendment_sha256":hash(&root.parent().unwrap().join("owner-amendment.json")),
            "profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
            "block_interval_ms":12000,"epoch_blocks":5,
            "network":hex::encode(keys.network),
            "liquid_allocations":[[4,hex::encode(owner.bytes())],[996,hex::encode(remainder.bytes())]],
            "financial_keys":public.iter().map(hex::encode).collect::<Vec<_>>(),
            "native_keys":native.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
            "operator_keys":operators.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
            "finalizer":hex::encode(finalizer.verifying_key().to_bytes()),
            "original_deadline_unix":end
        })).unwrap(),
    );
    let mut sequence = 0u64;
    let mut pending: Option<(String, Id, Vec<u8>)> = None;
    let mut sink = |purpose: &str, public: Id, message: &[u8], answer: Option<&[u8]>| {
        remaining(end);
        if purpose.starts_with("transport-key-") {
            retain(&duties.join(format!("{purpose}.bin")), message);
            return;
        }
        if let Some(answer) = answer {
            let prior = pending.take().unwrap();
            assert!(prior.0 == purpose && prior.1 == public && prior.2 == message);
            retain(&duties.join(format!("{sequence:04}-response.bin")), answer);
            sequence += 1;
        } else {
            assert!(pending.is_none());
            retain(&duties.join(format!("{sequence:04}-request.json")),
                &serde_json::to_vec(&json!({"purpose":purpose,"public":hex::encode(public),"message":hex::encode(message)})).unwrap());
            pending = Some((purpose.to_owned(), public, message.to_vec()));
        }
        fs::File::open(&duties).unwrap().sync_all().unwrap();
    };
    let mut fixture =
        financial::s09_r2_from_base(base, &public, native, owner, remainder, &keys, &mut sink);
    assert!(pending.is_none());
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(432000);
    descriptor["staking"]["evidence_seconds"] = json!(518400);
    descriptor["staking"]["unbonding_seconds"] = json!(604800);
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    fixture
}
struct Owner {
    custody: ProtectedSetup,
    binding: AccountBinding,
    request: CreateWallet,
    wallet: WalletV2,
    view: cec_abci::incremental::VerifiedIncremental,
    seed: Zeroizing<Id>,
    secrets: Zeroizing<Vec<u8>>,
}
fn enroll(
    mut custody: ProtectedSetup,
    directory: PathBuf,
    scope_path: &Path,
    env: &SetupEnvironment<'_>,
) -> Owner {
    let context = AccountContext::from_setup(env);
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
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
    let status = custody
        .initialize(credential(), &binding, &request, env)
        .unwrap();
    assert_eq!(status.verified_height, INITIAL_HEIGHT);
    let mut original = [0; 160];
    for (at, id) in [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        status.wallet_id,
    ]
    .iter()
    .enumerate()
    {
        original[at * 32..(at + 1) * 32].copy_from_slice(id);
    }
    let scope =
        cec_core::pndr_in_process::ComponentScope::create(scope_path, random(), original).unwrap();
    let selected = custody
        .enroll(credential(), &binding, &request, env)
        .unwrap();
    assert_eq!(selected.original().unwrap().0, original);
    scope.check_current().unwrap();
    let seed = Zeroizing::new(selected.secrets()[..32].try_into().unwrap());
    let secrets = Zeroizing::new(selected.secrets().to_vec());
    let (wallet, view) = pndr_import_history::reopen_with_identity(
        &request.directory.join("wallet"),
        &request.directory.join("keyring"),
        &env.genesis,
        &request.directory.join("public-pages"),
        selected.identity(),
    )
    .unwrap();
    Owner {
        custody,
        binding,
        request,
        wallet,
        view,
        seed,
        secrets,
    }
}
fn advance(owner: &mut Owner, env: &SetupEnvironment<'_>, height: u64, end: u64) {
    let pages = owner.request.directory.join("public-pages");
    let paths = HistoryPaths {
        helper: env.history_helper,
        engine_genesis: env.engine_genesis,
        blocks: env.history_blocks,
        pages: &pages,
    };
    owner.view = pndr_import_history::advance_until(
        &mut owner.wallet,
        &env.genesis,
        &paths,
        height,
        Instant::now() + remaining(end),
    )
    .unwrap();
}
fn quote(
    body: &FixedRequestBody,
    sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
) -> Quote {
    let mut q = Quote {
        admission: None,
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: hex::encode(body.requester.contact_exchange_bytes()),
                asset_hex: hex::encode(body.asset),
                amount: body.amount,
            },
            bundle_id_hex: hex::encode(body.receiving_bundle_id),
            policy_commitment_hex: hex::encode(body.receiving_policy_commitment),
            bundle_generation: body.receiving_bundle_generation,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: hex::encode(sender.bundle_id()),
        sender_policy_commitment_hex: hex::encode(sender.policy_commitment()),
        sender_bundle_generation: sender.generation(),
        quote_id: String::new(),
        network_hex: hex::encode(body.context.network),
        config_hex: hex::encode(body.context.config),
        profile_hex: hex::encode(body.context.profile),
        genesis_hex: hex::encode(body.context.genesis),
        fee: 1,
        memo: String::from_utf8(body.memo.clone()).unwrap(),
        request_id: Some(hex::encode(body.request_id)),
        valid_until: body.expires_at,
        service_allowance: ServiceAllowance::Covered,
    };
    q.quote_id = digest_quote(&q).unwrap();
    assert!(q.valid());
    q
}
fn import(
    owner: &mut Owner,
    frame: &[u8],
    cursor: &[u8],
    open: &crate::pndr_envelope::PinnedWorker,
) -> ImportDisposition {
    let sequence = owner
        .wallet
        .pndr_intake(&mut owner.view, cursor, frame, open)
        .unwrap();
    let prepared = owner
        .wallet
        .pndr_prepare(&mut owner.view, sequence, open, &NativeCrypto::new())
        .unwrap();
    let result = owner.wallet.pndr_commit(prepared).unwrap();
    owner.wallet.refresh_view(&mut owner.view).unwrap();
    result
}
fn holdings(owner: &mut Owner, expected: u64) {
    let result = capture(&mut owner.wallet, &mut owner.view);
    if expected == 0 {
        assert!(
            result
                .assets
                .iter()
                .all(|a| a.ordinary_held.to_string() == "0")
        );
    } else {
        totals(
            &result,
            NATIVE,
            &expected.to_string(),
            "0",
            &expected.to_string(),
        );
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cold {
    descriptor: Id,
    genesis_artifact: Id,
    configuration: Id,
    engine_genesis: Id,
    backend: Id,
    setup_command: [u8; 16],
    request: Id,
    other_request: Id,
    issuer: Id,
    transaction: Id,
    nullifier: Id,
    commitment: Id,
    position: u64,
    accepted_height: u64,
    selected_head: Id,
    generation: u64,
    frame_sha: Id,
}
fn cold(root: &Path) {
    let expected: Cold =
        serde_json::from_slice(&fs::read(root.join("cold-private.json")).unwrap()).unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let trust = cec_ledger::InitializationTrust {
        genesis: genesis::Trust {
            artifact: expected.genesis_artifact,
            proof: artifacts.identity(),
            policy: policy().id().unwrap(),
        },
        descriptor: expected.descriptor,
    };
    let helper = pin("CEC_W11_W15_S09_R2_OBSERVER");
    let engine = root.join("native/engine-genesis.json");
    let blocks = root.join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity_component(
            &helper,
            &engine,
            &blocks,
            expected.engine_genesis,
            expected.configuration,
            artifacts,
            &trust,
        )
        .unwrap(),
    );
    let archive = pin("CEC_W11_W15_S09_R2_ARCHIVE_WORKER");
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: INITIAL_HEIGHT,
        archive_worker: ArchiveWorkerPin {
            sha256: Sha256::digest(fs::read(&archive).unwrap()).into(),
            path: archive,
        },
    };
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: expected.backend,
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let directory = root.join("recipient");
    let request = CreateWallet {
        command_id: expected.setup_command,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let vault = cec_abci::local_custody::read_marker(&directory)
        .unwrap()
        .unwrap();
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let selected = custody
        .selected_owner(credential(), &binding, &request, &env)
        .unwrap();
    let (mut wallet, mut view) = pndr_import_history::reopen_with_identity(
        &request.directory.join("wallet"),
        &request.directory.join("keyring"),
        &genesis,
        &request.directory.join("public-pages"),
        selected.identity(),
    )
    .unwrap();
    assert_eq!(wallet.store.generation(), expected.generation);
    assert_eq!(view.selection_hash(), expected.selected_head);
    assert_eq!(view.height(), PAYMENT_HEIGHT);
    let evidence = wallet
        .pndr_verify_request_note(
            &mut view,
            expected.issuer,
            expected.request,
            expected.nullifier,
        )
        .unwrap()
        .unwrap();
    assert_eq!(evidence.transaction, expected.transaction);
    assert_eq!(evidence.output_index, 0);
    assert_eq!(evidence.commitment, expected.commitment);
    assert_eq!(evidence.position, expected.position);
    assert_eq!(evidence.accepted_height, expected.accepted_height);
    assert!(
        wallet
            .pndr_verify_request_note(
                &mut view,
                expected.issuer,
                expected.other_request,
                expected.nullifier
            )
            .is_err()
    );
    let before = wallet.store.generation();
    let balance = capture(&mut wallet, &mut view);
    totals(&balance, NATIVE, "2", "0", "2");
    assert!(wallet.pndr_eligible(&mut view, expected.nullifier).is_ok());
    assert_eq!(wallet.store.generation(), before);
    assert_eq!(
        <Id>::from(Sha256::digest(
            fs::read(root.join("recipient-frame.bin")).unwrap()
        )),
        expected.frame_sha
    );
    assert!(wallet.store.inspection_locks().unwrap().is_empty());
    retain(&root.join("cold-result.json"),&serde_json::to_vec(&json!({"scope":"same protected recipient cold native association", "status":"PASS", "height":view.height(),"atoms":2,"proof_jobs":0,"new_identities":0})).unwrap());
}

#[test]
#[ignore = "explicit fresh S09-R2 exact private root and immutable native/helper/protection pins required"]
fn genuine_request_bound_native_transfer_and_cold_receiver() {
    let root = root();
    if std::env::var_os("CEC_W11_W15_S09_R2_COLD").is_some() {
        cold(&root);
        return;
    }
    assert!(
        !root.join("input-bindings.json").exists(),
        "never replace a prior native attempt"
    );
    let started = Instant::now();
    let end = std::env::var("CEC_W11_W15_S09_R2_DEADLINE_UNIX")
        .unwrap()
        .parse()
        .unwrap();
    remaining(end);
    let helper = pin("CEC_W11_W15_S09_R2_OBSERVER");
    let binary = pin("CEC_W11_W15_S09_R2_FIXTURE");
    let pins: R2Pins =
        serde_json::from_slice(&fs::read(pin("CEC_W11_W15_S09_R2_PINS")).unwrap()).unwrap();
    let worker_sha: Id = hex::decode(&pins.archive.sha256)
        .unwrap()
        .try_into()
        .unwrap();
    for authority in [root.join("payer/account"), root.join("recipient/account")] {
        crate::wallet_store::pndr_recovery::PinnedArchiveWorker::probe_protected_component(
            &pins.archive.path,
            worker_sha,
            &authority,
        )
        .unwrap();
    }
    let mut custodies = Vec::new();
    for name in ["payer", "recipient"] {
        let mut custody = ProtectedSetup::create(
            &root.join(name),
            random(),
            Protection::Password {
                slot: [1; 16],
                password: PASSWORD,
            },
            random(),
            random(),
            name,
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        custodies.push(custody);
    }
    let payer_owner = FieldBytes::new(custodies[0].public_owner().unwrap()).unwrap();
    let recipient_owner = FieldBytes::new(custodies[1].public_owner().unwrap()).unwrap();
    assert!(payer_owner != recipient_owner);
    let native_keys: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let financial = root.join("financial");
    mkdir(&financial);
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&writer_config(&financial, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = std::array::from_fn(|i| identities[i].public_key());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    for (i, key) in native_keys.iter().enumerate() {
        retain(&root.join(format!("native-seed-{i}.bin")), &key.to_bytes());
    }
    let fixture = native_fixture(
        &root,
        artifacts.clone(),
        public,
        &native_keys,
        payer_owner,
        end,
    );
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert!(!unbound.descriptor().network_admission_allowed());
    assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
    let owned = fixture
        .genesis
        .allocations()
        .allocations()
        .iter()
        .filter(|a| a.owner == payer_owner)
        .collect::<Vec<_>>();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].asset, NATIVE);
    assert_eq!(owned[0].amount, 4);
    assert!(
        !fixture
            .genesis
            .allocations()
            .allocations()
            .iter()
            .any(|a| a.owner == recipient_owner)
    );
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    }
    .encode()
    .unwrap();
    retain(&root.join("descriptor.json"), &fixture.descriptor);
    retain(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
    retain(&root.join("engine-app-state.bin"), &app);
    retain(&root.join("input-bindings.json"),&serde_json::to_vec_pretty(&json!({"scope":"S09-R2 genuine request-bound native transfer; B03 signed offline history",
        "descriptor_sha256":hash(&root.join("descriptor.json")),"genesis_sha256":hash(&root.join("nam-genesis.bin")),
        "observer_sha256":hash(&helper),"fixture_sha256":hash(&binary),"block_interval_ms":12000,"epoch_blocks":5,
        "funding":4,"recipient":2,"fee":1,"change":1,"transfer_proofs":1,"original_deadline_unix":end})).unwrap());
    let native = root.join("native");
    mkdir(&native);
    let powers = unbound.staking().unwrap().authority_at(1).unwrap();
    let validators=native_keys.iter().map(|key|json!({"seed_hex":hex::encode(key.to_bytes()),"power":powers.iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let mut driver = signed::Driver::with_retained_timeout(&binary, &native, remaining(end));
    let initialized=driver.call(json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(native_keys);
    let engine = native.join("engine-genesis.json");
    let blocks = native.join("blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity_component(
            &helper,
            &engine,
            &blocks,
            id(&initialized["genesis_sha256"]),
            unbound.context().config,
            artifacts,
            &fixture.trust,
        )
        .unwrap(),
    );
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create_nam(
                writer_config(&financial, i),
                identity,
                genesis.ledger().clone(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut replay = None;
    for height in 1..=INITIAL_HEIGHT {
        let checked = block(
            &mut driver,
            &genesis,
            &helper,
            &native,
            &writers,
            replay,
            &[],
            end,
        );
        assert_eq!(checked.ledger().height(), height);
        if matches!(height, 1 | 5 | 10) {
            retain(&root.join(format!("basic-gate-h{height}.json")),&serde_json::to_vec(&json!({"status":"PASS","height":height,"epoch_blocks":5,"block_interval_ms":12000,"native_tip":hex::encode(checked.native_tip())})).unwrap());
            eprintln!("S09_R2_BASIC_GATE height={height} PASS");
        }
        replay = Some(checked);
    }
    let archive = pin("CEC_W11_W15_S09_R2_ARCHIVE_WORKER");
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: INITIAL_HEIGHT,
        archive_worker: ArchiveWorkerPin {
            sha256: Sha256::digest(fs::read(&archive).unwrap()).into(),
            path: archive,
        },
    };
    let recipient_custody = custodies.pop().unwrap();
    let payer_custody = custodies.pop().unwrap();
    let mut payer = enroll(
        payer_custody,
        root.join("payer"),
        &root.join("payer-scope"),
        &env,
    );
    let mut recipient = enroll(
        recipient_custody,
        root.join("recipient"),
        &root.join("recipient-scope"),
        &env,
    );
    holdings(&mut payer, 4);
    holdings(&mut recipient, 0);
    let until = NOW + cec_core::pndr_publication::S28Local::COMPLETION_SECONDS;
    let protection = R2Protection::new(
        &genesis,
        &root.join("payer-scope"),
        &root.join("recipient-scope"),
        &pins,
        &mut payer.wallet,
        &mut payer.view,
        &payer.secrets,
        &mut recipient.wallet,
        &mut recipient.view,
        &recipient.secrets,
        NOW,
        until,
    );
    protection.bootstrap(&mut payer.wallet, &mut payer.view);
    let issuer = protection.issuer.public_key().contact_exchange_bytes();
    assert_eq!(issuer.as_slice(), &recipient.secrets[128..160]);
    let context = unbound.context();
    let body = FixedRequestBody {
        context: RequestContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: unbound.genesis_hash(),
        },
        requester: protection.issuer.public_key(),
        payer_rule: PayerRule::AnyPayer,
        receiving_bundle_id: protection.recipient.bundle_id(),
        receiving_bundle_generation: protection.recipient.generation(),
        receiving_policy_commitment: protection.recipient.policy_commitment(),
        destination: recipient_owner.bytes(),
        asset: NATIVE,
        amount: 2,
        memo: b"S09-R2 exact native request".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: NOW,
        expires_at: until,
    };
    let creation = random()[..16].try_into().unwrap();
    recipient
        .wallet
        .store
        .pndr_workflow_begin_fixed_request(creation, &body)
        .unwrap();
    recipient
        .wallet
        .store
        .pndr_workflow_dispatch_fixed_request(creation)
        .unwrap();
    let signed = protection.issuer.sign_fixed_request(body.clone()).unwrap();
    recipient
        .wallet
        .store
        .pndr_workflow_create_fixed_request(creation, &signed)
        .unwrap();
    retain(&root.join("signed-request.bin"), &signed.encode().unwrap());
    let mut other_body = body.clone();
    other_body.request_id = FixedRequestBody::unpredictable_id().unwrap();
    let other = protection
        .issuer
        .sign_fixed_request(other_body.clone())
        .unwrap();
    recipient
        .wallet
        .store
        .pndr_workflow_receive_fixed_request(&other)
        .unwrap();
    let _route = protection.route();
    let contact_worker = crate::pndr_send_contact::PinnedContactWorker::pin(
        &pins.contact.path,
        hex::decode(&pins.contact.sha256)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    // Recipient consent owns the actual signed destination/history. A legacy
    // root+label record deliberately cannot authorize financial creation.
    payer
        .wallet
        .pndr_accept_contact_history(
            &contact_worker,
            issuer,
            protection.recipient.context(),
            std::slice::from_ref(&protection.recipient_bundle),
            NOW,
            "S09-R2 retained signed receiver".into(),
            random(),
            Sha256::digest(&protection.recipient_bundle).into(),
            |checked| {
                if checked.destination() != recipient_owner.bytes()
                    || checked.bundle_id() != body.receiving_bundle_id
                    || checked.policy_commitment() != body.receiving_policy_commitment
                {
                    return Err(crate::WalletError::Request);
                }
                Ok(())
            },
        )
        .unwrap();
    payer
        .wallet
        .store
        .pndr_workflow_receive_fixed_request(&signed)
        .unwrap();
    let command = random();
    let workflow = random()[..16].try_into().unwrap();
    let quote = quote(&body, &protection.sender);
    let (operation, fresh) = payer
        .wallet
        .store
        .pndr_workflow_confirm_payment(workflow, &quote, command, false)
        .unwrap();
    assert!(fresh);
    let claim = operation.request_association().unwrap().unwrap();
    let approved = claim.encode().unwrap();
    retain(&root.join("approved-private-association.bin"), &approved);
    payer.wallet.refresh_view(&mut payer.view).unwrap();
    let request = NamPaymentRequest {
        admission: None,
        network: context.network,
        legs: vec![NamPaymentLeg {
            asset: NATIVE,
            receiver: recipient_owner,
            amount: 2,
        }],
        fee: 1,
    };
    let crate::wallet_v2::pndr_send::PndrBegin::Proof(mut intent) = payer
        .wallet
        .pndr_begin_contact_send(
            &mut payer.view,
            command,
            &request,
            std::slice::from_ref(&protection.recipient),
            &protection.sender,
            NOW,
            &body.memo,
        )
        .unwrap()
    else {
        panic!("fresh genuine proof intent required")
    };
    let input = payer.wallet.store.intent_data(&command).unwrap().inputs[0];
    assert_eq!(
        payer
            .wallet
            .store
            .intent_data(&command)
            .unwrap()
            .inputs
            .len(),
        1
    );
    protection.preflight(&genesis, &mut payer.wallet, command);
    payer.wallet.refresh_view(&mut payer.view).unwrap();
    payer
        .wallet
        .pndr_prepare_current_proof(
            &mut payer.view,
            &mut intent,
            NOW,
            Instant::now() + remaining(end),
        )
        .unwrap();
    payer
        .wallet
        .pndr_mark_owner_proof_dispatch(workflow, command)
        .unwrap();
    payer.wallet.refresh_view(&mut payer.view).unwrap();
    let proof_started = Instant::now();
    let signed_result = intent.prove_current(&NativeCrypto::new()).unwrap();
    let proof_seconds = proof_started.elapsed().as_secs_f64();
    payer
        .wallet
        .pndr_commit_signed(&mut payer.view, &NativeCrypto::new(), signed_result)
        .unwrap();
    let outbox = payer.wallet.store.pndr_outbox(&command).unwrap().unwrap();
    assert_eq!(outbox.outputs.len(), 2);
    assert_eq!(outbox.outputs[0].role, 1);
    let payload = cec_nam::private::Payload::decode(&outbox.outputs[0].payload).unwrap();
    assert!(
        payload
            .request
            .as_ref()
            .unwrap()
            .encode()
            .unwrap()
            .as_slice()
            == approved.as_slice()
    );
    assert_eq!(payload.output_index, 0);
    assert_eq!(payload.opening.amount, 2);
    assert_eq!(
        cec_nam::private::Payload::decode(&outbox.outputs[1].payload)
            .unwrap()
            .opening
            .amount,
        1
    );
    drop(_route);
    let raw = protection.release(&genesis, &mut payer.wallet, &mut payer.view, command, NOW);
    assert_eq!(raw, outbox.bytes);
    retain(&root.join("transfer.bin"), &raw);
    let candidate = Candidate::decode(&raw).unwrap();
    assert_eq!(candidate.body.fee, 1);
    let tx = candidate.identity().unwrap();
    let entry = financial::certified_entry(&writers, &raw);
    let checked = block(
        &mut driver,
        &genesis,
        &helper,
        &native,
        &writers,
        replay,
        &[entry],
        end,
    );
    assert_eq!(checked.ledger().height(), PAYMENT_HEIGHT);
    assert_eq!(
        checked.ledger().applied().get(&tx).unwrap().0,
        PAYMENT_HEIGHT
    );
    replay = Some(checked);
    let final_replay = block(
        &mut driver,
        &genesis,
        &helper,
        &native,
        &writers,
        replay,
        &[],
        end,
    );
    assert_eq!(final_replay.ledger().height(), SIGNED_HEADERS);
    driver.finish();
    let _route = protection.route();
    advance(&mut payer, &env, PAYMENT_HEIGHT, end);
    let changes = payer
        .wallet
        .pndr_complete_with_self_recipients(
            &mut payer.view,
            &NativeCrypto::new(),
            command,
            &protection.open,
        )
        .unwrap();
    assert_eq!(changes.len(), 1);
    holdings(&mut payer, 1);
    assert!(payer.wallet.store.lock_data(&input).unwrap().is_none());
    assert_eq!(payer.view.spend(&input).unwrap(), Some(tx));
    assert!(matches!(
        payer.wallet.store.state_data(&tx).unwrap().unwrap().state,
        crate::wallet_store::CurrentState::Checkpointed
    ));
    drop(_route);
    advance(&mut recipient, &env, PAYMENT_HEIGHT, end);
    assert_eq!(
        recipient.view.applied(&tx).unwrap().unwrap().0,
        PAYMENT_HEIGHT
    );
    assert_eq!(recipient.view.spend(&input).unwrap(), Some(tx));
    let frame = protection.recipient_frame(&mut payer.wallet, command);
    retain(&root.join("recipient-frame.bin"), &frame);
    // Every mutant uses genuine encryption to reach the normal native import
    // boundary. Refusal cannot be explained by an invalid AEAD frame.
    for case in [
        "wrong-salt",
        "wrong-output-index",
        "wrong-native-context",
        "copied-request",
    ] {
        let mut mutant = payload.clone();
        match case {
            "wrong-salt" => mutant.request.as_mut().unwrap().salt[0] ^= 1,
            "wrong-output-index" => mutant.output_index = 1,
            "wrong-native-context" => mutant.context[0] ^= 1,
            _ => mutant.request.as_mut().unwrap().digest = other_body.content_id().unwrap(),
        }
        // A changed transcript with the accepted opening is refused by the
        // canonical codec. For the native-boundary case construct a separate
        // valid opening for the changed transcript, while keeping the original
        // accepted transaction locator. It must fail the actual native append
        // commitment/index join after authentic decryption.
        assert!(mutant.encode().is_err());
        mutant.opening = mutant
            .request
            .as_ref()
            .unwrap()
            .opening(
                &mutant.context,
                mutant.output_index,
                mutant.opening.asset,
                mutant.opening.amount,
                mutant.opening.owner,
            )
            .unwrap();
        assert!(mutant.encode().is_ok());
        let mutant_frame = protection.seal_payload(&mutant);
        if case != "wrong-native-context" {
            assert!(
                recipient
                    .wallet
                    .pndr_test_authenticates_frame(
                        &mut recipient.view,
                        &mutant_frame,
                        &protection.open
                    )
                    .unwrap()
            );
        }
        match recipient.wallet.pndr_intake(
            &mut recipient.view,
            case.as_bytes(),
            &mutant_frame,
            &protection.open,
        ) {
            Err(_) => assert_eq!(case, "wrong-native-context"),
            Ok(sequence) => {
                let plan = recipient
                    .wallet
                    .pndr_prepare(
                        &mut recipient.view,
                        sequence,
                        &protection.open,
                        &NativeCrypto::new(),
                    )
                    .unwrap();
                assert!(plan.disposition() == ImportDisposition::Refused);
                assert!(recipient.wallet.pndr_commit(plan).unwrap() == ImportDisposition::Refused);
                recipient.wallet.refresh_view(&mut recipient.view).unwrap();
            }
        }
        holdings(&mut recipient, 0);
    }
    assert!(
        import(&mut recipient, &frame, b"native-output0", &protection.open)
            == ImportDisposition::Imported
    );
    holdings(&mut recipient, 2);
    let nf = payload
        .opening
        .nullifier(crate::nam_spending_secret(&recipient.seed).unwrap().field())
        .unwrap()
        .bytes();
    let before = recipient.wallet.store.generation();
    let evidence = recipient
        .wallet
        .pndr_verify_request_note(&mut recipient.view, issuer, body.request_id, nf)
        .unwrap()
        .unwrap();
    assert_eq!(evidence.transaction, tx);
    assert_eq!(evidence.output_index, 0);
    assert_eq!(evidence.accepted_height, PAYMENT_HEIGHT);
    assert_eq!(evidence.nullifier, nf);
    assert_eq!(
        evidence.commitment,
        payload.opening.commitment().unwrap().bytes()
    );
    assert!(
        recipient
            .wallet
            .pndr_verify_request_note(&mut recipient.view, issuer, other_body.request_id, nf)
            .is_err()
    );
    assert!(
        recipient
            .wallet
            .pndr_verify_request_note(&mut recipient.view, issuer, random(), nf)
            .unwrap()
            .is_none()
    );
    assert_eq!(recipient.wallet.store.generation(), before);
    assert!(
        import(&mut recipient, &frame, b"copied-repeat", &protection.open)
            == ImportDisposition::Imported
    );
    holdings(&mut recipient, 2);
    assert_eq!(
        recipient.wallet.store.nam_notes(None, 128).unwrap().len(),
        1
    );
    let mut missing = payload.clone();
    missing.request = None;
    assert!(
        import(
            &mut recipient,
            &protection.seal_payload(&missing),
            b"missing-private-claim",
            &protection.open
        ) == ImportDisposition::Refused
    );
    holdings(&mut recipient, 2);
    assert!(
        recipient
            .wallet
            .pndr_eligible(&mut recipient.view, nf)
            .is_ok()
    );
    let expected = Cold {
        descriptor: fixture.trust.descriptor,
        genesis_artifact: fixture.trust.genesis.artifact,
        configuration: context.config,
        engine_genesis: id(&initialized["genesis_sha256"]),
        backend: recipient.binding.backend.opaque_id,
        setup_command: recipient.request.command_id,
        request: body.request_id,
        other_request: other_body.request_id,
        issuer,
        transaction: tx,
        nullifier: nf,
        commitment: evidence.commitment,
        position: evidence.position,
        accepted_height: evidence.accepted_height,
        selected_head: recipient.view.selection_hash(),
        generation: recipient.wallet.store.generation(),
        frame_sha: Sha256::digest(&frame).into(),
    };
    retain(
        &root.join("cold-private.json"),
        &serde_json::to_vec(&expected).unwrap(),
    );
    drop(recipient);
    drop(payer);
    drop(protection);
    drop(writers);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            SELECTOR,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_W11_W15_S09_R2_COLD", "1")
        .spawn()
        .unwrap();
    let child_deadline = Instant::now() + remaining(end);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= child_deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("cold receiver exceeded original native attempt budget; preserve state");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success());
    retain(&root.join("result.json"),&serde_json::to_vec_pretty(&json!({"status":"PASS","scope":"genuine native request-bound Transfer and cold protected receiver",
        "basic_gates":[1,5,10],"transfer_height":11,"successor_height":12,"funding":4,"recipient":2,"fee":1,"change":1,
        "proof_jobs":1,"proof_seconds":proof_seconds,"total_seconds":started.elapsed().as_secs_f64(),"same_amount_request_refused":true,
        "decryptable_mutants_refused":4,"duplicate_credit":false,"missing_claim_refused_without_losing_holdings":true,"cold_receiver":true})).unwrap());
}
