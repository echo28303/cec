//! Genuine encrypted owner approval/binding at native height zero. No financial
//! begin, proof, signed block, provider, coordinator or enrolled actor is run.
//! The contact history has genuine signatures; public key bytes are DATA and
//! this test makes no X-Wing key-possession, delivery or finality claim.
use super::*;
use crate::{
    pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    pndr_contact_runtime::{ContactRuntime, digest_quote},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    pndr_send_contact::{CheckedReceivingPolicy, PinnedContactWorker},
    wallet_store::pndr_workflow_store::WorkflowOperation,
};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_crypto::pndr_contacts::{
    ContactIssuer, ContactPublicKey, FixedRequestBody, PayerRule, PaymentRequestBody,
    RequestContext, SignedFixedRequest, SignedPaymentRequest,
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use std::{process::Command, sync::Arc};

const SELECTOR: &str =
    "protected_setup::duplicate_tests::genuine_zero_height_request_original_and_cold_process";
const HELPER_SHA256: &str = "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d";
const CONTACT_WORKER_SHA256: &str =
    "1369018f01d4952ece55a5e61a0cbd62b5c7a8b7f439367183eb39880c25cf90";
const NOW: u64 = 100;
const EXPIRED: u64 = 300;
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [1; 16],
        password: b"S09 isolated duplicate test",
    }
}
fn root() -> PathBuf {
    let root =
        PathBuf::from(std::env::var_os("CEC_S09_DUPLICATE_ROOT").expect("fresh S09 private root"));
    assert!(root.is_absolute());
    // An external normal-feature manifest may point at this exact source file.
    // Bind scratch to the compiled source checkout, not that manifest's cwd.
    let compiled = Path::new(file!());
    let compiled = if compiled.is_absolute() {
        compiled.to_owned()
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(compiled)
    }
    .canonicalize()
    .unwrap();
    let source = compiled.ancestors().nth(4).unwrap();
    if let Some(selected) = std::env::var_os("CEC_S09_SOURCE_ROOT") {
        assert_eq!(Path::new(&selected).canonicalize().unwrap(), source);
    }
    let selected = source.join(".local/w11-w15/s09");
    assert!(
        root.starts_with(selected),
        "private evidence belongs under the selected S09 root"
    );
    root
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    vaults: [Id; 2],
    wallet_ids: [Id; 2],
    payer_roots: [Id; 2],
    operations: Vec<(usize, Id, WorkflowOperation)>,
    originals: Vec<(usize, Vec<u8>)>,
    ambiguous: Vec<(usize, Id)>,
}
fn runtime(owner: &recipient_trust::RecipientTrustCustody) -> ContactRuntime {
    // The production worker owns genuine signed-history admission. Retained
    // intake after expiry must return the original without invoking it again.
    let helper = PathBuf::from(std::env::var_os("CEC_S09_CONTACT_WORKER").unwrap());
    ContactRuntime {
        own_root: owner.own_root,
        change_root: owner.change_root,
        context: owner.context.clone(),
        worker: PinnedContactWorker::pin(
            &helper,
            hex::decode(CONTACT_WORKER_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap(),
    }
}
fn receiving(issuer: &ContactIssuer, context: &Context, destination: Id) -> Vec<u8> {
    let mut raw = b"PNDRS08B\x02".to_vec();
    raw.extend(1u16.to_be_bytes());
    raw.extend(issuer.public_key().contact_exchange_bytes());
    for id in [
        context.network(),
        context.config(),
        context.profile(),
        context.genesis(),
    ] {
        raw.extend(id);
    }
    raw.extend(1u64.to_be_bytes());
    raw.extend([0; 32]);
    raw.extend(10u64.to_be_bytes());
    raw.extend(400u64.to_be_bytes());
    raw.push(4);
    raw.extend(destination);
    raw.extend(1u64.to_be_bytes());
    raw.extend([7; 1216]);
    raw.extend(1u64.to_be_bytes());
    raw.extend([8; 1216]);
    raw.push(0);
    for suite in [0x647au16, 1, 3] {
        raw.extend(suite.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        raw.extend(id);
    }
    raw.push(1);
    assert_eq!(raw.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
    raw.extend(issuer.sign_bundle(&raw).unwrap());
    raw
}
fn quote(body: &FixedRequestBody) -> Quote {
    let mut quote = Quote {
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
        sender_bundle_id_hex: "11".repeat(32),
        sender_policy_commitment_hex: "12".repeat(32),
        sender_bundle_generation: 1,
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
    quote.quote_id = digest_quote(&quote).unwrap();
    assert!(quote.valid());
    quote
}
fn approve(
    owner: &mut recipient_trust::RecipientTrustCustody,
    body: &FixedRequestBody,
    command: u8,
) -> WorkflowOperation {
    let before = owner.wallet.store.metadata().unwrap();
    assert_eq!(
        (
            before.intent_count,
            before.operation_count,
            before.active_ordinary
        ),
        (0, 0, 0)
    );
    let q = quote(body);
    let (operation, fresh) = owner
        .wallet
        .store
        .pndr_workflow_confirm_payment([command; 16], &q, [command; 32], false)
        .unwrap();
    assert!(fresh);
    assert!(
        owner
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .is_none()
    );
    let generation = owner.wallet.store.generation();
    let (same, fresh) = owner
        .wallet
        .store
        .pndr_workflow_confirm_payment([command; 16], &q, [command; 32], false)
        .unwrap();
    assert!(!fresh && same == operation);
    assert!(
        owner
            .wallet
            .store
            .pndr_workflow_confirm_payment([command + 40; 16], &q, [command + 40; 32], false,)
            .is_err()
    );
    assert!(
        owner
            .wallet
            .store
            .pndr_workflow_request_original(&body.request_id)
            .unwrap()
            .is_some_and(|saved| saved == operation)
    );
    assert_eq!(owner.wallet.store.generation(), generation);
    let after = owner.wallet.store.metadata().unwrap();
    assert_eq!(
        (
            after.intent_count,
            after.operation_count,
            after.active_ordinary
        ),
        (0, 0, 0)
    );
    operation
}
fn cold(root: &Path) {
    let saved: Saved =
        serde_json::from_slice(&fs::read(root.join("expected-private.json")).unwrap()).unwrap();
    for index in 0..2 {
        let setup = ProtectedSetup::open(
            &root.join(format!("payer-{index}")),
            saved.vaults[index],
            credential(),
        )
        .unwrap();
        let mut owner = setup.open_recipient_trust(credential()).unwrap();
        let runtime = runtime(&owner);
        assert!(owner.wallet_id == saved.wallet_ids[index]);
        assert!(owner.own_root == saved.payer_roots[index]);
        let generation = owner.wallet.store.generation();
        for (_, id, operation) in saved.operations.iter().filter(|(i, _, _)| *i == index) {
            assert!(
                owner
                    .wallet
                    .store
                    .pndr_outbox(&operation.native_command)
                    .unwrap()
                    .is_none()
            );
            assert!(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operation(&operation.command)
                    .unwrap()
                    .is_some_and(|actual| actual == *operation)
            );
            if saved.ambiguous.contains(&(index, *id)) {
                assert!(
                    owner
                        .wallet
                        .store
                        .pndr_workflow_request_original(id)
                        .is_err()
                );
            } else {
                assert!(
                    owner
                        .wallet
                        .store
                        .pndr_workflow_request_original(id)
                        .unwrap()
                        .is_some_and(|actual| actual == *operation)
                );
            }
            // Simulated lost reply and expired request: only the original is
            // queried. This does not manufacture a signed/final financial state.
            assert!(
                owner
                    .wallet
                    .store
                    .pndr_workflow_confirm_payment(
                        [90; 16],
                        operation.payment_quote().unwrap(),
                        [90; 32],
                        false,
                    )
                    .is_err()
            );
        }
        for (_, signed) in saved.originals.iter().filter(|(i, _)| *i == index) {
            if signed.starts_with(b"PNDRS25R\x03") {
                let request = SignedFixedRequest::parse(signed).unwrap();
                assert!(
                    request
                        .verify_for(
                            request.body().requester,
                            &owner.context,
                            ContactPublicKey::parse(owner.own_root).unwrap(),
                            EXPIRED
                        )
                        .is_err()
                );
                let (retained, fresh) = owner
                    .wallet
                    .store
                    .pndr_workflow_receive_fixed_request(&request)
                    .unwrap();
                assert!(!fresh && retained.signed == *signed);
                let expected = saved
                    .operations
                    .iter()
                    .find(|(i, id, _)| *i == index && *id == request.body().request_id)
                    .unwrap();
                assert_eq!(
                    runtime
                        .import_fixed_request(&mut owner.wallet, signed, EXPIRED)
                        .unwrap(),
                    (request.body().request_id, Some(expected.2.command))
                );
            } else {
                let request = SignedPaymentRequest::parse(signed).unwrap();
                let (retained, fresh) = owner
                    .wallet
                    .store
                    .pndr_workflow_receive_request(&request)
                    .unwrap();
                assert!(!fresh && retained.signed == *signed);
            }
        }
        owner.wallet.store.audit_pndr_workflow().unwrap();
        assert_eq!(owner.wallet.store.generation(), generation);
        let metadata = owner.wallet.store.metadata().unwrap();
        assert_eq!(
            (
                metadata.intent_count,
                metadata.operation_count,
                metadata.active_ordinary
            ),
            (0, 0, 0)
        );
    }
}

#[test]
#[ignore = "explicit fresh private S09 zero-height native helper; no chain/proof/services"]
fn genuine_zero_height_request_original_and_cold_process() {
    let root = root();
    if std::env::var_os("CEC_S09_DUPLICATE_COLD").is_some() {
        cold(&root);
        return;
    }
    assert!(
        !root.exists(),
        "never replace or retry failed private evidence"
    );
    crate::secret_store::create_private_dir(&root).unwrap();
    let helper = PathBuf::from(
        std::env::var_os("CEC_S01A_NATIVE_HELPER").expect("pinned offline native helper"),
    );
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&helper).unwrap())),
        HELPER_SHA256
    );
    let writer = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
    let fixture = native_fixture::Fixture::new_with_artifacts(
        writer.verifying_key().to_bytes(),
        Arc::new(cec_nam::proof::Artifacts::derive().unwrap()),
    );
    let ledger = fixture.ledger(&cec_crypto::NativeCrypto::new());
    let state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    let validators = (5..=8).map(|n| {
        let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        serde_json::json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
            "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},"power":"10","name":""})
    }).collect::<Vec<_>>();
    let engine = root.join("engine-genesis.json");
    let raw = serde_json::to_vec(&serde_json::json!({
        "genesis_time":"2026-01-01T00:00:00Z","chain_id":state.chain_id(),"initial_height":"1",
        "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
        "validators":validators,"app_hash":hex::encode(ledger.state_hash()),
        "app_state":serde_json::from_slice::<serde_json::Value>(&state.encode().unwrap()).unwrap()
    })).unwrap();
    write_metadata(&engine, &raw).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_nam(
            &helper,
            &engine,
            Sha256::digest(&raw).into(),
            ledger.context().config,
            fixture.artifacts.clone(),
            &fixture.trust,
        )
        .unwrap(),
    );
    let blocks = root.join("empty-history");
    setup::new_directory(&blocks).unwrap();
    let env = setup::SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 0,
        archive_worker: ArchiveWorkerPin {
            path: root.join("not-enrolled"),
            sha256: [12; 32],
        },
    };
    let context = crate::wallet_accounts::AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [4; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let vaults = [random().unwrap(), random().unwrap()];
    let mut owners = Vec::new();
    for (index, vault) in vaults.iter().enumerate() {
        let directory = root.join(format!("payer-{index}"));
        let mut custody = ProtectedSetup::create(
            &directory,
            *vault,
            Protection::Password {
                slot: [1; 16],
                password: b"S09 isolated duplicate test",
            },
            random().unwrap(),
            random().unwrap(),
            "S09 isolated unfunded payer",
        )
        .unwrap();
        let request = setup::CreateWallet {
            command_id: [index as u8 + 1; 16],
            directory: directory.join("account"),
            transport: TransportMode::Off,
        };
        let status = custody
            .initialize(credential(), &binding, &request, &env)
            .unwrap();
        assert_eq!(status.verified_height, 0);
        assert_eq!(status.state, State::RecoveryEnrollmentRequired);
        owners.push(custody.open_recipient_trust(credential()).unwrap());
    }
    assert!(owners[0].wallet_id != owners[1].wallet_id && owners[0].own_root != owners[1].own_root);
    let issuer = ContactIssuer::generate().unwrap();
    let ctx = owners[0].context.clone();
    let delivery = Context::new(
        ctx.network,
        ctx.config,
        ctx.profile,
        ctx.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let mut destination = [0; 32];
    destination[0] = 7;
    let history = receiving(&issuer, &delivery, destination);
    let policy = CheckedReceivingPolicy::verify(
        &history,
        issuer.public_key().contact_exchange_bytes(),
        &delivery,
        NOW,
    )
    .unwrap();
    let base = FixedRequestBody {
        context: ctx.clone(),
        requester: issuer.public_key(),
        payer_rule: PayerRule::AnyPayer,
        receiving_bundle_id: policy.bundle_id(),
        receiving_bundle_generation: policy.generation(),
        receiving_policy_commitment: policy.policy_commitment(),
        destination,
        asset: cec_nam::note::NATIVE,
        amount: 17,
        memo: b"S09 duplicate terms".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: 20,
        expires_at: 200,
    };
    let mut saved = Saved {
        vaults,
        wallet_ids: [owners[0].wallet_id, owners[1].wallet_id],
        payer_roots: [owners[0].own_root, owners[1].own_root],
        operations: vec![],
        originals: vec![],
        ambiguous: vec![],
    };
    let any = issuer.sign_fixed_request(base.clone()).unwrap();
    let any_raw = any.encode().unwrap().to_vec();
    let reissued = issuer.sign_fixed_request(base.clone()).unwrap();
    for (index, owner) in owners.iter_mut().enumerate() {
        let runtime = runtime(owner);
        any.verify_for(
            issuer.public_key(),
            &owner.context,
            ContactPublicKey::parse(owner.own_root).unwrap(),
            NOW,
        )
        .unwrap();
        let before = owner.wallet.store.generation();
        assert!(
            runtime
                .import_fixed_request(&mut owner.wallet, &any_raw, NOW)
                .is_err()
        );
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_payment_request(&base.request_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(owner.wallet.store.generation(), before);
        let history_b64 = vec![cec_api::encode(&history)];
        let root_hex = hex::encode(issuer.public_key().contact_exchange_bytes());
        let (review, state) = runtime
            .preview_contact(
                &mut owner.wallet,
                &root_hex,
                "S09 exact requester",
                &history_b64,
                NOW,
            )
            .unwrap();
        assert!(state == crate::pndr_api::ContactAcceptanceState::Unaccepted);
        runtime
            .accept_contact(
                &mut owner.wallet,
                &hex::encode([30 + index as u8; 32]),
                &review,
                "S09 exact requester",
                &history_b64,
                NOW,
            )
            .unwrap();
        assert_eq!(
            runtime
                .import_fixed_request(&mut owner.wallet, &any_raw, NOW)
                .unwrap(),
            (base.request_id, None)
        );
        let operation = approve(owner, &base, 10 + index as u8);
        let (retained, fresh) = owner
            .wallet
            .store
            .pndr_workflow_receive_fixed_request(&reissued)
            .unwrap();
        assert!(!fresh && retained.signed == any_raw);
        saved.operations.push((index, base.request_id, operation));
        saved.originals.push((index, any_raw.clone()));
    }
    let mut changed = base.clone();
    changed.amount += 1;
    let changed = issuer.sign_fixed_request(changed).unwrap();
    assert!(
        owners[0]
            .wallet
            .store
            .pndr_workflow_receive_fixed_request(&changed)
            .is_err()
    );
    let intake = runtime(&owners[0]);
    assert!(
        intake
            .import_fixed_request(&mut owners[0].wallet, &changed.encode().unwrap(), EXPIRED)
            .is_err()
    );
    assert_eq!(
        intake
            .import_fixed_request(&mut owners[0].wallet, &any_raw, EXPIRED)
            .unwrap(),
        (base.request_id, Some([10; 16]))
    );
    let mut wrong_context = runtime(&owners[0]);
    wrong_context.context.network = [254; 32];
    assert!(
        wrong_context
            .import_fixed_request(&mut owners[0].wallet, &any_raw, EXPIRED)
            .is_err()
    );
    let mut restricted = base.clone();
    restricted.request_id = FixedRequestBody::unpredictable_id().unwrap();
    restricted.payer_rule =
        PayerRule::RestrictedPayer(ContactPublicKey::parse(owners[0].own_root).unwrap());
    let signed = issuer.sign_fixed_request(restricted.clone()).unwrap();
    assert!(
        signed
            .verify_for(
                issuer.public_key(),
                &ctx,
                ContactPublicKey::parse(owners[1].own_root).unwrap(),
                NOW
            )
            .is_err()
    );
    signed
        .verify_for(
            issuer.public_key(),
            &ctx,
            ContactPublicKey::parse(owners[0].own_root).unwrap(),
            NOW,
        )
        .unwrap();
    let correct = runtime(&owners[0]);
    let wrong = runtime(&owners[1]);
    let restricted_raw = signed.encode().unwrap();
    assert!(
        wrong
            .import_fixed_request(&mut owners[1].wallet, &restricted_raw, NOW)
            .is_err()
    );
    assert!(
        owners[1]
            .wallet
            .store
            .pndr_workflow_payment_request(&restricted.request_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        correct
            .import_fixed_request(&mut owners[0].wallet, &restricted_raw, NOW)
            .unwrap(),
        (restricted.request_id, None)
    );
    saved.operations.push((
        0,
        restricted.request_id,
        approve(&mut owners[0], &restricted, 12),
    ));
    // Even when request bytes are present in another genuine owner's private
    // index, production retained intake must still enforce the actual payer.
    owners[1]
        .wallet
        .store
        .pndr_workflow_receive_fixed_request(&signed)
        .unwrap();
    let wrong_payer = runtime(&owners[1]);
    assert!(
        wrong_payer
            .import_fixed_request(&mut owners[1].wallet, &signed.encode().unwrap(), EXPIRED)
            .is_err()
    );
    saved.originals.push((0, signed.encode().unwrap().to_vec()));
    let legacy = PaymentRequestBody {
        context: ctx.clone(),
        requester: issuer.public_key(),
        intended_payer: ContactPublicKey::parse(owners[0].own_root).unwrap(),
        receiving_bundle_id: base.receiving_bundle_id,
        receiving_bundle_generation: 1,
        receiving_policy_commitment: base.receiving_policy_commitment,
        destination,
        asset: base.asset,
        amount: base.amount,
        memo: base.memo.clone(),
        request_id: PaymentRequestBody::unpredictable_id().unwrap(),
        issued_at: 20,
        expires_at: 200,
    };
    let signed = issuer.sign_payment_request(legacy.clone()).unwrap();
    signed
        .verify_for(
            issuer.public_key(),
            &ctx,
            ContactPublicKey::parse(owners[0].own_root).unwrap(),
            NOW,
        )
        .unwrap();
    assert!(
        signed
            .verify_for(
                issuer.public_key(),
                &ctx,
                ContactPublicKey::parse(owners[1].own_root).unwrap(),
                NOW,
            )
            .is_err()
    );
    owners[0]
        .wallet
        .store
        .pndr_workflow_receive_request(&signed)
        .unwrap();
    let mut terms = base.clone();
    terms.request_id = legacy.request_id;
    saved
        .operations
        .push((0, legacy.request_id, approve(&mut owners[0], &terms, 13)));
    saved.originals.push((0, signed.encode().unwrap().to_vec()));
    // Issuer identity, not the portable request ID alone, resolves a retained
    // approved command. The ID-only public query must remain ambiguous.
    let second_issuer = ContactIssuer::generate().unwrap();
    let second_history = receiving(&second_issuer, &delivery, destination);
    let second_policy = CheckedReceivingPolicy::verify(
        &second_history,
        second_issuer.public_key().contact_exchange_bytes(),
        &delivery,
        NOW,
    )
    .unwrap();
    let mut collision = legacy.clone();
    collision.requester = second_issuer.public_key();
    collision.receiving_bundle_id = second_policy.bundle_id();
    collision.receiving_policy_commitment = second_policy.policy_commitment();
    let collision = second_issuer.sign_payment_request(collision).unwrap();
    collision
        .verify_for(
            second_issuer.public_key(),
            &ctx,
            ContactPublicKey::parse(owners[0].own_root).unwrap(),
            NOW,
        )
        .unwrap();
    owners[0]
        .wallet
        .store
        .pndr_workflow_receive_request(&collision)
        .unwrap();
    assert!(
        owners[0]
            .wallet
            .store
            .pndr_workflow_operation(&[13; 16])
            .unwrap()
            .is_some_and(|actual| actual == saved.operations.last().unwrap().2)
    );
    assert!(
        owners[0]
            .wallet
            .store
            .pndr_workflow_request_original(&legacy.request_id)
            .is_err()
    );
    saved.ambiguous.push((0, legacy.request_id));
    saved
        .originals
        .push((0, collision.encode().unwrap().to_vec()));

    // The retained request-signing original may subsequently acquire a payment
    // approval without losing its creation or dispatch audit obligations.
    let mut created = base.clone();
    created.request_id = FixedRequestBody::unpredictable_id().unwrap();
    assert!(
        owners[0]
            .wallet
            .store
            .pndr_workflow_begin_fixed_request([25; 16], &created)
            .unwrap()
            .1
    );
    owners[0]
        .wallet
        .store
        .pndr_workflow_dispatch_fixed_request([25; 16])
        .unwrap();
    let created_signed = issuer.sign_fixed_request(created.clone()).unwrap();
    assert!(
        owners[0]
            .wallet
            .store
            .pndr_workflow_create_fixed_request([25; 16], &created_signed)
            .unwrap()
            .1
    );
    saved
        .operations
        .push((0, created.request_id, approve(&mut owners[0], &created, 14)));
    saved
        .originals
        .push((0, created_signed.encode().unwrap().to_vec()));
    for owner in &mut owners {
        owner.wallet.store.audit_pndr_workflow().unwrap();
    }
    write_metadata(
        &root.join("expected-private.json"),
        &serde_json::to_vec(&saved).unwrap(),
    )
    .unwrap();
    drop(owners);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            SELECTOR,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S09_DUPLICATE_COLD", "1")
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let result = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("cold native owner process exceeded 120 seconds; retain evidence");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(
        result.success(),
        "cold native owner process failed; retain evidence"
    );
}
