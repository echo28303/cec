//! S09-R1 pre-proof component only: one fresh encrypted owner at native H0.
//! No monetary proving, transaction/header signing, chain or service is run.
//! Signed contact DATA is authenticated locally; this does not qualify actor
//! contact acceptance, financial delivery, finality or receiver fulfillment.
use super::*;
use crate::{
    pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    pndr_contact_runtime::digest_quote,
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    pndr_send_contact::CheckedReceivingPolicy,
    wallet_store::{pndr_contact_store::ContactData, pndr_workflow_store::WorkflowOperation},
};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_crypto::{
    pndr_contacts::{
        ContactIssuer, ContactPublicKey, FixedRequestBody, PayerRule, PaymentRequestBody,
    },
    pndr_nd1::{Context, Purpose},
};
use cec_nam::note::FieldBytes;
use std::{process::Command, sync::Arc};

const SELECTOR: &str =
    "protected_setup::request_association_tests::protected_preproof_association_and_cold_process";
const HELPER_SHA256: &str = "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d";
const PASSWORD: &[u8] = b"S09-R1 isolated preproof component";
const NOW: u64 = 100;
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [1; 16],
        password: PASSWORD,
    }
}
fn root() -> PathBuf {
    let root =
        PathBuf::from(std::env::var_os("CEC_S09_R1_ROOT").expect("fresh S09-R1 private root"));
    assert!(root.is_absolute());
    let compiled = Path::new(file!());
    let compiled = if compiled.is_absolute() {
        compiled.to_owned()
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(compiled)
    }
    .canonicalize()
    .unwrap();
    let source = compiled.ancestors().nth(4).unwrap();
    assert_eq!(root.parent().unwrap(), source.join(".local/w11-w15/s09-r1"));
    assert_eq!(root.file_name().unwrap(), "owner-01");
    root
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    vault: Id,
    wallet: Id,
    own_root: Id,
    nam_context: Id,
    operations: Vec<ExpectedOperation>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedOperation {
    command: [u8; 16],
    quote: Quote,
    format: u8,
    digest: Id,
    operation_hash: Id,
    association_hash: Id,
}
fn operation_hash(operation: &WorkflowOperation) -> Id {
    let raw = Zeroizing::new(serde_json::to_vec(operation).unwrap());
    Sha256::digest(raw.as_slice()).into()
}
fn no_financial_effects(
    owner: &mut recipient_trust::RecipientTrustCustody,
    operation: &WorkflowOperation,
) {
    let metadata = owner.wallet.store.metadata().unwrap();
    assert_eq!(
        (
            metadata.intent_count,
            metadata.operation_count,
            metadata.active_ordinary
        ),
        (0, 0, 0)
    );
    assert!(
        owner
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .is_none()
    );
    assert!(owner.wallet.store.inspection_locks().unwrap().is_empty());
}
fn check_association(
    operation: &WorkflowOperation,
    expected: &ExpectedOperation,
    nam_context: &Id,
) {
    assert!(operation_hash(operation) == expected.operation_hash);
    let association = operation.request_association().unwrap().unwrap();
    assert_eq!(association.request_format, expected.format);
    assert!(association.digest == expected.digest);
    let raw = association.encode().unwrap();
    assert_eq!(raw.len(), 65);
    assert!(<Id>::from(Sha256::digest(raw.as_slice())) == expected.association_hash);
    let destination = FieldBytes::new({
        let mut bytes = [0; 32];
        bytes[0] = 7;
        bytes
    })
    .unwrap();
    let opening = association
        .opening(nam_context, 0, cec_nam::note::NATIVE, 17, destination)
        .unwrap();
    let commitment = opening.commitment().unwrap();
    association
        .check(nam_context, 0, &opening, commitment)
        .unwrap();
    assert!(
        association
            .check(nam_context, 1, &opening, commitment)
            .is_err()
    );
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
fn cold(root: &Path) {
    let expected: Expected =
        serde_json::from_slice(&fs::read(root.join("expected-private.json")).unwrap()).unwrap();
    let custody = ProtectedSetup::open(&root.join("payer"), expected.vault, credential()).unwrap();
    let mut owner = custody.open_recipient_trust(credential()).unwrap();
    assert!(owner.wallet_id == expected.wallet && owner.own_root == expected.own_root);
    let generation = owner.wallet.store.generation();
    for expected_operation in &expected.operations {
        let operation = owner
            .wallet
            .store
            .pndr_workflow_operation(&expected_operation.command)
            .unwrap()
            .unwrap();
        check_association(&operation, expected_operation, &expected.nam_context);
        let id: Id = hex::decode(expected_operation.quote.request_id.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let request = owner
            .wallet
            .store
            .pndr_workflow_payment_request(&id)
            .unwrap()
            .unwrap();
        let (format, digest, _) = request.association_terms().unwrap();
        assert_eq!(format, expected_operation.format);
        assert!(digest == expected_operation.digest);
        let (same, fresh) = owner
            .wallet
            .store
            .pndr_workflow_confirm_payment(
                operation.command,
                &expected_operation.quote,
                operation.native_command,
                false,
            )
            .unwrap();
        assert!(!fresh && same == operation);
        no_financial_effects(&mut owner, &same);
    }
    owner.wallet.store.audit_pndr_workflow().unwrap();
    assert_eq!(owner.wallet.store.generation(), generation);
}

#[test]
#[ignore = "explicit fresh S09-R1 private owner and pinned offline H0 helper; no monetary proofs/services"]
fn protected_preproof_association_and_cold_process() {
    let root = root();
    if std::env::var_os("CEC_S09_R1_COLD").is_some() {
        cold(&root);
        return;
    }
    assert!(
        !root.exists(),
        "retain failed evidence; never replace an owner"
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
    let nam_context = fixture.genesis.context().identity();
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
    let vault = random().unwrap();
    let directory = root.join("payer");
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot: [1; 16],
            password: PASSWORD,
        },
        random().unwrap(),
        random().unwrap(),
        "S09-R1 isolated unfunded preproof owner",
    )
    .unwrap();
    let request = setup::CreateWallet {
        command_id: [1; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let status = custody
        .initialize(credential(), &binding, &request, &env)
        .unwrap();
    assert_eq!(status.verified_height, 0);
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    let wrong = Credential::Password {
        slot: [1; 16],
        password: b"wrong password",
    };
    assert!(custody.open_recipient_trust(wrong).is_err());
    let mut owner = custody.open_recipient_trust(credential()).unwrap();
    // The actual protected owner lease refuses a concurrent second opener.
    assert!(custody.open_recipient_trust(credential()).is_err());
    let issuer = ContactIssuer::generate().unwrap();
    let ctx = owner.context.clone();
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
    let issuer_root = issuer.public_key().contact_exchange_bytes();
    let policy = CheckedReceivingPolicy::verify(&history, issuer_root, &delivery, NOW).unwrap();
    owner
        .wallet
        .store
        .pndr_save_contact(&ContactData {
            root: issuer_root,
            context: [ctx.network, ctx.config, ctx.profile, ctx.genesis].concat(),
            history: vec![history],
            highwater: NOW,
            conflict: None,
        })
        .unwrap();
    owner
        .wallet
        .store
        .pndr_workflow_trust(issuer_root, "S09-R1 locally authenticated issuer".into())
        .unwrap();
    let mut body = FixedRequestBody {
        context: ctx.clone(),
        requester: issuer.public_key(),
        payer_rule: PayerRule::RestrictedPayer(ContactPublicKey::parse(owner.own_root).unwrap()),
        receiving_bundle_id: policy.bundle_id(),
        receiving_bundle_generation: policy.generation(),
        receiving_policy_commitment: policy.policy_commitment(),
        destination,
        asset: cec_nam::note::NATIVE,
        amount: 17,
        memo: b"S09-R1 preproof terms".to_vec(),
        request_id: FixedRequestBody::unpredictable_id().unwrap(),
        issued_at: 20,
        expires_at: 200,
    };
    let mut expected = Expected {
        vault,
        wallet: owner.wallet_id,
        own_root: owner.own_root,
        nam_context,
        operations: vec![],
    };
    for format in [2, 3] {
        body.request_id = FixedRequestBody::unpredictable_id().unwrap();
        let digest = if format == 2 {
            let legacy = PaymentRequestBody {
                context: body.context.clone(),
                requester: body.requester,
                intended_payer: ContactPublicKey::parse(owner.own_root).unwrap(),
                receiving_bundle_id: body.receiving_bundle_id,
                receiving_bundle_generation: body.receiving_bundle_generation,
                receiving_policy_commitment: body.receiving_policy_commitment,
                destination: body.destination,
                asset: body.asset,
                amount: body.amount,
                memo: body.memo.clone(),
                request_id: body.request_id,
                issued_at: body.issued_at,
                expires_at: body.expires_at,
            };
            let signed = issuer.sign_payment_request(legacy).unwrap();
            signed
                .verify_for(
                    issuer.public_key(),
                    &ctx,
                    ContactPublicKey::parse(owner.own_root).unwrap(),
                    NOW,
                )
                .unwrap();
            owner
                .wallet
                .store
                .pndr_workflow_receive_request(&signed)
                .unwrap();
            signed.body().content_id().unwrap()
        } else {
            let signed = issuer.sign_fixed_request(body.clone()).unwrap();
            signed
                .verify_for(
                    issuer.public_key(),
                    &ctx,
                    ContactPublicKey::parse(owner.own_root).unwrap(),
                    NOW,
                )
                .unwrap();
            owner
                .wallet
                .store
                .pndr_workflow_receive_fixed_request(&signed)
                .unwrap();
            let mut changed = body.clone();
            changed.amount += 1;
            assert!(
                owner
                    .wallet
                    .store
                    .pndr_workflow_receive_fixed_request(
                        &issuer.sign_fixed_request(changed).unwrap()
                    )
                    .is_err()
            );
            signed.body().content_id().unwrap()
        };
        let quote = quote(&body);
        let command = [format; 16];
        let native = [format; 32];
        let operation = if format == 3 {
            let before = owner.wallet.store.generation();
            // Interrupt the real encrypted approval after the Joint head is
            // durable but before it returns the original/salt to its caller.
            // This is the existing normal #[cfg(test)] storage failpoint,
            // with no synthetic workflow row or financial candidate.
            owner
                .wallet
                .store
                .fail_once(crate::indexed_store::Failpoint::HeadDurable);
            assert!(matches!(
                owner
                    .wallet
                    .store
                    .pndr_workflow_confirm_payment(command, &quote, native, false,),
                Err(WalletError::PersistenceUncertain)
            ));
            // Discard the uncertain in-memory handle. The normal protected
            // opener authenticates the selected on-disk owner without reset,
            // conversion, replacement state or a recovery bypass.
            drop(owner);
            owner = custody.open_recipient_trust(credential()).unwrap();
            assert_eq!(owner.wallet.store.generation(), before + 1);
            let selected = owner
                .wallet
                .store
                .pndr_workflow_operation(&command)
                .unwrap()
                .unwrap();
            let retained = owner
                .wallet
                .store
                .pndr_workflow_payment_request(&body.request_id)
                .unwrap()
                .unwrap();
            let (retained_format, retained_digest, _) = retained.association_terms().unwrap();
            assert_eq!(retained_format, format);
            assert!(retained_digest == digest);
            selected
        } else {
            let (operation, fresh) = owner
                .wallet
                .store
                .pndr_workflow_confirm_payment(command, &quote, native, false)
                .unwrap();
            assert!(fresh);
            operation
        };
        let association = operation.request_association().unwrap().unwrap();
        let expected_operation = ExpectedOperation {
            command,
            quote: quote.clone(),
            format,
            digest,
            operation_hash: operation_hash(&operation),
            association_hash: Sha256::digest(association.encode().unwrap().as_slice()).into(),
        };
        check_association(&operation, &expected_operation, &nam_context);
        let generation = owner.wallet.store.generation();
        // Discard the approval response, then retry the exact original. No
        // reproving or regeneration path is available or invoked in this case.
        drop(operation);
        let (same, fresh) = owner
            .wallet
            .store
            .pndr_workflow_confirm_payment(command, &quote, native, false)
            .unwrap();
        assert!(!fresh);
        check_association(&same, &expected_operation, &nam_context);
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_confirm_payment([format + 40; 16], &quote, [format + 40; 32], false)
                .is_err()
        );
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_confirm_payment(command, &quote, [format + 60; 32], false)
                .is_err()
        );
        let mut changed = quote.clone();
        changed.legs[0].payment.amount += 1;
        changed.quote_id = digest_quote(&changed).unwrap();
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_confirm_payment(command, &changed, native, false)
                .is_err()
        );
        assert_eq!(owner.wallet.store.generation(), generation);
        no_financial_effects(&mut owner, &same);
        expected.operations.push(expected_operation);
    }
    assert!(expected.operations[0].association_hash != expected.operations[1].association_hash);
    owner.wallet.store.audit_pndr_workflow().unwrap();
    // Stale configuration generation cannot select a replacement credential.
    let generation = custody.generation();
    assert!(
        custody
            .change_method(
                [80; 32],
                generation + 1,
                credential(),
                MethodChange::AddPassword {
                    slot: [2; 16],
                    password: b"S09-R1 second local factor"
                }
            )
            .is_err()
    );
    assert_eq!(custody.generation(), generation);
    assert!(owner.check_current().is_ok());
    custody
        .change_method(
            [81; 32],
            generation,
            credential(),
            MethodChange::AddPassword {
                slot: [2; 16],
                password: b"S09-R1 second local factor",
            },
        )
        .unwrap();
    assert!(owner.check_current().is_err());
    write_metadata(
        &root.join("expected-private.json"),
        &serde_json::to_vec(&expected).unwrap(),
    )
    .unwrap();
    drop(owner);
    drop(custody);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            SELECTOR,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S09_R1_COLD", "1")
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
            panic!("cold S09-R1 owner exceeded 120 seconds; retain evidence");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(result.success());
    eprintln!(
        "S09_R1_PROTECTED_PREPROOF PASS owners=1 formats=2 height=0 head_durable_interrupt=1 cold_process=1 financial_intents=0 outbox=0"
    );
}
