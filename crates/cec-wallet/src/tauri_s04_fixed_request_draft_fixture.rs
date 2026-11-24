//! Disposable signed offers in the genuine stopped owner and protected NetworkStore.
use super::*;
use crate::{
    WalletError,
    native_network::{
        DraftFormat, ShareDraftChoice, ShareDraftOutcome, tests::signed_receiving_proposal,
    },
    native_session::NativeWallet,
    native_share::encode_complete_fixed_request,
    protected_setup::network_store::fail_after_next_candidate,
};
use cec_crypto::pndr_contacts::{FixedRequestBody, PayerRule, RequestContext};

const PHASE: &str = "CEC_TAURI_S04_DRAFT_FAULT_PHASE";
const NOTE: &str = "Disposable installation-only request annotation";
const MEMO: &str = "Disposable signed requester memo";

#[test]
#[ignore = "requires a fresh owned stopped S01 fixture copy, isolated namespace, and distinct processes"]
fn cold_recovery_of_signed_fixed_request_draft() {
    if let Some(phase) = std::env::var_os(PHASE) {
        return with_stopped_fixture(|stage, root, env| {
            exercise(stage, root, env, phase.to_str().unwrap())
        });
    }
    assert!(std::process::id() <= 2, "requires isolated PID namespace");
    for phase in ["create", "resume", "discard"] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tauri_s01_receiving_fixture::fixed_request::cold_recovery_of_signed_fixed_request_draft",
                "--ignored",
                "--nocapture",
            ])
            .env(PHASE, phase)
            .status()
            .unwrap();
        assert!(status.success(), "fixed request draft phase {phase}");
    }
}

#[derive(Deserialize, Serialize)]
struct FaultOriginal {
    previous_pid: u32,
    operation: Id,
    envelope_hash: Id,
}

fn exercise(stage: &Path, root: &Path, env: &SetupEnvironment<'_>, phase: &str) {
    let context = AccountContext::from_setup(env);
    let directory = root.join("custody/q");
    let source: ExistingOwner = serde_json::from_slice(&checked_bytes(
        &root.join("owner-q.json"),
        "c9f6e67e6e4e04ec085ed9904a6d00e7cb7940208a1af603757a04f0f4115370",
    ))
    .unwrap();
    let password = Zeroizing::new(private_file(&stage.join("password"), 256));
    let binding = AccountBinding {
        backend: source.backend,
        context,
    };
    let request = CreateWallet {
        command_id: source.command_id,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    assert!(!request.directory.join("actor.sock").exists());
    let custody = ProtectedSetup::open(&directory, source.vault, credential(&password)).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&directory, source.vault)
        .unwrap()
        .open(credential(&password), &binding, &request, env)
        .unwrap();
    let network_id = [0x33; 32];
    let configuration = NetworkConfiguration::new(
        vec![InstalledNetwork {
            id: network_id,
            label: "Disposable signed CEC fixture".into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        }],
        ReleaseDefault::PublicTestnet {
            testnet: network_id,
        },
    )
    .unwrap();
    // The cold opener receives no test sidecar, prior native handle or receipt.
    let (mut network, recovered) = NativeNetwork::open_saved_recover_draft(
        &directory,
        source.vault,
        credential(&password),
        configuration,
        &wallet,
        &session,
        &account,
        network_id,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    let current = network.working_draft(&token, &account).unwrap();
    let selected_file = directory.join("network-view-v1");
    let candidate_file = directory.join("network-view-v1-candidate");
    let expected_file = stage.join(format!("s04-request-{phase}-original.json"));
    let observe_fault = |next, operation, envelope: &[u8], before: &[u8]| {
        assert_eq!(fs::read(&selected_file).unwrap(), before);
        assert!(candidate_file.is_file());
        let original = FaultOriginal {
            previous_pid: std::process::id(),
            operation,
            envelope_hash: Sha256::digest(envelope).into(),
        };
        write_once(
            &stage.join(format!("s04-request-{next}-original.json")),
            &serde_json::to_vec(&original).unwrap(),
        );
    };
    if phase != "create" {
        let receipt = recovered.expect("authenticated pending candidate");
        assert!(
            network
                .query_draft_mutation(&token, &account, receipt)
                .unwrap()
        );
        assert!(!candidate_file.exists());
        let expected: FaultOriginal =
            serde_json::from_slice(&private_file(&expected_file, 4096)).unwrap();
        assert_ne!(expected.previous_pid, std::process::id());
        assert_eq!(receipt.operation(), expected.operation);
        if phase == "discard" {
            assert!(current.is_none());
            wallet.close().unwrap();
            return;
        }
        assert_eq!(phase, "resume");
        let draft = current.unwrap();
        let retained = draft.verify_retained_fixed_request(&account).unwrap();
        let body = retained.fixed_request().unwrap().request().body();
        assert!(matches!(draft.format, DraftFormat::VerifiedFixedRequest(_)));
        assert_eq!(draft.revision, expected.operation);
        assert_eq!(draft.parent, None);
        assert_eq!(draft.fields.rows[0].input, retained.bytes());
        assert_eq!(
            <Id>::from(Sha256::digest(retained.bytes())),
            expected.envelope_hash
        );
        assert_eq!(draft.fields.rows[0].payment.amount, 17);
        assert_eq!(draft.fields.memo, MEMO);
        assert_eq!(draft.fields.private_note, NOTE);
        assert!(
            draft
                .signed_fixed_request_input(&account)
                .unwrap()
                .verify_fixed_request_envelope(body.expires_at)
                .is_err()
        );
        let receiving = retained.receiving();
        let alternative = Offer::new(context);
        let other = alternative.sign(
            PayerRule::AnyPayer,
            alternative.at - 5,
            alternative.at + 300,
        );
        let before = fs::read(&selected_file).unwrap();
        assert!(matches!(
            network.test_managed_batch_occupancy(&account),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(fs::read(&selected_file).unwrap(), before);
        assert!(!candidate_file.exists());
        for (bytes, receiving, expected) in [
            (
                retained.bytes(),
                receiving,
                ShareDraftOutcome::Duplicate {
                    id: draft.id,
                    revision: draft.revision,
                },
            ),
            (
                &other,
                &alternative.receiving,
                ShareDraftOutcome::Existing {
                    id: draft.id,
                    revision: draft.revision,
                },
            ),
        ] {
            let intake = network
                .begin_managed_share_intake(&wallet, &session, &account)
                .unwrap();
            let proposal = intake
                .inspect_fixed_request_envelope(
                    bytes,
                    ContactPublicKey::parse(receiving.root()).unwrap(),
                    receiving.context(),
                    receiving.destination(),
                )
                .unwrap();
            let prepared = network
                .prepare_fixed_request_draft(
                    &intake,
                    &account,
                    &proposal,
                    ShareDraftChoice::Create { revision: random() },
                    "Attempted note replacement".into(),
                )
                .unwrap();
            assert!(prepared.receipt().is_none());
            assert_eq!(
                network
                    .save_fixed_request_draft(
                        &intake,
                        &wallet,
                        &session,
                        &account,
                        &proposal,
                        prepared,
                        || panic!("existing slot must not admit a write"),
                    )
                    .unwrap(),
                expected
            );
        }
        assert_eq!(fs::read(&selected_file).unwrap(), before);
        assert!(
            network
                .edit_draft(
                    &token,
                    &account,
                    draft.id,
                    Some(draft.revision),
                    random(),
                    draft.fields
                )
                .is_err()
        );
        let operation = random();
        fail_after_next_candidate();
        assert!(matches!(
            network.discard_draft(&token, &account, draft.id, draft.revision, operation),
            Err(WalletError::PersistenceUncertain)
        ));
        observe_fault("discard", operation, retained.bytes(), &before);
        std::process::exit(0);
    }
    assert!(current.is_none() && recovered.is_none());
    assert!(!network.test_managed_batch_occupancy(&account).unwrap());
    let offer = Offer::new(context);
    let payer = wallet
        .acquire_receiving(&session, &network, &account)
        .unwrap()
        .publish_package(&network, &wallet, &session, &account, |view, _| {
            ContactPublicKey::parse(view.contact_root).unwrap()
        })
        .unwrap();
    let signed = offer.sign(
        PayerRule::RestrictedPayer(payer),
        offer.at - 5,
        offer.at + 300,
    );
    let destination = offer.receiving.destination();
    let intended = offer.issuer.public_key();
    let unbound = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        unbound
            .inspect_fixed_request_envelope(&signed, intended, &offer.delivery, destination)
            .is_err()
    );
    let intake = network
        .begin_managed_share_intake(&wallet, &session, &account)
        .unwrap();
    let wrong_payer = offer.sign(
        PayerRule::RestrictedPayer(ContactIssuer::generate().unwrap().public_key()),
        offer.at - 5,
        offer.at + 300,
    );
    let expired = offer.sign(
        PayerRule::RestrictedPayer(payer),
        offer.at - 20,
        offer.at - 5,
    );
    let mut tampered = signed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for bytes in [&wrong_payer[..], &expired, &tampered, b"malformed"] {
        assert!(
            intake
                .inspect_fixed_request_envelope(bytes, intended, &offer.delivery, destination)
                .is_err()
        );
    }
    let wrong_context = Context::new(
        context.network,
        context.configuration,
        context.profile,
        [0x99; 32],
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    assert!(
        intake
            .inspect_fixed_request_envelope(&signed, intended, &wrong_context, destination)
            .is_err()
    );
    let wrong_destination = crate::nam_owner_from_seed(&[8; 32]).unwrap();
    assert!(
        intake
            .inspect_fixed_request_envelope(&signed, intended, &offer.delivery, wrong_destination)
            .is_err()
    );
    let proposal = intake
        .inspect_fixed_request_envelope(&signed, intended, &offer.delivery, destination)
        .unwrap();
    intake
        .publish(
            &network,
            &wallet,
            &session,
            &account,
            &proposal,
            |proposal| {
                let body = proposal.fixed_request().unwrap().request().body();
                assert_eq!(proposal.bytes(), signed);
                assert!(body.payer_rule == PayerRule::RestrictedPayer(payer));
                assert_eq!(body.memo, MEMO.as_bytes());
            },
        )
        .unwrap();
    let operation = random();
    let prepared = network
        .prepare_fixed_request_draft(
            &intake,
            &account,
            &proposal,
            ShareDraftChoice::Create {
                revision: operation,
            },
            NOTE.into(),
        )
        .unwrap();
    assert_eq!(prepared.receipt().unwrap().operation(), operation);
    assert!(network.working_draft(&token, &account).unwrap().is_none());
    let before = fs::read(&selected_file).unwrap();
    fail_after_next_candidate();
    assert!(matches!(
        network.save_fixed_request_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &proposal,
            prepared,
            || Ok(())
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    observe_fault("resume", operation, &signed, &before);
    std::process::exit(0);
}

struct Offer {
    at: u64,
    delivery: Context,
    issuer: ContactIssuer,
    receiving: ReceivingPackage,
}

impl Offer {
    fn new(context: AccountContext) -> Self {
        let at = now();
        let (issuer, history) = signed_receiving_proposal(context, at - 60, at + 3600);
        let delivery = Context::new(
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            Purpose::Delivery,
            1,
            1,
        )
        .unwrap();
        let destination = crate::nam_owner_from_seed(&[7; 32]).unwrap();
        let receiving =
            ReceivingPackage::verify(&history, issuer.public_key(), &delivery, destination, at)
                .unwrap();
        Self {
            at,
            delivery,
            issuer,
            receiving,
        }
    }

    fn sign(&self, payer_rule: PayerRule, issued_at: u64, expires_at: u64) -> Vec<u8> {
        let request = self
            .issuer
            .sign_fixed_request(FixedRequestBody {
                context: RequestContext {
                    network: self.delivery.network(),
                    config: self.delivery.config(),
                    profile: self.delivery.profile(),
                    genesis: self.delivery.genesis(),
                },
                requester: self.issuer.public_key(),
                payer_rule,
                receiving_bundle_id: self.receiving.bundle_id(),
                receiving_bundle_generation: self.receiving.generation(),
                receiving_policy_commitment: self.receiving.policy_commitment(),
                destination: self.receiving.destination(),
                asset: cec_nam::note::NATIVE,
                amount: 17,
                memo: MEMO.as_bytes().to_vec(),
                request_id: random(),
                issued_at,
                expires_at,
            })
            .unwrap();
        encode_complete_fixed_request(self.receiving.export(), &request.encode().unwrap()).unwrap()
    }
}
