//! Ordinary production-linked S12 host. No internal wallet modules or fault grants.
//! The selected receiver is genuine protected custody. The independent remote
//! signer below supplies public test proposals only, never receiver readiness.
use cec_crypto::{
    pndr_contacts::{ContactIssuer, ContactPublicKey, FixedRequestBody, PayerRule, RequestContext},
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_amounts::{Amount, Precision},
    native_locked_receiving::{LockedReceiving, PublicReceivingServices},
    native_network::{
        AccountRoute, DraftFields, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault, ShareDraftChoice, ShareDraftOutcome,
    },
    native_receiving::{OriginalSetup, ServiceAvailability},
    native_session::{NativeWallet, PersonalValueView},
    native_share::{
        ShareExpectations, ShareReference, encode_complete_fixed_request, resolve_supplied,
        verify_complete,
    },
    personal_records::{ContactDestination, ContactProvenance, PersonalMutation, PersonalValue},
    protected_setup::{Credential, ProtectedSetup},
    receiving_package::ReceivingPackage,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
type Id = [u8; 32];
const A: Id = [0x12; 32];
const B: Id = [0x13; 32];
const NOTE: &str = "S12 private contact note";
fn random() -> Id {
    random_package_id().unwrap()
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [0x12; 16],
        password: b"S12 fresh protected receiving fixture",
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn write(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    directory: PathBuf,
    vault: Id,
    slot: [u8; 16],
    backend: cec_wallet_catalog::BackendReference,
    #[serde(deserialize_with = "read_context")]
    context: AccountContext,
    contact_root: Id,
    destination: Id,
    receiving_sha256: Id,
    issued_at: u64,
    valid_until: u64,
    original_height: u64,
    provider_calls: u64,
    financial_commands: u64,
    new_header_signatures: u64,
    monetary_proofs: u64,
}
fn read_context<'de, D: serde::Deserializer<'de>>(d: D) -> Result<AccountContext, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Data {
        network: Id,
        configuration: Id,
        profile: Id,
        genesis: Id,
    }
    let c = Data::deserialize(d)?;
    Ok(AccountContext {
        network: c.network,
        configuration: c.configuration,
        profile: c.profile,
        genesis: c.genesis,
    })
}
fn configuration(f: &Fixture) -> NetworkConfiguration {
    let mut foreign = f.context;
    foreign.network[0] ^= 0x80;
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: A,
                label: "S12 isolated receiver".into(),
                context: f.context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: B,
                label: "S12 foreign context".into(),
                context: foreign,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet { testnet: A },
    )
    .unwrap()
}
#[derive(Serialize, Deserialize)]
struct Expected {
    contact: Id,
    revision: Id,
    root: Id,
    destination: Id,
    receiving: Vec<u8>,
    request: Vec<u8>,
    replacement_request: Vec<u8>,
    draft: Id,
    initial: Id,
    replacement: Id,
    final_revision: Id,
    fields: DraftFields,
    acceptance: Id,
    review: Option<cec_wallet::pndr_api::ContactReview>,
    hidden: Id,
    exposure: Id,
}
fn delivery(c: AccountContext) -> Context {
    Context::new(
        c.network,
        c.configuration,
        c.profile,
        c.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap()
}
fn remote(own: &[u8], f: &Fixture) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // A fresh independent public test signer uses the genuine receiver's public
    // KEM/destination fields. This is an unserved test offer, never a claim that
    // this remote issuer has protected custody or that delivery is available.
    let issuer = ContactIssuer::generate().unwrap();
    let mut body = own[..cec_crypto::pndr_contacts::BUNDLE_BODY_LEN].to_vec();
    body[11..43].copy_from_slice(&issuer.public_key().contact_exchange_bytes());
    let sig = issuer.sign_bundle(&body).unwrap();
    body.extend(sig);
    let package = ReceivingPackage::verify(
        &body,
        issuer.public_key(),
        &delivery(f.context),
        f.destination,
        now(),
    )
    .unwrap();
    let terms = FixedRequestBody {
        context: RequestContext {
            network: f.context.network,
            config: f.context.configuration,
            profile: f.context.profile,
            genesis: f.context.genesis,
        },
        requester: issuer.public_key(),
        payer_rule: PayerRule::AnyPayer,
        receiving_bundle_id: package.bundle_id(),
        receiving_bundle_generation: package.generation(),
        receiving_policy_commitment: package.policy_commitment(),
        destination: f.destination,
        asset: [0; 32],
        amount: 17,
        memo: b"S12 public unapproved request".to_vec(),
        request_id: random(),
        issued_at: f.issued_at,
        expires_at: f.valid_until,
    };
    let request = issuer
        .sign_fixed_request(terms.clone())
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    let mut replacement = terms;
    replacement.amount = 23;
    replacement.request_id = random();
    let replacement = issuer
        .sign_fixed_request(replacement)
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    (body, request, replacement)
}
fn check_contact(
    wallet: &NativeWallet,
    session: &cec_wallet::native_session::Session,
    records: &cec_wallet::native_session::PersonalRecords,
    expected: &Expected,
) {
    let found = wallet
        .search_contacts(session, records, "S12", true, 8)
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, expected.contact);
    assert_eq!(found[0].revision, expected.revision);
    assert!(
        matches!(&found[0].value,Some(PersonalValueView::Contact { favorite:true, private_note,additional_destinations,.. }) if private_note==NOTE && additional_destinations.len()==1)
    );
}
/// Run only against the separately selected fresh disposable fixture. A cold
/// entry authenticates the saved originals and cannot create replacement state.
pub fn run(root: &Path, cold: bool) {
    let f: Fixture = serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
    assert_eq!(f.directory, root.join("retained/v"));
    assert_eq!(f.slot, [0x12; 16]);
    assert_eq!(f.original_height, 1);
    assert_eq!(
        (
            f.provider_calls,
            f.financial_commands,
            f.new_header_signatures,
            f.monetary_proofs
        ),
        (0, 0, 0, 0)
    );
    let state = root.join("s12-host-original.json");
    assert!(!cold || state.is_file());
    let resume = state.is_file();
    let mut public = LockedReceiving::default();
    assert!(public.scope().is_err());
    assert!(
        NativeWallet::begin_open(&f.directory, f.vault)
            .unwrap()
            .open_methods(Credential::Password {
                slot: f.slot,
                password: b"wrong"
            })
            .is_err()
    );
    // Initialize the personal store before capturing the final CURRENT pin.
    if !resume {
        let (mut initial, session) = NativeWallet::begin_open(&f.directory, f.vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
        drop(
            initial
                .open_personal_records(&session, credential())
                .unwrap(),
        );
        initial.close().unwrap();
    }
    let mut custody = ProtectedSetup::open(&f.directory, f.vault, credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration(&f)).unwrap();
    let account = AccountRoute::authenticate(
        &custody,
        &AccountBinding {
            backend: f.backend.clone(),
            context: f.context,
        },
    )
    .unwrap();
    let mut wrong = f.context;
    wrong.network[0] ^= 0x80;
    let wrong_account = AccountRoute::authenticate(
        &custody,
        &AccountBinding {
            backend: f.backend.clone(),
            context: wrong,
        },
    )
    .unwrap();
    let mut wrong_backend = f.backend.clone();
    wrong_backend.opaque_id = random();
    assert!(
        AccountRoute::authenticate(
            &custody,
            &AccountBinding {
                backend: wrong_backend,
                context: f.context
            }
        )
        .is_err()
    );
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&f.directory, f.vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let records = wallet
        .open_personal_records(&session, credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(), &network, &wrong_account)
            .is_err()
    );
    drop(wrong_account);
    if !resume {
        let old = network.token().unwrap();
        let acquired = wallet
            .acquire_receiving_read_only(&session, credential(), &network, &account)
            .unwrap();
        network.select(random(), B).unwrap();
        assert!(
            acquired
                .publish(&network, &wallet, &session, &account, |_, _| ())
                .is_err()
        );
        network.select(random(), A).unwrap();
        assert!(
            network
                .publish(&old, || panic!("A-B-A stale result"))
                .is_err()
        );
    }
    let details = wallet
        .acquire_receiving_read_only(&session, credential(), &network, &account)
        .unwrap();
    let own = details
        .publish(&network, &wallet, &session, &account, |view, bytes| {
            assert_eq!(view.original_setup, OriginalSetup::AwaitingProtection);
            assert!(!view.original_protection_retained);
            assert_eq!(view.services, ServiceAvailability::NotChecked);
            assert_eq!(
                (view.contact_root, view.destination),
                (f.contact_root, f.destination)
            );
            bytes.unwrap().to_vec()
        })
        .unwrap();
    assert_eq!(<Id>::from(Sha256::digest(&own)), f.receiving_sha256);
    let worker = PathBuf::from(std::env::var_os("CEC_S12_CONTACT_WORKER").unwrap());
    let worker_sha: Id = hex::decode(std::env::var("CEC_S12_CONTACT_WORKER_SHA256").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut trust = wallet
        .open_recipient_trust(&session, credential(), &worker, worker_sha)
        .unwrap();
    let mut expected: Expected = if resume {
        serde_json::from_slice(&fs::read(&state).unwrap()).unwrap()
    } else {
        let (receiving, request, replacement_request) = remote(&own, &f);
        Expected {
            contact: random(),
            revision: [0; 32],
            root: receiving[11..43].try_into().unwrap(),
            destination: f.destination,
            receiving,
            request,
            replacement_request,
            draft: random(),
            initial: random(),
            replacement: random(),
            final_revision: random(),
            fields: DraftFields {
                rows: vec![],
                memo: "S12 later private edit".into(),
                private_note: String::new(),
                request_id: None,
                fee: 0,
            },
            acceptance: random(),
            review: None,
            hidden: random(),
            exposure: random(),
        }
    };
    let recipient = ContactPublicKey::parse(expected.root).unwrap();
    let root_hex = hex::encode(expected.root);
    let history = vec![cec_api::encode(&expected.receiving)];
    let context = delivery(f.context);
    if !resume {
        let identity = cec_wallet_catalog::ImportedIdentity {
            owner: f.destination,
            network: f.context.network,
            configuration: f.context.configuration,
            profile: f.context.profile,
            genesis: f.context.genesis,
        };
        let mutation = PersonalMutation {
            request_id: random(),
            record_id: expected.contact,
            expected_parent: None,
            value: Some(PersonalValue::Contact {
                name: "S12 saved recipient".into(),
                recipient: f.destination,
                identity: identity.clone(),
                provenance: ContactProvenance::UserEntered,
                additional_destinations: vec![ContactDestination {
                    recipient: f.destination,
                    identity: cec_wallet_catalog::ImportedIdentity {
                        network: wrong.network,
                        ..identity
                    },
                }],
                favorite: true,
                private_note: NOTE.into(),
            }),
        };
        let saved = wallet
            .mutate_personal_records(&session, &records, &mutation)
            .unwrap();
        expected.revision = saved
            .records
            .iter()
            .find(|r| r.id == expected.contact)
            .unwrap()
            .revision;
        assert!(
            wallet
                .recipient_contact(
                    &session,
                    &mut trust,
                    &network,
                    &network.token().unwrap(),
                    &root_hex
                )
                .unwrap()
                .is_none()
        );
        let action = wallet
            .recipient_contact_preview(
                &session,
                &mut trust,
                &network,
                &network.token().unwrap(),
                expected.acceptance,
                &root_hex,
                "S12 exact recipient",
                &history,
            )
            .unwrap();
        let (review, acceptance) = wallet
            .recipient_contact_display(&session, &trust, &network, &action)
            .unwrap();
        assert!(acceptance == cec_wallet::pndr_api::ContactAcceptanceState::Unaccepted);
        assert_eq!(review.destination_hex, hex::encode(f.destination));
        let grant = wallet
            .approve(&session, action.authorization_preview())
            .unwrap();
        expected.review = Some(
            wallet
                .accept_recipient_contact(&session, &mut trust, &network, &action, &grant)
                .unwrap(),
        );
    }
    check_contact(&wallet, &session, &records, &expected);
    let inspected = wallet
        .inspect_fixed_request(
            &session,
            &mut trust,
            &network,
            &network.token().unwrap(),
            &expected.request,
            recipient,
            &context,
            expected.destination,
            &expected.receiving,
        )
        .unwrap();
    inspected
        .publish(&wallet, &session, &mut trust, &network, |proposal| {
            assert_eq!(proposal.payment_proposal().amount, 17);
            assert_eq!(
                Precision::new(0)
                    .unwrap()
                    .format(Amount::parse_canonical("17").unwrap())
                    .display,
                "17"
            );
            assert!(Precision::new(0).unwrap().parse("17.0").is_err());
        })
        .unwrap();
    assert!(
        wallet
            .inspect_fixed_request(
                &session,
                &mut trust,
                &network,
                &network.token().unwrap(),
                &expected.request,
                ContactIssuer::generate().unwrap().public_key(),
                &context,
                expected.destination,
                &expected.receiving
            )
            .is_err()
    );
    let bytes = encode_complete_fixed_request(&expected.receiving, &expected.request).unwrap();
    let scope = ShareExpectations {
        recipient,
        delivery: &context,
        destination: expected.destination,
        payer: recipient,
    };
    let proposal = verify_complete(&bytes, &scope, now()).unwrap();
    let reference =
        ShareReference::parse(&proposal.reference("local:s12").unwrap().export()).unwrap();
    let proposal = resolve_supplied(&reference, "local:s12", Some(&bytes), &scope, now()).unwrap();
    let replacement_bytes =
        encode_complete_fixed_request(&expected.receiving, &expected.replacement_request).unwrap();
    let replacement = verify_complete(&replacement_bytes, &scope, now()).unwrap();
    let selected = f.directory.join("network-view-v1");
    if !resume {
        let intake = network
            .begin_share_intake(&wallet, &session, &account)
            .unwrap();
        expected.draft = match network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &proposal,
                ShareDraftChoice::Create {
                    revision: expected.initial,
                },
            )
            .unwrap()
        {
            ShareDraftOutcome::Saved { id, .. } => id,
            _ => panic!("expected deliberate first save"),
        };
        let intake = network
            .begin_share_intake(&wallet, &session, &account)
            .unwrap();
        assert!(matches!(
            network
                .save_share_draft(
                    &intake,
                    &wallet,
                    &session,
                    &account,
                    &proposal,
                    ShareDraftChoice::Create { revision: random() }
                )
                .unwrap(),
            ShareDraftOutcome::Duplicate { .. }
        ));
        // Explicit replace followed by a later edit: exact original replay below
        // must return Duplicate without rolling this newer private edit back.
        let intake = network
            .begin_share_intake(&wallet, &session, &account)
            .unwrap();
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Replace {
                    id: expected.draft,
                    parent: expected.initial,
                    revision: expected.replacement,
                },
            )
            .unwrap();
        expected.fields = network
            .draft(&network.token().unwrap(), &account, expected.draft)
            .unwrap()
            .fields;
        expected.fields.memo = "S12 later private edit".into();
        network
            .edit_draft(
                &network.token().unwrap(),
                &account,
                expected.draft,
                Some(expected.replacement),
                expected.final_revision,
                expected.fields.clone(),
            )
            .unwrap();
        network.set_hide_amounts(expected.hidden, true).unwrap();
        network
            .set_locked_receiving(expected.exposure, &wallet, &session, &account, true)
            .unwrap();
        write(&state, &serde_json::to_vec(&expected).unwrap());
    }
    let before = fs::read(&selected).unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(matches!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Replace {
                    id: expected.draft,
                    parent: expected.initial,
                    revision: expected.replacement
                }
            )
            .unwrap(),
        ShareDraftOutcome::Duplicate { .. }
    ));
    assert_eq!(fs::read(&selected).unwrap(), before);
    let draft = network
        .draft(&network.token().unwrap(), &account, expected.draft)
        .unwrap();
    assert_eq!(draft.revision, expected.final_revision);
    assert!(draft.fields == expected.fields);
    assert!(network.hide_amounts().unwrap());
    assert!(
        network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap()
    );
    let original = wallet
        .recipient_acceptance_original(
            &session,
            &mut trust,
            &network,
            &network.token().unwrap(),
            expected.acceptance,
            expected.review.as_ref().unwrap(),
            "S12 exact recipient",
            &history,
        )
        .unwrap();
    assert!(&original == expected.review.as_ref().unwrap());
    // The contact index owns an exclusive writer lease. Close that local
    // capability before the independent original receiving reader acquires it.
    // No trust/consent is transferred through the public receiving result.
    drop(trust);
    // Same root/amount is never a Paid claim. No financial API is invoked here.
    let details = wallet
        .acquire_receiving_read_only(&session, credential(), &network, &account)
        .unwrap();
    let public_scope = public
        .capture(&details, &network, &wallet, &session, &account)
        .unwrap();
    let mut trust = wallet
        .open_recipient_trust(&session, credential(), &worker, worker_sha)
        .unwrap();
    let inspected = wallet
        .inspect_fixed_request(
            &session,
            &mut trust,
            &network,
            &network.token().unwrap(),
            &expected.request,
            recipient,
            &context,
            expected.destination,
            &expected.receiving,
        )
        .unwrap();
    inspected
        .publish(&wallet, &session, &mut trust, &network, |p| {
            assert_eq!(p.payment_proposal().amount, 17)
        })
        .unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    intake
        .publish(&network, &wallet, &session, &account, &proposal, |_| ())
        .unwrap();
    let token = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(wallet.personal_records(&session, &records).is_err());
    assert!(
        inspected
            .publish(&wallet, &session, &mut trust, &network, |_| ())
            .is_err()
    );
    assert!(
        intake
            .publish(&network, &wallet, &session, &account, &proposal, |_| ())
            .is_err()
    );
    assert!(
        network
            .publish(&token, || panic!("late private publication"))
            .is_err()
    );
    assert!(details.cached_view(&network).is_err());
    drop((
        details, inspected, intake, trust, records, account, network, session,
    ));
    wallet.close().unwrap();
    public
        .publish(&public_scope, |snapshot| {
            assert_eq!(snapshot.services, PublicReceivingServices::NotChecked);
            assert_eq!(snapshot.signed_package, own);
        })
        .unwrap();
    drop(public);
    if cold {
        println!(
            "S12_NATIVE_COLD PASS fresh_credentials=1 original_contact_draft_preferences=1 revived_authority=0"
        );
    } else {
        let result = Command::new(std::env::current_exe().unwrap())
            .arg("--s12-cold")
            .arg(root)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "cold child failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("S12_NATIVE_COLD PASS"));
        println!(
            "S12_NATIVE_HOST PASS protected_receiver=1 contact_acceptance=1 signed_request=1 unapproved_draft=1 actual_lock=1 cold_child=1 financial_commands=0 services=0"
        );
    }
}
